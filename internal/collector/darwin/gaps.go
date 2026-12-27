package darwin

import (
	"errors"
	"os"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// gapHost remembers that something a collector asked for could not be read.
// "Nothing wrong was found" is only evidence when everything was inspected, so
// guard turns a zero count taken across a gap into Unknown. A positive count is
// a lower bound and is still reported. Absent paths are not gaps.
type gapHost struct {
	darwinplat.HostReader
	cause error
}

func (g *gapHost) note(err error) {
	if err != nil && !errors.Is(err, os.ErrNotExist) && g.cause == nil {
		g.cause = err
	}
}

func (g *gapHost) Stat(p string) (darwinplat.FileStat, error) {
	st, err := g.HostReader.Stat(p)
	g.note(err)
	return st, err
}

func (g *gapHost) ReadFile(p string, maxBytes int64) ([]byte, error) {
	raw, err := g.HostReader.ReadFile(p, maxBytes)
	g.note(err)
	return raw, err
}

func (g *gapHost) ReadPlist(p string) (map[string]any, error) {
	dict, err := g.HostReader.ReadPlist(p)
	g.note(err)
	return dict, err
}

func (g *gapHost) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	entries, truncated, err := g.HostReader.ReadDir(p, maxEntries)
	g.note(err)
	if truncated {
		g.note(errEnumerationLimit)
	}
	return entries, truncated, err
}

// InspectMachO also fails for scripts and other non-Mach-O programs, which is
// not a gap. Only a refused read is.
func (g *gapHost) InspectMachO(p string) (darwinplat.MachOSecurityInfo, error) {
	info, err := g.HostReader.InspectMachO(p)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, darwinplat.ErrPrivacyBlocked) {
		g.note(err)
	}
	return info, err
}

// resetGaps starts a new group of related observations.
func resetGaps(h darwinplat.HostReader) {
	if g, ok := h.(*gapHost); ok {
		g.cause = nil
	}
}

// memoryFixtureHost reports whether h is an in-memory fixture, including the
// gap and scan wrappers that collectors place around that fixture. Process
// environment evidence belongs only to a live host.
func memoryFixtureHost(h darwinplat.HostReader) bool {
	for h != nil {
		switch host := h.(type) {
		case *darwinplat.MemoryHost:
			return true
		case *gapHost:
			h = host.HostReader
		case *readSet:
			h = host.HostReader
		default:
			return false
		}
	}
	return false
}

func (g *gapHost) guard(o domain.Observation) domain.Observation {
	if g.cause == nil || o.State != domain.Observed {
		return o
	}
	zeroCount := o.Value == "0" && (strings.HasSuffix(o.Key, "_count") || strings.HasSuffix(o.Key, "_issues"))
	// An sshd drop-in that was not read can override any directive.
	sshdDirective := strings.HasPrefix(o.Key, "macos.ssh.") && o.Source == "/etc/ssh/sshd_config"
	if !zeroCount && !sshdDirective {
		return o
	}
	return obsUnknown(o.Subject, o.Key, o.Source, o.Collector, "Inspection was incomplete, so absence cannot be established.", g.cause, o.At)
}
