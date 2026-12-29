package explain

import (
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Causes a collector records when something a setting belongs to is not there.
// Each states only what that collector inspected.
var absenceCauses = map[string]string{
	"office_application_absent": "the Office application this policy configures is not installed. LASA checked the machine-wide App Paths and Office 16.0 InstallRoot registry entries, so a per-user or portable copy would not be seen",
	"office_absent":             "no Office installation was found in the locations LASA reads",
	"openssh_absent":            "the OpenSSH server is not installed in the locations LASA reads",
	"sshd_not_installed":        "the OpenSSH server is not installed in the locations LASA reads",
	"path_absent":               "the path this rule checks does not exist",
	"not_present":               "the item this rule checks does not exist",
	"laps_disabled":             "LAPS is turned off, so this LAPS setting has nothing to act on",
}

// absence explains a NOT_APPLICABLE result that came from an observation, using
// the collector's recorded cause in place of the engine's generic sentence.
func (s *Service) absence(r domain.ControlResult) (string, bool) {
	if r.Status != domain.ControlNotApplicable {
		return "", false
	}
	for _, id := range r.Evidence {
		o, ok := s.current[id]
		if !ok || o.State != domain.NotApplicable {
			continue
		}
		if cause := absenceCauses[o.Value]; cause != "" {
			return cause, true
		}
		if o.Value != "" {
			return "the collector recorded " + strings.ReplaceAll(clip(o.Value), "_", " ") + " at " + clip(o.Source), true
		}
		// The Linux file collectors leave the value empty only when no program
		// that reads the configuration file is installed.
		if strings.HasPrefix(o.Key, "lnx4.cfg.") {
			return "no program that reads " + clip(o.Source) + " is installed. LASA checked the standard program directories, so a copy installed elsewhere would not be seen", true
		}
	}
	return "", false
}
