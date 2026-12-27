package windows

import (
	"context"
	"io/fs"
	"testing"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	win "github.com/jasonachkar/lasa/internal/platform/windows"
)

// denied refuses every read, as a locked-down unprivileged session would.
type denied struct{}

var no = fs.ErrPermission

func (denied) ReadValue(string, string, string) (win.RegValue, error)   { return win.RegValue{}, no }
func (denied) ReadValue32(string, string, string) (win.RegValue, error) { return win.RegValue{}, no }
func (denied) EnumSubkeys(string, string) ([]string, error)             { return nil, no }
func (denied) EnumSubkeys32(string, string) ([]string, error)           { return nil, no }
func (denied) EnumValues(string, string) ([]win.RegValue, error)        { return nil, no }
func (denied) GetKeySD(string, string) ([]byte, error)                  { return nil, no }
func (denied) ListServices() ([]win.ServiceInfo, error)                 { return nil, no }
func (denied) ListSockets() ([]win.SocketEntry, error)                  { return nil, no }
func (denied) ListProcesses() ([]win.ProcessInfo, error)                { return nil, no }
func (denied) StatFile(string) (win.FileEntry, error)                   { return win.FileEntry{}, no }
func (denied) ReadDir(string, int) ([]win.FileEntry, error)             { return nil, no }
func (denied) ReadFileBounded(string, int64) ([]byte, error)            { return nil, no }
func (denied) GetFileSD(string) ([]byte, error)                         { return nil, no }
func (denied) ListInstalledApps() ([]win.InstalledApp, error)           { return nil, no }
func (denied) ListHotFixes() ([]win.HotFixInfo, error)                  { return nil, no }
func (denied) ListEventChannels() ([]win.EventChannelInfo, error)       { return nil, no }
func (denied) GetOSInfo() (win.OSInfo, error)                           { return win.OSInfo{}, no }
func (denied) ListWSLDistros() ([]win.WSLDistroMeta, error)             { return nil, no }
func (denied) Snapshot() (win.HostSnapshot, error)                      { return win.HostSnapshot{}, no }

func TestRefusedReadsProduceNoObservedValues(t *testing.T) {
	p := denied{}
	for _, c := range []collector.Collector{
		PlatformBootCollector{Provider: p, HostID: "h"}, AuthAccountsCollector{Provider: p, HostID: "h"},
		DefenderExecAuditCollector{Provider: p, HostID: "h"}, NetworkRemoteTLSCollector{Provider: p, HostID: "h"},
		PersistenceIntegritySSHCollector{Provider: p, HostID: "h"}, WritableResourceCollector{Provider: p, HostID: "h"},
		HardeningStorageServicesCollector{Provider: p, HostID: "h"}, WorkstationPolicyStorageCollector{Provider: p, HostID: "h"},
		WorkloadsVirtAccountsCollector{Provider: p, HostID: "h"}, ExtendedHardeningCollector{Provider: p, HostID: "h"},
		V4Collector{Provider: p, HostID: "h"}, VulnerabilityCollector{Provider: p, HostID: "h"},
	} {
		for _, o := range c.Collect(context.Background()).Observations {
			if o.State == domain.Observed {
				t.Errorf("%s: %s=%q src=%s", c.Descriptor().ID, o.Key, o.Value, o.Source)
			}
		}
	}
}

// listed allows enumeration but refuses every detail behind an entry.
type listed struct{ denied }

func (listed) EnumSubkeys(string, string) ([]string, error)   { return []string{"Entry"}, nil }
func (listed) EnumSubkeys32(string, string) ([]string, error) { return []string{"Entry"}, nil }
func (listed) ReadDir(p string, _ int) ([]win.FileEntry, error) {
	return []win.FileEntry{{Name: "entry.exe", Path: p + `\entry.exe`}}, nil
}
func (listed) ListServices() ([]win.ServiceInfo, error) {
	return []win.ServiceInfo{{Name: "svc", BinaryPath: `C:\Program Files\svc\svc.exe`, StartType: 2, Account: "LocalSystem"}}, nil
}

// behindRefusal lists the values that depend on the refused reads, as opposed
// to ones the successful listings answer on their own.
var behindRefusal = map[string]bool{
	"win.pers.winlogon_notify_suspicious_count": true, "win.pers.com_hijack_overrides_count": true,
	"win.pers.ifeo_debugger_hijacks_count": true, "win.pers.silent_process_exit_monitors_count": true,
	"win.svc.suspicious_recovery_cmds_count": true, "win.pol.mdm_enrolled": true,
	"win.virt.sandbox_present": true,
}

func TestRefusedDetailsProduceNoCleanCounts(t *testing.T) {
	p := listed{}
	for _, c := range []collector.Collector{
		PlatformBootCollector{Provider: p, HostID: "h"}, AuthAccountsCollector{Provider: p, HostID: "h"},
		DefenderExecAuditCollector{Provider: p, HostID: "h"}, NetworkRemoteTLSCollector{Provider: p, HostID: "h"},
		PersistenceIntegritySSHCollector{Provider: p, HostID: "h"}, WritableResourceCollector{Provider: p, HostID: "h"},
		HardeningStorageServicesCollector{Provider: p, HostID: "h"}, WorkstationPolicyStorageCollector{Provider: p, HostID: "h"},
		WorkloadsVirtAccountsCollector{Provider: p, HostID: "h"}, ExtendedHardeningCollector{Provider: p, HostID: "h"},
		V4Collector{Provider: p, HostID: "h"}, VulnerabilityCollector{Provider: p, HostID: "h"},
	} {
		for _, o := range c.Collect(context.Background()).Observations {
			if o.State == domain.Observed && behindRefusal[o.Key] {
				t.Errorf("%s: %s=%q src=%s", c.Descriptor().ID, o.Key, o.Value, o.Source)
			}
		}
	}
}
