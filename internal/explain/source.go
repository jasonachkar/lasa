package explain

import (
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/controlspec"
)

// A source describes where a setting lives and how to inspect and change it.
// Every command is assembled from registry constants. Report strings only ever
// select a strategy; they never become part of a command.
type source struct {
	name      string
	layer     string
	noun      string // what holds the value, for the lead sentence
	setting   string // the setting's own name
	check     []string
	confirm   string
	owner     string
	privilege string
	target    string
	backup    string
	reload    string
	rollback  string
	effects   string
}

var v4Items = sync.OnceValue(func() map[string]controlspec.V4Item {
	out := map[string]controlspec.V4Item{}
	for _, list := range [][]controlspec.V4Item{controlspec.LinuxV4, controlspec.WindowsV4, controlspec.DarwinV4} {
		for _, it := range list {
			out[it.ID] = it
		}
	}
	return out
})

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// v4Source builds a source from a data-driven control definition.
func v4Source(it controlspec.V4Item) source {
	full := path.Join("/", it.Root, it.Path)
	if strings.HasPrefix(it.Path, "/") {
		full = path.Clean(it.Path)
	} else if it.Root == "/" || it.Root == "" {
		full = "/" + strings.TrimPrefix(it.Path, "/")
	}
	switch it.SourceKind {
	case controlspec.LinuxSysctl:
		name := strings.ReplaceAll(it.Target, "/", ".")
		return source{
			name: "linux_sysctl", layer: "running", noun: "The running kernel", setting: name,
			check: []string{"sysctl " + shellQuote(name)}, confirm: "The printed value is the one the running kernel enforces now.",
			owner: "Files under /etc/sysctl.d, or the configuration management that writes them.", privilege: "root to change; reading usually needs none.",
			target:   "/etc/sysctl.d/99-lasa-hardening.conf, key " + name,
			backup:   "Record the current value and copy any sysctl file you edit.",
			reload:   "sudo sysctl --system applies the files without a restart.",
			rollback: "Remove the line, then set the recorded value with sudo sysctl -w.",
			effects:  "Applies to every process on the host. Software that relies on the current behavior can fail.",
		}
	case controlspec.LinuxModprobe:
		return source{
			name: "linux_modprobe", layer: "configured", noun: "Module loading policy", setting: it.Target,
			check:   []string{"modprobe -n -v " + shellQuote(it.Target), "grep -rs -- " + shellQuote(it.Target) + " /etc/modprobe.d"},
			confirm: "A disabled module resolves to /bin/false or /bin/true. An insmod line means it can still load.",
			owner:   "Files under /etc/modprobe.d, or the configuration management that writes them.", privilege: "root to change.",
			target:   "/etc/modprobe.d, module " + it.Target,
			backup:   "Note whether the module is loaded now (lsmod) and copy any file you edit.",
			reload:   "Takes effect at the next load. A module already loaded stays loaded until removed or the host restarts.",
			rollback: "Remove the install and blacklist lines you added.",
			effects:  "Hardware or filesystems that need this module stop working.",
		}
	case controlspec.LinuxConfigPresence:
		return source{
			name: "linux_config_presence", layer: "configured", noun: full, setting: it.Target,
			check:   []string{"sudo grep -c -E " + shellQuote("^[[:space:]]*"+it.Target+"[[:space:]]+[^[:space:]\"']") + " " + shellQuote(full)},
			confirm: "This counts candidate lines without printing the value. A later empty line, an include, an ACL file or a runtime change can still override them.",
			owner:   "The service's configuration files, or the configuration management that writes them.", privilege: "root to read and change.",
			target:   full + ", directive " + it.Target,
			backup:   "Copy the file with its ownership and mode before editing. Keep the copy out of tickets; it can contain secrets.",
			reload:   "Restart or reload the service in a maintenance window.",
			rollback: "Restore the copied file and reload the service.",
			effects:  "Clients that do not supply the new setting are refused. Update them first.",
		}
	case controlspec.LinuxConfigKV:
		s := source{
			name: "linux_config_file", layer: "configured", noun: full, setting: it.Target,
			check:   []string{"grep -n -i -E " + shellQuote("^[[:space:]]*"+it.Target+"\\b") + " " + shellQuote(full)},
			confirm: "A later line, a drop-in file or an include can override the first match.",
			owner:   "The configuration files of the service, or the configuration management that writes them.", privilege: "root to change.",
			target:   full + ", directive " + it.Target,
			backup:   "Copy the file with its ownership and mode before editing.",
			reload:   "Reload or restart the service that reads this file.",
			rollback: "Restore the copied file and reload the service.",
			effects:  "Changes how the service behaves for every client or session.",
		}
		if it.Path == "etc/ssh/sshd_config" {
			sshdSource(&s, it.Target)
		}
		return s
	case controlspec.LinuxFileMode:
		return fileModeSource("linux_file_mode", full, "stat -c '%a %U:%G' "+shellQuote(full), it.Want)
	case controlspec.MacFileMode:
		return fileModeSource("macos_file_mode", full, "stat -f '%Lp %Su:%Sg' "+shellQuote(full), it.Want)
	case controlspec.LinuxSysFile:
		return source{
			name: "linux_sysfs", layer: "running", noun: full, setting: path.Base(full),
			check: []string{"cat " + shellQuote(full)}, confirm: "This is the kernel's own status for the running system.",
			owner: "The kernel, its boot parameters, firmware and microcode packages.", privilege: "Reading usually needs none; boot changes need root.",
			target:   "Kernel, microcode or firmware updates and boot parameters",
			backup:   "Record the current kernel version and boot parameters.",
			reload:   "Kernel, microcode and boot parameter changes need a restart.",
			rollback: "Boot the previous kernel or restore the previous boot parameters.",
			effects:  "Mitigations can reduce performance.",
		}
	case controlspec.LinuxUnitEnabled:
		units := strings.Split(it.Target, ",")
		checks := make([]string, 0, len(units))
		for _, u := range units {
			checks = append(checks, "systemctl is-enabled "+shellQuote(strings.TrimSpace(u)))
		}
		return source{
			name: "systemd_unit", layer: "configured", noun: "systemd enablement", setting: it.Target,
			check: checks, confirm: "enabled means it starts at boot. LASA checked enablement links, not whether it is running now.",
			owner: "systemd unit enablement, or the configuration management that controls it.", privilege: "root to change.",
			target: it.Target, backup: "Record which units are enabled and active.",
			reload: "systemctl enable --now or disable --now applies immediately.", rollback: "Return the unit to the recorded state.",
			effects: "Starting or stopping the service changes what runs on the host.",
		}
	case controlspec.WinRegDWORD, controlspec.WinRegString:
		return registrySource(it.Root, it.Path, it.Target)
	case controlspec.MacSysctl:
		return source{
			name: "macos_sysctl", layer: "running", noun: "The running kernel", setting: it.Target,
			check: []string{"sysctl " + shellQuote(it.Target)}, confirm: "The printed value is the one in effect now.",
			owner: "macOS defaults, or a management profile or launch job that sets it.", privilege: "root to change.",
			target: "kernel value " + it.Target, backup: "Record the current value.",
			reload: "A value set with sysctl -w lasts until restart.", rollback: "Set the recorded value again, or restart.",
			effects: "Applies to every process on the Mac.",
		}
	case controlspec.MacPlist:
		return plistSource(full, it.Target)
	}
	return source{}
}

func sshdSource(s *source, directive string) {
	s.name, s.noun = "openssh_server", "The SSH server configuration"
	s.check = []string{"sudo sshd -T | grep -i " + shellQuote("^"+strings.ToLower(directive)+" ")}
	s.confirm = "sshd -T prints the global effective value. A Match block can differ per user or address: add -C user=NAME,host=HOST,addr=ADDRESS to test one."
	s.target = "The first " + directive + " line that applies, in /etc/ssh/sshd_config or a drop-in it includes first"
	s.backup = "Copy the files and keep an existing administrator session open. Confirm console access before changing remote login."
	s.reload = "Run sudo sshd -t, then reload sshd. Open a second session to confirm you can still log in before closing the first."
	s.rollback = "Restore the copied files from the open session or console, run sshd -t and reload."
	s.effects = "New sessions that depend on the current setting are refused. Existing sessions continue."
}

func fileModeSource(name, full, check, want string) source {
	return source{
		name: name, layer: "configured", noun: full, setting: "ownership and mode",
		check: []string{check}, confirm: "Compare the owner and octal mode with the requirement. Access control lists can grant more than the mode shows.",
		owner: "The package that installed the file, or the configuration management that sets its mode.", privilege: "root to change.",
		target: full + " (mode at most " + want + ", owned by root)", backup: "Record the current owner, group and mode.",
		reload: "Takes effect immediately.", rollback: "Restore the recorded owner, group and mode.",
		effects: "A service that writes this path as a non-root user can fail.",
	}
}

func registrySource(hive, key, value string) source {
	item := hive + `:\` + key
	s := source{
		name: "windows_registry", layer: "configured", noun: hive + `\` + key, setting: value,
		check:   []string{"Get-ItemProperty -LiteralPath " + psQuote(item) + " -Name " + psQuote(value) + " -ErrorAction SilentlyContinue"},
		confirm: "No output means the value is not set there; the product default then applies.",
		owner:   "Local configuration, or whichever management tool writes this value.", privilege: "Administrator to change.",
		target:   hive + `\` + key + ", value " + value,
		backup:   "Export the key with reg export before any local change.",
		reload:   "Some settings need the affected service or the computer restarted.",
		rollback: "Restore the exported key, or remove a value that did not exist before.",
		effects:  "Applies to every user covered by this hive.",
	}
	if strings.HasPrefix(strings.ToLower(key), `software\policies\`) || strings.Contains(strings.ToLower(key), `\policies\`) {
		s.owner = "Group Policy or MDM. A policy key is rewritten at refresh, so change the governing GPO or MDM profile. Run gpresult /h to find it."
		s.reload = "Run gpupdate /force, or sync the device from MDM, then recheck. Some settings need a restart."
		s.rollback = "Return the GPO or MDM setting to its previous state and refresh policy."
	}
	return s
}

func plistSource(file, key string) source {
	domainPath := strings.TrimSuffix(file, ".plist")
	s := source{
		name: "macos_preferences", layer: "configured", noun: file, setting: key,
		check:   []string{"defaults read " + shellQuote(domainPath) + " " + shellQuote(key)},
		confirm: "\"does not exist\" means this file does not set it. A managed preference for the same key overrides it.",
		owner:   "Local preferences unless a management profile sets the same key. Check System Settings > General > Device Management.", privilege: "Administrator to change.",
		target:   file + ", key " + key,
		backup:   "Copy the plist before editing.",
		reload:   "The owning service may need a restart to reread preferences.",
		rollback: "Restore the previous value, or delete a key that did not exist before.",
		effects:  "Changes behavior for the scope of this preference file.",
	}
	if strings.Contains(file, "/Managed Preferences/") {
		s.owner = "A management profile. Change it in MDM; a local edit is replaced."
	}
	return s
}

// nativeSource describes a hand-written control, whose reviewed verification
// command and remediation come from the registry.
func nativeSource(spec assessment.ControlSpec, platform, setting string) source {
	s := source{setting: setting, layer: "configured"}
	if cmd := strings.TrimSpace(spec.Verification); looksLikeCommand(cmd, platform) {
		s.check = []string{cmd}
	}
	switch platform {
	case "windows":
		s.name, s.noun = "windows_native", "Windows configuration"
		s.owner = "Group Policy or MDM where the setting is managed (check with gpresult /h); otherwise local configuration."
		s.privilege = "Administrator to change."
		s.confirm = "Compare the output with the requirement, using the same user and elevation each time."
		s.backup, s.rollback = "Record the current setting, or export the key or policy, before changing it.", "Restore the recorded setting through the same tool."
		s.reload = "Refresh policy, or restart the affected service or computer where Windows requires it."
	case "darwin":
		s.name, s.noun = "macos_native", "macOS configuration"
		s.owner = "A management profile where the setting is managed; otherwise local System Settings."
		s.privilege = "Administrator to change."
		s.confirm = "Compare the output with the requirement. Output can differ for managed and local settings."
		s.backup, s.rollback = "Record the current setting before changing it.", "Restore the recorded setting through the same tool or profile."
		s.reload = "Restart the affected service, or log out, where the setting requires it."
	default:
		s.name, s.noun = "linux_native", "Linux configuration"
		s.owner = "The owning configuration files, or the configuration management that writes them."
		s.privilege = "root to change."
		s.confirm = "Compare the output with the requirement. Check drop-in files and runtime overrides."
		s.backup, s.rollback = "Copy the files, or record the runtime value, before changing it.", "Restore the copy or recorded value and reload the service."
		s.reload = "Reload or restart the affected service."
	}
	s.target = setting
	s.effects = "Affects users and services that rely on the current behavior."
	return s
}

// looksLikeCommand keeps prose in a registry Verification field from being
// offered as something to run.
func looksLikeCommand(s, platform string) bool {
	if s == "" || strings.HasPrefix(s, "Verify ") || strings.HasPrefix(s, "Review ") || strings.HasPrefix(s, "Check ") || strings.HasPrefix(s, "Confirm ") || strings.HasPrefix(s, "Inspect ") {
		return false
	}
	first, _, _ := strings.Cut(s, " ")
	if platform == "windows" {
		return strings.Contains(first, "-") || strings.HasPrefix(first, "(") || strings.HasPrefix(first, "$") || strings.HasPrefix(first, "[") || isLower(first)
	}
	return isLower(first) || strings.HasPrefix(first, "/")
}

func isLower(word string) bool {
	return word != "" && word == strings.ToLower(word)
}

// unitOf names the unit implied by an observation key suffix.
func unitOf(key string) string {
	switch {
	case strings.HasSuffix(key, "_sec"), strings.HasSuffix(key, "_seconds"):
		return "seconds"
	case strings.HasSuffix(key, "_min"), strings.HasSuffix(key, "_minutes"):
		return "minutes"
	case strings.HasSuffix(key, "_hours"):
		return "hours"
	case strings.HasSuffix(key, "_days"):
		return "days"
	case strings.HasSuffix(key, "_percent"), strings.HasSuffix(key, "_pct"):
		return "percent"
	}
	return ""
}

func labelOf(key string) string {
	parts := strings.Split(key, ".")
	if n := len(parts); n > 2 {
		parts = parts[n-2:]
	}
	return strings.ReplaceAll(strings.Join(parts, " "), "_", " ")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}
