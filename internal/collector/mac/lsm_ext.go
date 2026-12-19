//go:build linux

package mac

import (
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectExtendedLSMs inspects stacked Linux Security Modules beyond AppArmor
// and SELinux: Landlock, Yama, Smack, TOMOYO, BPF LSM, SafeSetID, LoadPin, IPE,
// and kernel lockdown mode (/sys/kernel/security/lockdown).
func (c Collector) collectExtendedLSMs(b *domain.Batch, lsmList string, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "mac", st, at))
	}

	if lsmList != "" {
		active := map[string]bool{}
		for _, tok := range strings.Split(lsmList, ",") {
			active[strings.ToLower(strings.TrimSpace(tok))] = true
		}
		fact("mac.landlock_enabled", bool01(active["landlock"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.yama_enabled", bool01(active["yama"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.bpf_lsm_enabled", bool01(active["bpf"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.smack_enabled", bool01(active["smack"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.tomoyo_enabled", bool01(active["tomoyo"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.safesetid_enabled", bool01(active["safesetid"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.loadpin_enabled", bool01(active["loadpin"]), "/sys/kernel/security/lsm", domain.Observed)
		fact("mac.ipe_enabled", bool01(active["ipe"]), "/sys/kernel/security/lsm", domain.Observed)
	}

	if raw, err := c.Root.Read("sys/kernel/security/lockdown"); err == nil {
		txt := strings.TrimSpace(string(raw))
		mode := parseBracketedMode(txt)
		if mode != "" {
			fact("mac.lockdown_mode", mode, "/sys/kernel/security/lockdown", domain.Observed)
		}
	}
}

func parseBracketedMode(raw string) string {
	start := strings.Index(raw, "[")
	end := strings.Index(raw, "]")
	if start >= 0 && end > start+1 {
		return strings.TrimSpace(raw[start+1 : end])
	}
	return strings.TrimSpace(raw)
}
