package update

import (
	"context"
	"fmt"
	"strings"
)

type rpmUpdater struct {
	env Env
}

func (u rpmUpdater) Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error) {
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		MetadataCached: !opts.Refresh,
		RequiresRoot:   u.env.EUID != 0,
	}

	switch inst.Method {
	case MethodRPMZypper:
		res.Source = "Zypper repository (lasa)"
		return u.checkZypper(ctx, inst, opts, res)
	case MethodRPMYUM:
		res.Source = "YUM repository (lasa)"
		return u.checkDNFOrYUM(ctx, "yum", inst, opts, res)
	default:
		res.Source = "DNF repository (lasa)"
		return u.checkDNFOrYUM(ctx, "dnf", inst, opts, res)
	}
}

func (u rpmUpdater) checkDNFOrYUM(ctx context.Context, tool string, inst Installation, opts CheckOptions, res CheckResult) (CheckResult, error) {
	// Respect dnf versionlock if configured.
	if locked, _ := u.isDNFVersionLocked(ctx, tool); locked {
		res.Status = StatusHeld
		res.Detail = fmt.Sprintf("package lasa is pinned by %s versionlock", tool)
		res.NextStep = fmt.Sprintf("Inspect locks with %s versionlock list before updating.", tool)
		return res, nil
	}

	args := []string{"check-update", "-q", "lasa"}
	if u.hasLasaRepoFile("/etc/yum.repos.d/lasa.repo") {
		if tool == "dnf" {
			args = []string{"check-update", "-q", "--repo=lasa", "lasa"}
		} else {
			args = []string{"check-update", "-q", "--disablerepo=*", "--enablerepo=lasa", "lasa"}
		}
	}
	if !opts.Refresh {
		args = append([]string{"--cacheonly"}, args...)
	} else {
		args = append([]string{"--refresh"}, args...)
	}

	cmd, runArgs := tool, args
	var err error
	if opts.Refresh && u.env.EUID != 0 {
		cmd, runArgs, err = prefixSudo(u.env.Runner, u.env.EUID, tool, args)
		if err != nil {
			res.Status = StatusError
			res.Detail = err.Error()
			return res, nil
		}
	}
	out, err := u.env.Runner.Run(ctx, cmd, runArgs, RunOptions{Privileged: opts.Refresh})
	// DNF/YUM check-update returns exit code 100 when updates are available, 0 when none.
	if err != nil && out.ExitCode != 100 {
		if !opts.Refresh && strings.Contains(strings.ToLower(out.Stderr), "cache") {
			res.Status = StatusUnavailable
			res.Detail = fmt.Sprintf("local %s cache has no metadata for lasa (use --refresh or sudo %s makecache)", tool, tool)
			res.PlannedCommands = u.plannedCommands(inst.Method)
			res.NextStep = fmt.Sprintf("Run lasa update --check --refresh or sudo %s upgrade lasa.", tool)
			return res, nil
		}
		res.Status = StatusError
		res.Detail = classifyPMError(tool+" check-update", fmt.Errorf("%w: %s", err, strings.TrimSpace(out.Stderr))).Error()
		return res, nil
	}

	res.PlannedCommands = u.plannedCommands(inst.Method)
	if out.ExitCode == 0 {
		res.Status = StatusUpToDate
		if res.MetadataCached {
			res.Detail = fmt.Sprintf("up to date according to local %s cache (use --refresh to query repository)", tool)
		} else {
			res.Detail = "already up to date"
		}
		return res, nil
	}

	cand := parseDNFCheckUpdate(out.Stdout)
	if cand == "" {
		res.Status = StatusUnavailable
		res.Detail = fmt.Sprintf("could not parse available lasa version from %s output", tool)
		return res, nil
	}
	res.AvailableVersion = cand
	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseVersion(cand)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		res.Status = StatusUpToDate
		res.Detail = fmt.Sprintf("installed version %s is at or newer than candidate %s", inst.Version, cand)
		return res, nil
	}
	res.Status = StatusUpdateAvailable
	res.UpdateAvailable = true
	res.Detail = fmt.Sprintf("%s repository offers %s", strings.ToUpper(tool), cand)
	return res, nil
}

func (u rpmUpdater) checkZypper(ctx context.Context, inst Installation, opts CheckOptions, res CheckResult) (CheckResult, error) {
	if locked, _ := u.isZypperLocked(ctx); locked {
		res.Status = StatusHeld
		res.Detail = "package lasa is locked in Zypper"
		res.NextStep = "Inspect locks with zypper locks before updating."
		return res, nil
	}

	if opts.Refresh {
		refArgs := []string{"--non-interactive", "refresh"}
		if u.hasLasaRepoFile("/etc/zypp/repos.d/lasa.repo") {
			refArgs = append(refArgs, "lasa")
		}
		cmd, runArgs, err := prefixSudo(u.env.Runner, u.env.EUID, "zypper", refArgs)
		if err != nil {
			res.Status = StatusError
			res.Detail = err.Error()
			return res, nil
		}
		refOut, err := u.env.Runner.Run(ctx, cmd, runArgs, RunOptions{Privileged: true})
		if err != nil {
			res.Status = StatusError
			res.Detail = classifyPMError("zypper refresh", fmt.Errorf("%w: %s", err, strings.TrimSpace(refOut.Stderr))).Error()
			return res, nil
		}
		res.MetadataCached = false
	}

	listArgs := []string{"--no-refresh", "list-updates"}
	if u.hasLasaRepoFile("/etc/zypp/repos.d/lasa.repo") {
		listArgs = append(listArgs, "-r", "lasa")
	}
	out, err := u.env.Runner.Run(ctx, "zypper", listArgs, RunOptions{})
	if err != nil {
		res.Status = StatusError
		res.Detail = classifyPMError("zypper list-updates", fmt.Errorf("%w: %s", err, strings.TrimSpace(out.Stderr))).Error()
		return res, nil
	}

	res.PlannedCommands = u.plannedCommands(MethodRPMZypper)
	cand := parseZypperUpdates(out.Stdout)
	if cand == "" {
		res.Status = StatusUpToDate
		if res.MetadataCached {
			res.Detail = "up to date according to local Zypper cache (use --refresh to query repository)"
		} else {
			res.Detail = "already up to date"
		}
		return res, nil
	}
	res.AvailableVersion = cand
	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseVersion(cand)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		res.Status = StatusUpToDate
		res.Detail = fmt.Sprintf("installed version %s is at or newer than candidate %s", inst.Version, cand)
		return res, nil
	}
	res.Status = StatusUpdateAvailable
	res.UpdateAvailable = true
	res.Detail = fmt.Sprintf("Zypper repository offers %s", cand)
	return res, nil
}

func (u rpmUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	if check.Status == StatusHeld {
		return fmt.Errorf("package lasa is locked; refusing to override administrator policy")
	}
	switch inst.Method {
	case MethodRPMZypper:
		refArgs := []string{"--non-interactive", "refresh"}
		updArgs := []string{"--non-interactive", "update", "lasa"}
		if u.hasLasaRepoFile("/etc/zypp/repos.d/lasa.repo") {
			refArgs = append(refArgs, "lasa")
			updArgs = []string{"--non-interactive", "update", "--repo", "lasa", "lasa"}
		}
		cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "zypper", refArgs)
		if err != nil {
			return err
		}
		if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
			return classifyPMError("zypper refresh", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
		}
		cmd, args, err = prefixSudo(u.env.Runner, u.env.EUID, "zypper", updArgs)
		if err != nil {
			return err
		}
		if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
			return classifyPMError("zypper update", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
		}
		return nil

	case MethodRPMYUM:
		updArgs := []string{"update", "-y", "lasa"}
		if u.hasLasaRepoFile("/etc/yum.repos.d/lasa.repo") {
			updArgs = []string{"update", "-y", "--disablerepo=*", "--enablerepo=lasa", "lasa"}
		}
		cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "yum", updArgs)
		if err != nil {
			return err
		}
		if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
			return classifyPMError("yum update", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
		}
		return nil

	default: // dnf
		updArgs := []string{"upgrade", "-y", "--refresh", "lasa"}
		if u.hasLasaRepoFile("/etc/yum.repos.d/lasa.repo") {
			updArgs = []string{"upgrade", "-y", "--refresh", "--repo=lasa", "lasa"}
		}
		cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "dnf", updArgs)
		if err != nil {
			return err
		}
		if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
			return classifyPMError("dnf upgrade", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
		}
		return nil
	}
}

func (u rpmUpdater) hasLasaRepoFile(path string) bool {
	if u.env.Stat == nil {
		return false
	}
	_, err := u.env.Stat(path)
	return err == nil
}

func (u rpmUpdater) isDNFVersionLocked(ctx context.Context, tool string) (bool, error) {
	res, err := u.env.Runner.Run(ctx, tool, []string{"versionlock", "list"}, RunOptions{})
	if err != nil || res.ExitCode != 0 {
		return false, err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "lasa-") || strings.Contains(trimmed, ":lasa-") {
			return true, nil
		}
	}
	return false, nil
}

func (u rpmUpdater) isZypperLocked(ctx context.Context) (bool, error) {
	res, err := u.env.Runner.Run(ctx, "zypper", []string{"locks"}, RunOptions{})
	if err != nil || res.ExitCode != 0 {
		return false, err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		parts := strings.Split(line, "|")
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) == "lasa" {
			return true, nil
		}
	}
	return false, nil
}

func parseDNFCheckUpdate(out string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "lasa" || strings.HasPrefix(fields[0], "lasa.")) {
			return fields[1]
		}
	}
	return ""
}

func parseZypperUpdates(out string) string {
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(line, "|")
		// All-repos format:   S | Repository | Name | Current Version | Available Version | Arch
		if len(parts) >= 6 && strings.TrimSpace(parts[2]) == "lasa" {
			return strings.TrimSpace(parts[4])
		}
		// Single-repo (-r) format: S | Name | Current Version | Available Version | Arch
		if len(parts) >= 5 && strings.TrimSpace(parts[1]) == "lasa" {
			return strings.TrimSpace(parts[3])
		}
	}
	return ""
}

func (u rpmUpdater) plannedCommands(method Method) []string {
	prefix := ""
	if u.env.EUID != 0 {
		prefix = "sudo "
	}
	switch method {
	case MethodRPMZypper:
		if u.hasLasaRepoFile("/etc/zypp/repos.d/lasa.repo") {
			return []string{prefix + "zypper --non-interactive refresh lasa", prefix + "zypper --non-interactive update --repo lasa lasa"}
		}
		return []string{prefix + "zypper --non-interactive refresh", prefix + "zypper --non-interactive update lasa"}
	case MethodRPMYUM:
		if u.hasLasaRepoFile("/etc/yum.repos.d/lasa.repo") {
			return []string{prefix + "yum update -y --disablerepo=* --enablerepo=lasa lasa"}
		}
		return []string{prefix + "yum update -y lasa"}
	default:
		if u.hasLasaRepoFile("/etc/yum.repos.d/lasa.repo") {
			return []string{prefix + "dnf upgrade -y --refresh --repo=lasa lasa"}
		}
		return []string{prefix + "dnf upgrade -y --refresh lasa"}
	}
}
