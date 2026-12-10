package update

import (
	"context"
	"fmt"
	"strings"
)

type apkUpdater struct {
	env Env
}

func (u apkUpdater) Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error) {
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		Source:         "Alpine APK repository",
		MetadataCached: !opts.Refresh,
		RequiresRoot:   u.env.EUID != 0,
	}

	// Respect /etc/apk/world version pins (e.g., lasa=0.2.2 or lasa<0.3.0).
	if pinned, spec := u.worldPin(); pinned {
		res.Status = StatusHeld
		res.Detail = fmt.Sprintf("package lasa is pinned in /etc/apk/world (%s)", spec)
		res.NextStep = "Update or remove the version constraint in /etc/apk/world before upgrading."
		return res, nil
	}

	if opts.Refresh {
		cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "apk", []string{"update"})
		if err != nil {
			res.Status = StatusError
			res.Detail = err.Error()
			return res, nil
		}
		out, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true})
		if err != nil {
			res.Status = StatusError
			res.Detail = classifyPMError("apk update", fmt.Errorf("%w: %s", err, strings.TrimSpace(out.Stderr))).Error()
			return res, nil
		}
		res.MetadataCached = false
	}

	out, err := u.env.Runner.Run(ctx, "apk", []string{"policy", "lasa"}, RunOptions{})
	if err != nil || out.ExitCode != 0 {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("could not inspect APK policy: %s", strings.TrimSpace(out.Stderr))
		return res, nil
	}

	cand := parseAPKPolicyLatest(out.Stdout)
	res.PlannedCommands = u.plannedCommands()
	if cand == "" {
		res.Status = StatusUnavailable
		res.Detail = "no installable lasa candidate found in configured Alpine APK repositories"
		res.NextStep = "Check /etc/apk/repositories and run sudo apk update."
		return res, nil
	}
	res.AvailableVersion = cand

	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseVersion(cand)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		res.Status = StatusUpToDate
		if res.MetadataCached {
			res.Detail = "up to date according to local APK cache (use --refresh or sudo apk update to fetch fresh indexes)"
		} else {
			res.Detail = "already up to date"
		}
		return res, nil
	}

	res.Status = StatusUpdateAvailable
	res.UpdateAvailable = true
	res.Detail = fmt.Sprintf("APK repository offers %s", cand)
	return res, nil
}

func (u apkUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	if pinned, spec := u.worldPin(); pinned {
		return fmt.Errorf("package lasa is pinned in /etc/apk/world (%s); refusing to override pin", spec)
	}
	cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "apk", []string{"update"})
	if err != nil {
		return err
	}
	if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
		return classifyPMError("apk update", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
	}
	cmd, args, err = prefixSudo(u.env.Runner, u.env.EUID, "apk", []string{"upgrade", "lasa"})
	if err != nil {
		return err
	}
	if res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true}); err != nil {
		return classifyPMError("apk upgrade lasa", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
	}
	return nil
}

func (u apkUpdater) worldPin() (bool, string) {
	if u.env.ReadFile == nil {
		return false, ""
	}
	raw, err := u.env.ReadFile("/etc/apk/world")
	if err != nil {
		return false, ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		spec := strings.TrimSpace(line)
		if strings.HasPrefix(spec, "lasa=") || strings.HasPrefix(spec, "lasa<") || strings.HasPrefix(spec, "lasa~") {
			return true, spec
		}
	}
	return false, ""
}

func parseAPKPolicyLatest(out string) string {
	var best Version
	var bestRaw string
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasSuffix(trimmed, ":") || strings.Contains(trimmed, " ") {
			continue
		}
		verStr := strings.TrimSuffix(trimmed, ":")
		v, err := ParseVersion(verStr)
		if err != nil {
			continue
		}
		if bestRaw == "" || v.Compare(best) > 0 {
			best = v
			bestRaw = verStr
		}
	}
	return bestRaw
}

func (u apkUpdater) plannedCommands() []string {
	prefix := ""
	if u.env.EUID != 0 {
		prefix = "sudo "
	}
	return []string{
		prefix + "apk update",
		prefix + "apk upgrade lasa",
	}
}
