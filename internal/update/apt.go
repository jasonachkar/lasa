package update

import (
	"context"
	"fmt"
	"strings"
)

const aptSourceFile = "/etc/apt/sources.list.d/lasa.list"

type aptUpdater struct {
	env Env
}

func (u aptUpdater) Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error) {
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		Source:         "APT repository",
		MetadataCached: !opts.Refresh,
	}

	// Confirm package hold state before suggesting an upgrade.
	if held, err := u.isHeld(ctx); err == nil && held {
		res.Status = StatusHeld
		res.Detail = "package lasa is held in APT (apt-mark hold)"
		res.NextStep = "Run sudo apt-mark unhold lasa before updating, or leave it held per local policy."
		return res, nil
	}

	if opts.Refresh {
		if err := u.refresh(ctx); err != nil {
			res.Status = StatusError
			res.Detail = fmt.Sprintf("could not refresh APT metadata: %v", err)
			res.NextStep = "Check network access and run sudo apt-get update."
			return res, nil
		}
		res.MetadataCached = false
	}

	installed, candidate, origin, err := u.policy(ctx)
	if err != nil {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("could not inspect APT package policy: %v", err)
		res.NextStep = "Run apt-cache policy lasa to inspect repository configuration."
		return res, nil
	}
	if installed != "" {
		res.CurrentVersion = installed
	}
	if origin != "" {
		res.Source = origin
	}

	if candidate == "" || candidate == "(none)" {
		res.Status = StatusUnavailable
		res.Detail = "no installable lasa candidate is available in configured APT repositories"
		res.NextStep = "Verify /etc/apt/sources.list.d/lasa.list and run sudo apt-get update."
		return res, nil
	}
	res.AvailableVersion = candidate
	res.PlannedCommands = u.plannedCommands()
	res.RequiresRoot = u.env.EUID != 0

	curV, errCur := ParseVersion(res.CurrentVersion)
	candV, errCand := ParseVersion(candidate)
	if errCur != nil || errCand != nil {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("could not compare APT versions %q and %q", res.CurrentVersion, candidate)
		return res, nil
	}

	switch candV.Compare(curV) {
	case 1:
		res.Status = StatusUpdateAvailable
		res.UpdateAvailable = true
		if res.MetadataCached {
			res.Detail = fmt.Sprintf("APT cache shows %s available (local metadata not refreshed)", candidate)
		} else {
			res.Detail = fmt.Sprintf("APT repository offers %s", candidate)
		}
	case 0:
		res.Status = StatusUpToDate
		if res.MetadataCached {
			res.Detail = "up to date according to local APT cache (use --refresh or sudo apt-get update to fetch fresh metadata)"
		} else {
			res.Detail = "already up to date"
		}
	default:
		res.Status = StatusUpToDate
		res.Detail = fmt.Sprintf("installed version %s is newer than APT candidate %s (downgrade refused)", res.CurrentVersion, candidate)
	}
	return res, nil
}

func (u aptUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	if check.Status == StatusHeld {
		return fmt.Errorf("package lasa is held in APT; refusing to override administrator hold")
	}
	if err := u.refresh(ctx); err != nil {
		return classifyPMError("apt-get update", err)
	}
	// Re-check policy after refresh so we never downgrade or bypass holds.
	if held, err := u.isHeld(ctx); err == nil && held {
		return fmt.Errorf("package lasa is held in APT; refusing to override administrator hold")
	}
	installed, candidate, _, err := u.policy(ctx)
	if err != nil {
		return fmt.Errorf("inspect APT policy after refresh: %w", err)
	}
	curV, errCur := ParseVersion(nonEmpty(installed, inst.Version))
	candV, errCand := ParseVersion(candidate)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		return nil
	}

	cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "apt-get", []string{
		"install", "--only-upgrade", "-y", "lasa",
	})
	if err != nil {
		return err
	}
	res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true})
	if err != nil {
		return classifyPMError("apt-get install", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
	}
	return nil
}

func (u aptUpdater) refresh(ctx context.Context) error {
	updateArgs := []string{"update", "-o", "APT::Update::Error-Mode=any"}
	if u.env.Stat != nil {
		if _, err := u.env.Stat(aptSourceFile); err == nil {
			updateArgs = []string{
				"update",
				"-o", "Dir::Etc::sourcelist=" + aptSourceFile,
				"-o", "Dir::Etc::sourceparts=-",
				"-o", "APT::Get::List-Cleanup=0",
				"-o", "APT::Update::Error-Mode=any",
			}
		}
	}
	cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "apt-get", updateArgs)
	if err != nil {
		return err
	}
	res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true})
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (u aptUpdater) isHeld(ctx context.Context) (bool, error) {
	if _, err := u.env.Runner.LookPath("apt-mark"); err != nil {
		return false, err
	}
	res, err := u.env.Runner.Run(ctx, "apt-mark", []string{"showhold", "lasa"}, RunOptions{})
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) == "lasa" {
			return true, nil
		}
	}
	return false, nil
}

func (u aptUpdater) policy(ctx context.Context) (installed, candidate, origin string, err error) {
	res, err := u.env.Runner.Run(ctx, "apt-cache", []string{"policy", "lasa"}, RunOptions{})
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr))
	}
	return parseAPTPolicy(res.Stdout), parseAPTCandidate(res.Stdout), parseAPTOrigin(res.Stdout), nil
}

func parseAPTPolicy(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(trimmed, "Installed:"); ok {
			v := strings.TrimSpace(val)
			if v != "(none)" {
				return v
			}
		}
	}
	return ""
}

func parseAPTCandidate(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(trimmed, "Candidate:"); ok {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func parseAPTOrigin(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "lasa.secureobs.com") || strings.Contains(trimmed, "http://") || strings.Contains(trimmed, "https://") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	}
	return ""
}

func (u aptUpdater) plannedCommands() []string {
	prefix := ""
	if u.env.EUID != 0 {
		prefix = "sudo "
	}
	if u.env.Stat != nil {
		if _, err := u.env.Stat(aptSourceFile); err == nil {
			return []string{
				prefix + "apt-get update -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/lasa.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0",
				prefix + "apt-get install --only-upgrade -y lasa",
			}
		}
	}
	return []string{
		prefix + "apt-get update",
		prefix + "apt-get install --only-upgrade -y lasa",
	}
}

func classifyPMError(op string, err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "could not get lock") || strings.Contains(msg, "unable to lock") || strings.Contains(msg, "is locked"):
		return fmt.Errorf("%s blocked by package-manager lock: wait for the active package transaction to finish and retry (%w)", op, err)
	case strings.Contains(msg, "gpg") || strings.Contains(msg, "signature") || strings.Contains(msg, "not signed") || strings.Contains(msg, "public key"):
		return fmt.Errorf("%s rejected repository signature verification: %w", op, err)
	case strings.Contains(msg, "permission denied") || strings.Contains(msg, "are you root") || strings.Contains(msg, "root privileges"):
		return fmt.Errorf("%s requires root privileges: %w", op, err)
	default:
		return fmt.Errorf("%s failed: %w", op, err)
	}
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
