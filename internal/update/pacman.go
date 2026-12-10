package update

import (
	"context"
	"fmt"
	"strings"
)

const pacmanLockFile = "/var/lib/pacman/db.lck"

type pacmanUpdater struct {
	env Env
}

func (u pacmanUpdater) Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error) {
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		Source:         "Pacman repository (lasa)",
		MetadataCached: true,
		RequiresRoot:   u.env.EUID != 0,
	}

	if u.env.Stat != nil {
		if _, err := u.env.Stat(pacmanLockFile); err == nil {
			res.Status = StatusLocked
			res.Detail = "pacman database lock is active (/var/lib/pacman/db.lck)"
			res.NextStep = "Wait for the running pacman operation to finish before updating."
			return res, nil
		}
	}

	// Query local sync database without running pacman -Sy (which causes unsafe partial upgrades on Arch).
	out, err := u.env.Runner.Run(ctx, "pacman", []string{"-Si", "lasa"}, RunOptions{})
	if err != nil || out.ExitCode != 0 {
		res.Status = StatusUnavailable
		res.Detail = "lasa was not found in the local pacman sync database"
		res.NextStep = "Ensure the [lasa] repository is configured in /etc/pacman.conf and run sudo pacman -Syu."
		return res, nil
	}
	cand := parsePacmanField(out.Stdout, "Version")
	repo := parsePacmanField(out.Stdout, "Repository")
	if repo != "" {
		res.Source = fmt.Sprintf("Pacman repository [%s]", repo)
	}
	if cand == "" {
		res.Status = StatusUnavailable
		res.Detail = "could not determine candidate version from pacman -Si lasa"
		return res, nil
	}
	res.AvailableVersion = cand

	// Check whether other system packages also have pending upgrades.
	pendingOthers := u.otherPendingPackages(ctx)

	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseVersion(cand)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		res.Status = StatusUpToDate
		res.Detail = "up to date according to local pacman sync database; run sudo pacman -Syu when refreshing Arch repositories"
		return res, nil
	}

	res.Status = StatusUpdateAvailable
	res.UpdateAvailable = true
	if pendingOthers > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d other system packages have pending updates; Arch Linux does not support partial upgrades", pendingOthers))
		res.Detail = fmt.Sprintf("pacman sync database offers lasa %s alongside %d other system updates", cand, pendingOthers)
		res.NextStep = "Run sudo pacman -Syu to perform a supported full Arch system upgrade."
		res.PlannedCommands = []string{"sudo pacman -Syu"}
		return res, nil
	}
	prefix := ""
	if u.env.EUID != 0 {
		prefix = "sudo "
	}
	res.Detail = fmt.Sprintf("pacman sync database offers lasa %s", cand)
	res.PlannedCommands = []string{prefix + "pacman -S --needed --noconfirm lasa"}
	return res, nil
}

func (u pacmanUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	if u.env.Stat != nil {
		if _, err := u.env.Stat(pacmanLockFile); err == nil {
			return fmt.Errorf("pacman database is locked (%s); wait for the active transaction to finish", pacmanLockFile)
		}
	}
	// Never execute a full system upgrade silently, and never run `pacman -Sy lasa`
	// which puts Arch into an unsupported partial-upgrade state.
	if pending := u.otherPendingPackages(ctx); pending > 0 {
		return fmt.Errorf("cannot safely perform a LASA-only pacman upgrade while %d other system packages are pending; run `sudo pacman -Syu` directly to avoid an unsupported Arch partial upgrade", pending)
	}
	cmd, args, err := prefixSudo(u.env.Runner, u.env.EUID, "pacman", []string{"-S", "--needed", "--noconfirm", "lasa"})
	if err != nil {
		return err
	}
	res, err := u.env.Runner.Run(ctx, cmd, args, RunOptions{Privileged: true})
	if err != nil {
		return classifyPMError("pacman -S lasa", fmt.Errorf("%w: %s", err, strings.TrimSpace(res.Stderr)))
	}
	return nil
}

func (u pacmanUpdater) otherPendingPackages(ctx context.Context) int {
	out, err := u.env.Runner.Run(ctx, "pacman", []string{"-Qu"}, RunOptions{})
	if err != nil && out.ExitCode != 0 {
		return 0
	}
	count := 0
	for _, line := range strings.Split(out.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] != "lasa" {
			count++
		}
	}
	return count
}

func parsePacmanField(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
