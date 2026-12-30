package update

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type homebrewUpdater struct {
	env Env
}

func (u homebrewUpdater) Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error) {
	formula := nonEmpty(inst.HomebrewFormula, "jasonachkar/lasa/lasa")
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		Source:         "Homebrew (" + formula + ")",
		MetadataCached: !opts.Refresh,
	}

	if u.env.EUID == 0 {
		res.Status = StatusUnsupported
		res.Detail = "Homebrew must not be run as root"
		res.NextStep = fmt.Sprintf("Re-run lasa update as the non-root user that owns Homebrew, or run: brew upgrade %s", formula)
		return res, nil
	}
	if !validBrewFormula(formula) {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("invalid Homebrew formula %q", formula)
		return res, nil
	}

	if opts.Refresh {
		out, err := u.env.Runner.Run(ctx, "brew", []string{"update"}, RunOptions{
			ExtraEnv: []string{"HOMEBREW_NO_AUTO_UPDATE=1"},
		})
		if err != nil || out.ExitCode != 0 {
			res.Status = StatusError
			res.Detail = fmt.Sprintf("brew update failed: %s", strings.TrimSpace(out.Stderr))
			return res, nil
		}
		res.MetadataCached = false
	}

	out, err := u.env.Runner.Run(ctx, "brew", []string{"info", "--json=v2", formula}, RunOptions{
		ExtraEnv: []string{"HOMEBREW_NO_AUTO_UPDATE=1"},
	})
	if err != nil || out.ExitCode != 0 {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("could not inspect Homebrew formula %s: %s", formula, strings.TrimSpace(out.Stderr))
		return res, nil
	}

	stable, pinned, err := parseBrewFormulaInfo(out.Stdout)
	if err != nil || stable == "" {
		res.Status = StatusUnavailable
		res.Detail = fmt.Sprintf("could not determine stable version for Homebrew formula %s", formula)
		return res, nil
	}
	if pinned {
		res.Status = StatusHeld
		res.AvailableVersion = stable
		res.Detail = fmt.Sprintf("Homebrew formula %s is pinned", formula)
		res.NextStep = fmt.Sprintf("Run brew unpin %s before updating.", formula)
		return res, nil
	}

	res.AvailableVersion = stable
	res.PlannedCommands = []string{
		"brew update",
		"brew upgrade " + formula,
	}

	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseVersion(stable)
	if errCur == nil && errCand == nil && candV.Compare(curV) <= 0 {
		res.Status = StatusUpToDate
		if res.MetadataCached {
			res.Detail = "up to date according to local Homebrew tap (use --refresh or brew update to check upstream)"
		} else {
			res.Detail = "already up to date"
		}
		return res, nil
	}

	res.Status = StatusUpdateAvailable
	res.UpdateAvailable = true
	res.Detail = fmt.Sprintf("Homebrew formula %s offers %s", formula, stable)
	return res, nil
}

func (u homebrewUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	if u.env.EUID == 0 {
		return fmt.Errorf("refusing to run Homebrew as root; re-run lasa update as the Homebrew owner")
	}
	if check.Status == StatusHeld {
		return fmt.Errorf("formula %s is pinned in Homebrew; refusing to override pin", nonEmpty(inst.HomebrewFormula, "jasonachkar/lasa/lasa"))
	}
	formula := nonEmpty(inst.HomebrewFormula, "jasonachkar/lasa/lasa")
	if !validBrewFormula(formula) {
		return fmt.Errorf("invalid Homebrew formula %q", formula)
	}
	if out, err := u.env.Runner.Run(ctx, "brew", []string{"update"}, RunOptions{}); err != nil || out.ExitCode != 0 {
		if err != nil {
			return fmt.Errorf("brew update failed: %w: %s", err, strings.TrimSpace(out.Stderr))
		}
		return fmt.Errorf("brew update failed (exit %d): %s", out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	// Upgrade ONLY the LASA formula — never run a full `brew upgrade`.
	if out, err := u.env.Runner.Run(ctx, "brew", []string{"upgrade", formula}, RunOptions{
		ExtraEnv: []string{"HOMEBREW_NO_AUTO_UPDATE=1"},
	}); err != nil || out.ExitCode != 0 {
		if err != nil {
			return fmt.Errorf("brew upgrade %s failed: %w: %s", formula, err, strings.TrimSpace(out.Stderr))
		}
		return fmt.Errorf("brew upgrade %s failed (exit %d): %s", formula, out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	return nil
}

// validBrewFormula accepts only plain Homebrew formula or tap/formula names
// (e.g. "lasa" or "owner/tap/lasa"), blocking option injection and path tricks.
func validBrewFormula(s string) bool {
	if s == "" || len(s) > 128 || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) != 1 && len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '+' || c == '@'
			if !ok {
				return false
			}
		}
	}
	return true
}

func parseBrewFormulaInfo(raw string) (stable string, pinned bool, err error) {
	var payload struct {
		Formulae []struct {
			Versions struct {
				Stable string `json:"stable"`
			} `json:"versions"`
			Pinned bool `json:"pinned"`
		} `json:"formulae"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return "", false, err
	}
	if len(payload.Formulae) == 0 {
		return "", false, fmt.Errorf("empty brew formula list")
	}
	return payload.Formulae[0].Versions.Stable, payload.Formulae[0].Pinned, nil
}
