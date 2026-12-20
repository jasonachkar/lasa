# Homebrew Core Eligibility Assessment

- **Package name availability**: `lasa` does not conflict with any formula in `homebrew-core` (distinct from `lhasa` and `lasi`).
- **Current distribution channel**: Official Homebrew tap `jasonachkar/lasa/lasa` (`brew install jasonachkar/lasa/lasa`), automatically updated from verified release metadata on every release. Supports Linux (amd64, arm64) and macOS (Apple Silicon only -- Intel is out of Apple's own support window; the formula's `on_macos`/`on_intel` block calls `odie` rather than silently installing a non-functional build). The formula is no longer `depends_on :linux`-only.
- **Homebrew Core requirements**:
  - `homebrew-core` enforces notability criteria (typically >= 75 GitHub stars, >= 30 forks, or >= 30 watchers, plus stable release history and active maintenance) and builds formulas from source rather than prebuilt binaries.
  - This tap ships prebuilt binaries via `url`/`sha256`, not source builds -- fine for a personal tap (no Gatekeeper quarantine applies to a `curl`-fetched, non-browser-downloaded binary), but `homebrew-core` requires building from source, which LASA's formula does not yet do.
- **Recommended path**: Continue shipping via `jasonachkar/lasa/lasa` until the repository satisfies `homebrew-core`'s notability criteria, then open a source-build formula PR against `Homebrew/homebrew-core` using `brew audit --new --strict --online lasa`.
