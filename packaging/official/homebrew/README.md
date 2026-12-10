# Homebrew Core Eligibility Assessment

- **Package name availability**: `lasa` does not conflict with any formula in `homebrew-core` (distinct from `lhasa` and `lasi`).
- **Current distribution channel**: Official Linux Homebrew tap `jasonachkar/lasa/lasa` (`brew install jasonachkar/lasa/lasa`), automatically updated from verified release metadata on every release.
- **Homebrew Core requirements**:
  - `homebrew-core` enforces notability criteria (typically >= 75 GitHub stars, >= 30 forks, or >= 30 watchers, plus stable release history and active maintenance) and builds formulas from source rather than prebuilt binaries.
  - Formulas with `depends_on :linux` are accepted in `homebrew-core` when the tool is genuinely Linux-only (which LASA is), provided bottles build cleanly on Homebrew's Linux CI runners.
- **Recommended path**: Continue shipping via `jasonachkar/lasa/lasa` until the repository satisfies `homebrew-core`'s notability criteria, then open a source-build formula PR against `Homebrew/homebrew-core` using `brew audit --new --strict --online lasa`.
