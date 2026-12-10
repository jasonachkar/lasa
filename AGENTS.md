# Working on LASA

Use `features/<short-description>` for feature branches and `bug/<short-description>` for fixes. Use kebab case for the suffix.

Follow the [customer-facing writing guide](CONTRIBUTING.md#customer-facing-copy) for docs, command output and report text. Use examples captured from LASA or label the input as a fixture.

Keep documentation artifacts out of commits. Run presentation checks locally and preserve the existing package, signing and release checks.

## Automated releases and versioning

Ordinary releases are fully automated after a validated PR merges into `main` and `Linux verification` completes successfully — do not manually edit version files, prepare release PRs, create tags, or manually dispatch `release.yml` for routine releases.

- **Version calculation**: `scripts/release/plan.py` compares the verified `main` commit against the last published stable release across all accumulated commits. It supports Conventional Commits, reviewed nonconventional PR titles, structural additions, and explicit PR labels (`release:patch`, `release:minor`, `release:major`, `release:none`). While `major == 0`, breaking changes bump minor unless labeled `release:major`.
- **Documentation-only changes**: PRs touching only `docs-site/` or `docs/customer/` republish the website for the current version without rebuilding binaries or bumping the scanner version.
- **Emergency pause and manual recovery**: Set `RELEASE_AUTOMATION_PAUSED=true` via `bash scripts/release/bootstrap-automation.sh --pause` to halt automated releases immediately. See [docs/maintainer/publishing.md](docs/maintainer/publishing.md) for one-time bootstrap, key rotation, and manual recovery procedures.
