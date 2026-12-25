# Publishing LASA releases

[Maintainer index](README.md) · [Licensing](distribution.md) · [Customer installation](../customer/installation.md)

## Overview: fully automated release lifecycle

Normal LASA releases require **no manual version edits, no release PRs, no manual tag creation, and no recurring deployment approvals**. When a pull request passes required checks and squash-merges into protected `main`:

1. `Linux verification` (`.github/workflows/ci.yml`) and `CodeQL` (`.github/workflows/codeql.yml`) run on the merged `main` commit.
2. On successful completion of `Linux verification`, `.github/workflows/release.yml` runs automatically via a hardened `workflow_run` trigger (restricted to `push` events on `main` from `jasonachkar/lasa`'s `.github/workflows/ci.yml` — never PRs or forks, and never downloading artifacts from the triggering run).
3. The unprivileged `plan` job evaluates all commits and changed paths since the latest published stable release via `scripts/release/plan.py` and chooses one of three actions:
   - `release`: build, verify, attest, tag, and publish a new (or resumed) release across GitHub Releases, APT, RPM, Arch, Alpine (when configured), Homebrew, `install.sh`, `releases/stable.json(.asc)`, and versioned Astro Starlight documentation.
   - `docs-only`: rebuild and publish only the Astro Starlight site for the currently deployed scanner version without rebuilding binaries, creating tags, or loading signing keys.
   - `none`: internal, test-only, or already-published commits perform no publication.

## Automatic versioning policy and release eligibility

`scripts/release/plan.py` compares the verified `main` commit against the highest numerically published stable release (never relying on lexicographical ordering or GitHub API list order). It inspects **all accumulated changes** since the previous published release so changes from an earlier failed release are never lost behind a later docs merge.

| Change category | PR label override | Version bump | Binary release |
| --- | --- | --- | --- |
| Bug fix, security patch, performance fix, non-breaking terminal/HTML UI improvement, compatible runtime dependency update | `release:patch` | Patch | Yes |
| New CLI command, new backwards-compatible scanner/updater capability, new Linux distribution family, `feat:` commit | `release:minor` | Minor | Yes |
| Breaking public contract or CLI change (`BREAKING CHANGE:` / `!:`) | `release:major` | Pre-1.0 (`0.x`): Minor (or `1.0.0` with `release:major`); `>=1.0.0`: Major | Yes |
| Website or customer docs only (`docs-site/`, `docs/customer/`) | — | Preserves current version | No (`docs-only` publish) |
| Tests, maintainer docs, CI/workflow maintenance | `release:none` | None | No (`none`) |

- **Release notes**: `scripts/release/notes.py` generates sanitized customer-facing Markdown notes organized into `Breaking changes`, `Added`, `Improved`, `Fixed`, `Security`, `Deprecated`, and `Maintenance` from `## Unreleased` entries and reviewed merged PRs/commits since the previous release. HTML tags, control characters, secret patterns, and internal CI noise are stripped; empty release notes are rejected.
- **Single source of truth**: The planned version flows explicitly into `make packages`, `lasa version`, DEB/RPM/Arch/APK metadata, SBOMs, `SHA256SUMS`, `Formula/lasa.rb`, `releases/stable.json(.asc)`, and documentation `versions.json` / `build-info.json`, verified by `scripts/release/verify-version-consistency.py`.
- **Apple Silicon releases** include the `darwin-arm64` binary and tarball. During the [temporary macOS verification policy](ci-security.md#temporary-macos-verification-policy), the release gate requires portable tests and a Darwin cross-build in Docker. Native execution is optional. The release job still rebuilds, packages, scans and verifies the macOS assets alongside the other targets.

## Security architecture, credentials, and rulesets

### Job and credential isolation

- **`plan`, `build`, and `build-docs-only`** run with read-only permissions and **zero environment secrets**. Go compilation, package generation, `npm ci --ignore-scripts`, and Astro Starlight builds all finish before any publishing credential is loaded.
- **`publish`** runs in the `release` environment (locked by GitHub's deployment branch policy to `main` only, `can_admins_bypass: false`). It re-verifies the exact `main` commit, canonical CI gate, CodeQL run, and `SHA256SUMS` before attesting provenance (`actions/attest-build-provenance`), minting a short-lived App token, creating the immutable `vX.Y.Z` tag, publishing the GitHub Release, and pushing signed package repositories + docs.
- **`publish-docs-only`** runs in the `release` environment with `permissions: {}` and receives **only** `DISTRIBUTION_DEPLOY_KEY` (never `APT_SIGNING_SUBKEY`, `ALPINE_SIGNING_KEY`, or `RELEASE_APP_PRIVATE_KEY`). `scripts/release/publish-docs-only.sh` asserts via `git diff --exit-code` that `apt/`, `rpm/`, `arch/`, `alpine/`, `Formula/`, `releases/`, `install.sh`, `install-apt.sh`, `CNAME`, and `.nojekyll` are untouched before pushing.

### Dedicated release identity (`LASA Release Automation` GitHub App)

Repository rulesets on `jasonachkar/lasa` enforce strict separation of duties:

| Ruleset | Target | Rules | Authorized bypass |
| --- | --- | --- | --- |
| `LASA main history integrity` (`28017227`) | `main` | deletion, non-FF, squash PR, `LASA verification gate`, `CodeQL` | **None** |
| `LASA owner-only branch writes` (`27697708`) | All branches | creation, update, deletion, non-FF | Owner only |
| `LASA owner-only non-release tags` (`28017230`) | Non-`v*` tags | creation, update, deletion | Owner only |
| `LASA release tag creation` (`27698918`) | `refs/tags/v*` | creation | Owner + `LASA Release Automation` App |
| `LASA release tag integrity` (`27698916`) | `refs/tags/v*` | update, deletion, non-FF | **None** |

`LASA Release Automation` is installed **only** on `jasonachkar/lasa` with `Contents: Read & write` and `Metadata: Read-only`. Because rulesets are enforced independently of App permissions, the App can create new `refs/tags/v*` tags and publish releases, but **cannot** push to `main`, create branches, create non-release tags, move or delete any `v*` tag, or change repository settings. Its private key (`RELEASE_APP_PRIVATE_KEY`) lives exclusively in the `main`-only `release` environment and is exchanged for a short-lived installation token via SHA-pinned `actions/create-github-app-token`.

### Removing recurring manual deployment approval

When `required_reviewers` is removed from the `release` environment via `scripts/release/bootstrap-automation.sh --remove-manual-approval`, routine releases publish without human clicks. Protection rests on:
- GitHub-enforced `main`-only deployment branch policy (`can_admins_bypass: false`).
- `LASA main history integrity` (no direct pushes; squash PRs must pass `LASA verification gate` + `CodeQL`; `.github/CODEOWNERS` covers `.github/`, `scripts/`, `deploy/`, `Makefile`, `go.mod`).
- Exact-SHA verification of `ci.yml` + `codeql.yml` and immutable OIDC build attestations.
- Immutable `v*` tag integrity (`bypass_actors: []`).

**Residual risk**: Without a human reviewer on the `release` environment (or an external GitHub Enterprise custom deployment protection rule), any PR merged into `main` that modifies `.github/workflows/release.yml` or `scripts/release/` and passes CI can execute with `release` environment secrets once on `main`. Mitigate this by reviewing every PR touching `.github/` or `scripts/` carefully and keeping the primary offline APT signing key off GitHub.

## One-time bootstrap configuration

### 1. Provision distribution and signing keys (already done for `jasonachkar/lasa`)

- `bash scripts/bootstrap-distribution.sh` creates or verifies the offline primary OpenPGP signing key and Pages config.
- `bash scripts/setup-ci-publishing.sh` creates the dedicated CI signing subkey (`APT_SIGNING_SUBKEY`) and `homebrew-lasa` deploy key (`DISTRIBUTION_DEPLOY_KEY`).
- `bash scripts/setup-alpine-signing.sh` (optional) bootstraps the RSA-4096 Alpine APK signing key (`ALPINE_SIGNING_KEY` secret + `deploy/alpine/` public key and SHA-256 pin).

### 2. Configure fully automated tagging and zero-click releases

Print the minimal GitHub App setup instructions:

```bash
bash scripts/release/bootstrap-automation.sh --print-app-instructions
```

After creating and installing `LASA Release Automation` on `jasonachkar/lasa`, run:

```bash
bash scripts/release/bootstrap-automation.sh \
  --app-id <APP_ID> \
  --app-key-file /path/to/lasa-release-automation.private-key.pem \
  --ensure-labels \
  --remove-manual-approval
```

Run a read-only security and readiness audit at any time:

```bash
bash scripts/release/bootstrap-automation.sh --verify-only
```

## Concurrency, partial failure recovery, and emergency controls

- **Concurrency**: `concurrency: { group: lasa-release, cancel-in-progress: false }` serializes all releases and docs-only updates so distribution metadata is never corrupted. If multiple PRs merge while a release is running, intermediate pending runs collapse into the latest verified `main` commit, whose planner compares against the last published release and bundles all accumulated changes together.
- **Idempotent retries**: Once `vX.Y.Z` is created on a commit, re-running failed jobs or dispatching `release.yml` with `version=X.Y.Z` reuses the exact commit and tag, verifies and reuses any already-uploaded GitHub Release assets, preserves published packages/docs when already current, and never allocates a duplicate version or moves an immutable tag.
- **Emergency release pause**:
  ```bash
  bash scripts/release/bootstrap-automation.sh --pause     # sets RELEASE_AUTOMATION_PAUSED=true
  bash scripts/release/bootstrap-automation.sh --unpause   # sets RELEASE_AUTOMATION_PAUSED=false
  ```
- **Manual dispatch / dry-run / recovery**:
  ```bash
  gh workflow run release.yml --repo jasonachkar/lasa --ref main -f mode=dry-run
  gh workflow run release.yml --repo jasonachkar/lasa --ref main -f mode=release -f version=X.Y.Z
  gh workflow run release.yml --repo jasonachkar/lasa --ref main -f mode=docs-only
  ```
- **Key rotation**: Run `bash scripts/setup-ci-publishing.sh --rotate` before the 2-year CI subkey expires (CI fails closed within 14 days of expiry). Rotate the `LASA Release Automation` App private key by generating a new PEM in GitHub App settings, running `bootstrap-automation.sh --app-id <ID> --app-key-file <NEW_PEM>`, and revoking the old key.

## Trust and storage summary

| Item | Location | Purpose |
| --- | --- | --- |
| Primary OpenPGP key | Owner offline machine | Root trust anchor (`93C97405D749DF2D46D803DD5A6DF1D212A34CA4`) |
| `APT_SIGNING_SUBKEY` | `release` environment secret | Signs APT, RPM, Arch metadata & `releases/stable.json.asc` |
| `ALPINE_SIGNING_KEY` | `release` environment secret (optional) | Signs Alpine `.apk` packages & `APKINDEX.tar.gz` |
| `DISTRIBUTION_DEPLOY_KEY` | `release` environment secret | Fast-forward SSH push to `jasonachkar/homebrew-lasa` |
| `RELEASE_APP_PRIVATE_KEY` | `release` environment secret | Mints short-lived token for `refs/tags/v*` creation only |
| `RELEASE_APP_ID`, `RELEASE_AUTOMATION_PAUSED`, `PUBLISHING_PROVIDER`, `APT_SIGNING_FINGERPRINT`, `APT_SIGNING_SUBKEY_FINGERPRINT`, `DISTRIBUTION_REPOSITORY`, `DISTRIBUTION_BRANCH`, `APT_REPOSITORY_URL`, `DOCS_SITE_URL` | Repository Actions variables | Non-secret release configuration & kill switch |

## Local testing and dry-run

```bash
VERSION=0.0.0 LASA_ALL_PACKAGES=1 make packages verify-packages
VERSION=0.0.0 make distribution-dry-run
python3 -I test/release-planner.py -v
bash test/release-automation.sh
bash test/release-security.sh
bash test/docs-only-publish.sh
LASA_DOCS_TEST_SITE=$(mktemp -d) bash test/docs.sh
```
