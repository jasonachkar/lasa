#!/usr/bin/env python3
"""Deterministic semantic version planner and release eligibility engine for LASA.

Computes whether a verified main-branch commit requires:
  - action="release":   build, sign, tag, and publish a new (or resumed) release
  - action="docs-only": republish the Astro Starlight site for the current release
  - action="none":      no publication needed

All version comparisons use strict numeric SemVer tuples (major, minor, patch).
Untrusted commit messages, PR titles, PR bodies, and labels are parsed purely as
data with zero shell evaluation.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import sys
from typing import Any

SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
TAG_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
CHANGELOG_HEADING_RE = re.compile(
    r"^## (0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*) — .+ \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$"
)
CONV_HEADER_RE = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\([^)]*\))?(?P<bang>!)?:\s*(?P<desc>.+)$")
BREAKING_FOOTER_RE = re.compile(r"(?m)^BREAKING[- ]CHANGE:\s*\S+")
PR_NUM_RE = re.compile(r"\(#([0-9]+)\)\s*$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

# Paths whose modification affects distributed binaries, packages, or installers.
RELEASE_PREFIXES = (
    "cmd/",
    "internal/",
    "rules/",
    "deploy/",
    "bpf/",
    "packaging/rpm/",
    "packaging/arch/",
    "packaging/alpine/",
    "schemas/",
)
RELEASE_EXACT = {
    "go.mod",
    "go.sum",
    "Makefile",
    "tools/dependencies.allow",
    "scripts/package-release.sh",
    "scripts/package-rpm.sh",
    "scripts/package-arch.sh",
    "scripts/package-alpine.sh",
    "scripts/package-notices.sh",
    "scripts/repo-rpm.sh",
    "scripts/repo-arch.sh",
    "scripts/repo-alpine.sh",
    "scripts/install-apt-body.sh",
    "scripts/install-body.sh",
    "scripts/publish-distribution.sh",
    "scripts/generate-release-manifest.py",
    "scripts/verify-packages.sh",
}

# Paths whose modification affects only the documentation website (no binary rebuild).
DOCS_PREFIXES = (
    "docs-site/",
    "docs/customer/",
)
DOCS_EXACT = {
    "scripts/prepare-docs.py",
    "scripts/publish-docs.sh",
}

BUMP_RANK = {"none": 0, "patch": 1, "minor": 2, "major": 3}


class PlanError(Exception):
    """Raised when version allocation or tag integrity checks fail."""


def parse_semver(raw: str) -> tuple[int, int, int]:
    m = SEMVER_RE.fullmatch(raw.strip())
    if not m:
        raise PlanError(f"Invalid semantic version: {raw!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def format_semver(ver: tuple[int, int, int]) -> str:
    return f"{ver[0]}.{ver[1]}.{ver[2]}"


def _git_bin() -> str:
    path = shutil.which("git")
    if not path:
        raise PlanError("git executable not found on PATH")
    return path


def git(repo: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
        [_git_bin(), "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise PlanError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def resolve_commit(repo: Path, ref: str) -> str:
    sha = git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    if not HEX40_RE.fullmatch(sha):
        raise PlanError(f"Expected a 40-hex commit SHA for {ref!r}, got {sha!r}")
    return sha


def is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    proc = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
        [_git_bin(), "-C", str(repo), "merge-base", "--is-ancestor", ancestor, descendant],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def list_version_tags(repo: Path) -> dict[tuple[int, int, int], str]:
    """Return mapping of numeric semver -> peeled commit SHA for all vX.Y.Z tags."""
    out = git(
        repo,
        "for-each-ref",
        "--format=%(refname:short) %(objectname) %(*objectname)",
        "refs/tags/v*",
        check=False,
    )
    tags: dict[tuple[int, int, int], str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        m = TAG_RE.fullmatch(name)
        if not m:
            continue
        peeled = parts[2] if len(parts) >= 3 and parts[2] else parts[1]
        if HEX40_RE.fullmatch(peeled):
            tags[(int(m.group(1)), int(m.group(2)), int(m.group(3)))] = peeled
    return tags


def changelog_newest_version(repo: Path, commit: str) -> tuple[int, int, int] | None:
    proc = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
        [_git_bin(), "-C", str(repo), "show", f"{commit}:CHANGELOG.md"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        m = CHANGELOG_HEADING_RE.fullmatch(line.strip())
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def classify_path(path: str) -> str:
    """Return 'release', 'docs', or 'internal' for a repository-relative path."""
    p = path.strip()
    if p in RELEASE_EXACT or any(p.startswith(pref) for pref in RELEASE_PREFIXES):
        return "release"
    if p in DOCS_EXACT or any(p.startswith(pref) for pref in DOCS_PREFIXES):
        return "docs"
    return "internal"


def is_minor_structural_addition(status: str, path: str) -> bool:
    """Detect newly added CLI commands or distribution packaging families."""
    if not status.startswith("A"):
        return False
    if path.startswith("internal/cli/") and path.endswith(".go") and not path.endswith("_test.go"):
        return True
    if path.startswith("packaging/") and not path.startswith("packaging/official/"):
        return True
    if path.startswith("internal/update/") and path.endswith(".go") and not path.endswith("_test.go"):
        return True
    return False


def list_commits(repo: Path, base_sha: str | None, target_sha: str) -> list[dict[str, Any]]:
    rev_range = f"{base_sha}..{target_sha}" if base_sha else target_sha
    # Use NUL-delimited fields so untrusted commit bodies cannot forge delimiters.
    fmt = "%H%x1f%s%x1f%b%x1e"
    out = git(repo, "log", "--no-merges", f"--format={fmt}", rev_range)
    commits: list[dict[str, Any]] = []
    for raw in out.split("\x1e"):
        raw = raw.strip("\n")
        if not raw:
            continue
        fields = raw.split("\x1f")
        if len(fields) < 3:
            continue
        sha, subject, body = fields[0].strip(), fields[1].strip(), fields[2].strip()
        if not HEX40_RE.fullmatch(sha):
            continue
        pr_match = PR_NUM_RE.search(subject)
        commits.append(
            {
                "sha": sha,
                "subject": subject,
                "body": body,
                "pr_number": int(pr_match.group(1)) if pr_match else None,
            }
        )
    return commits


def list_changed_files(repo: Path, base_sha: str | None, target_sha: str) -> list[tuple[str, str]]:
    if base_sha:
        out = git(repo, "diff", "--name-status", f"{base_sha}..{target_sha}")
    else:
        out = git(repo, "diff-tree", "--no-commit-id", "--name-status", "-r", "--root", target_sha)
    changes: list[tuple[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            status = parts[0].strip()
            path = parts[-1].strip()
            changes.append((status, path))
    return changes


def load_json_file(path: str | None) -> Any:
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return None
    return json.loads(text)


def bump_for_commit_text(subject: str, body: str) -> tuple[str, bool, str]:
    """Return (bump_level, is_breaking, reason) for a single commit subject/body."""
    breaking = bool(BREAKING_FOOTER_RE.search(body))
    m = CONV_HEADER_RE.match(subject)
    if m:
        ctype = m.group("type").lower()
        if m.group("bang") == "!":
            breaking = True
        if breaking:
            return ("major", True, f"breaking conventional commit: {subject}")
        if ctype == "feat":
            return ("minor", False, f"feature commit: {subject}")
        if ctype in {"fix", "perf", "security", "refactor", "build", "deps"}:
            return ("patch", False, f"{ctype} commit: {subject}")
        if ctype in {"docs", "test", "ci", "chore", "style"}:
            return ("none", False, f"non-release conventional commit ({ctype}): {subject}")
        return ("patch", False, f"conventional commit ({ctype}): {subject}")

    if breaking or re.match(r"(?i)^breaking(\s+change)?:", subject):
        return ("major", True, f"breaking commit: {subject}")

    # Conservative classification for reviewed nonconventional commits.
    lower = subject.lower()
    if re.match(r"^(add|introduce|implement|support)\s+", lower):
        if any(
            kw in lower
            for kw in (
                "command",
                "updater",
                "update",
                "packaging",
                "distribution",
                "installer",
                "collector",
                "rule",
                "rpm",
                "arch",
                "alpine",
                "homebrew",
                "ebpf",
                "sensor",
                "daemon",
                "subcommand",
                "flag",
            )
        ):
            return ("minor", False, f"feature addition: {subject}")
    return ("patch", False, f"conservative fallback for eligible change: {subject}")


def extract_pr_labels(prs_data: Any, commits: list[dict[str, Any]]) -> dict[int, set[str]]:
    by_num: dict[int, set[str]] = {}
    if not isinstance(prs_data, list):
        return by_num
    commit_shas = {c["sha"] for c in commits}
    commit_prs = {c["pr_number"] for c in commits if c["pr_number"] is not None}
    for pr in prs_data:
        if not isinstance(pr, dict):
            continue
        num = pr.get("number")
        merge_sha = pr.get("merge_commit_sha") or (pr.get("mergeCommit") or {}).get("oid")
        if num not in commit_prs and merge_sha not in commit_shas:
            continue
        raw_labels = pr.get("labels") or []
        names: set[str] = set()
        for lbl in raw_labels:
            if isinstance(lbl, str):
                names.add(lbl.strip().lower())
            elif isinstance(lbl, dict) and isinstance(lbl.get("name"), str):
                names.add(lbl["name"].strip().lower())
        if isinstance(num, int):
            by_num[num] = names
    return by_num


def apply_bump(
    previous: tuple[int, int, int] | None,
    bump: str,
    explicit_major_label: bool,
) -> tuple[int, int, int]:
    if previous is None:
        return (0, 1, 0)
    major, minor, patch = previous
    if bump == "major":
        # Documented pre-1.0 policy: breaking changes in 0.x bump minor unless
        # an explicit release:major label promotes LASA to 1.0.0.
        if major == 0 and not explicit_major_label:
            return (0, minor + 1, 0)
        return (major + 1, 0, 0)
    if bump == "minor":
        return (major, minor + 1, 0)
    if bump == "patch":
        return (major, minor, patch + 1)
    raise PlanError(f"Unsupported bump level: {bump!r}")


def plan_release(
    repo: Path,
    commit_ref: str,
    mode: str = "auto",
    requested_version: str = "",
    releases_data: Any = None,
    prs_data: Any = None,
    site_versions_data: Any = None,
    site_manifest_data: Any = None,
) -> dict[str, Any]:
    target_sha = resolve_commit(repo, commit_ref)
    tags = list_version_tags(repo)

    # 1. Determine published stable releases and drafts from GitHub metadata (if supplied)
    #    or ancestor Git tags (local/offline fallback).
    published_versions: set[tuple[int, int, int]] = set()
    draft_versions: set[tuple[int, int, int]] = set()
    if isinstance(releases_data, list):
        for rel in releases_data:
            if not isinstance(rel, dict):
                continue
            tag_name = str(rel.get("tag_name") or "")
            m = TAG_RE.fullmatch(tag_name)
            if not m or rel.get("prerelease"):
                continue
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if rel.get("draft"):
                draft_versions.add(ver)
            else:
                published_versions.add(ver)
    else:
        for ver, sha in tags.items():
            if is_ancestor(repo, sha, target_sha):
                published_versions.add(ver)

    # Identify the highest numerically published stable release reachable from target_sha.
    ancestor_published = [
        ver for ver in published_versions if ver in tags and is_ancestor(repo, tags[ver], target_sha)
    ]
    latest_published = max(ancestor_published) if ancestor_published else (
        max(published_versions) if published_versions else None
    )
    previous_sha = tags.get(latest_published) if latest_published else None

    # Identify currently deployed site version (if provided).
    site_latest_version: tuple[int, int, int] | None = None
    if isinstance(site_versions_data, list):
        for entry in site_versions_data:
            if isinstance(entry, dict) and "latest" in (entry.get("aliases") or []):
                try:
                    site_latest_version = parse_semver(str(entry.get("version", "")))
                except PlanError:
                    pass
    manifest_version: tuple[int, int, int] | None = None
    if isinstance(site_manifest_data, dict) and site_manifest_data.get("version"):
        try:
            manifest_version = parse_semver(str(site_manifest_data["version"]))
        except PlanError:
            pass

    def base_result(action: str, version: str = "", bump: str = "none", reason: str = "", resumable: bool = False, state: str = "planned") -> dict[str, Any]:
        docs_ver = version or (format_semver(latest_published) if latest_published else "")
        return {
            "schema": "lasa.release-plan/v1",
            "action": action,
            "version": version,
            "tag": f"v{version}" if version else "",
            "previous_version": format_semver(latest_published) if latest_published else "",
            "previous_sha": previous_sha or "",
            "target_sha": target_sha,
            "bump": bump,
            "reason": reason,
            "resumable": resumable,
            "docs_version": docs_ver,
            "state": state,
        }

    # 2. Manual dispatch mode with explicit requested version (recovery / retry).
    if mode == "dispatch":
        if not requested_version:
            raise PlanError("dispatch mode requires --requested-version")
        req = parse_semver(requested_version)
        if req in tags:
            if tags[req] != target_sha:
                raise PlanError(
                    f"Tag v{requested_version} already identifies a different commit ({tags[req]}), not {target_sha}"
                )
            state = "github-published" if req in published_versions else "tagged"
            return base_result(
                "release",
                version=requested_version,
                bump="resumed",
                reason=f"resuming tagged release v{requested_version} at {target_sha[:12]}",
                resumable=True,
                state=state,
            )
        if latest_published is not None and req <= latest_published:
            raise PlanError(
                f"Requested version {requested_version} is not greater than published release {format_semver(latest_published)}"
            )
        return base_result(
            "release",
            version=requested_version,
            bump="explicit",
            reason=f"manual dispatch for v{requested_version} at {target_sha[:12]}",
            resumable=False,
            state="planned",
        )

    # 3. Check if target_sha ALREADY has a release tag (resumable / already released).
    tags_on_target = sorted(ver for ver, sha in tags.items() if sha == target_sha)
    if tags_on_target:
        existing_ver = tags_on_target[-1]
        existing_str = format_semver(existing_ver)
        github_done = existing_ver in published_versions
        site_done = (
            (site_latest_version is None or site_latest_version >= existing_ver)
            and (manifest_version is None or manifest_version >= existing_ver)
        )
        if github_done and site_done and mode != "release":
            return base_result(
                "none",
                version="",
                bump="none",
                reason=f"commit {target_sha[:12]} is already released and published as v{existing_str}",
                resumable=False,
                state="verified",
            )
        state = "github-published" if github_done else "tagged"
        return base_result(
            "release",
            version=existing_str,
            bump="resumed",
            reason=f"resuming incomplete publication of v{existing_str} at {target_sha[:12]}",
            resumable=True,
            state=state,
        )

    # 4. Inspect ALL commits and ALL changed files since the last published release.
    commits = list_commits(repo, previous_sha, target_sha)
    if not commits and previous_sha == target_sha:
        return base_result(
            "none",
            reason=f"no unreleased commits since v{format_semver(latest_published)}",
            state="verified",
        )

    changed_files = list_changed_files(repo, previous_sha, target_sha)
    release_files = [p for _, p in changed_files if classify_path(p) == "release"]
    docs_files = [p for _, p in changed_files if classify_path(p) == "docs"]
    structural_minor = any(is_minor_structural_addition(st, p) for st, p in changed_files)

    pr_labels = extract_pr_labels(prs_data, commits)

    # Gather explicit release:* labels across all merged PRs in range.
    label_bumps: list[str] = []
    explicit_major_label = False
    all_prs_labeled_none = bool(pr_labels) and all("release:none" in lbls for lbls in pr_labels.values())
    for lbls in pr_labels.values():
        if "release:major" in lbls:
            label_bumps.append("major")
            explicit_major_label = True
        elif "release:minor" in lbls:
            label_bumps.append("minor")
        elif "release:patch" in lbls:
            label_bumps.append("patch")

    # Docs-only mode explicitly requested.
    if mode == "docs-only":
        if not latest_published:
            raise PlanError("docs-only publication requires an existing published release version")
        return base_result(
            "docs-only",
            version="",
            bump="none",
            reason=f"explicit docs-only publication for current release {format_semver(latest_published)}",
            state="planned",
        )

    # Determine eligibility.
    has_positive_label = bool(label_bumps)
    binary_eligible = (bool(release_files) and not all_prs_labeled_none) or has_positive_label

    if not binary_eligible:
        # Check if docs changed since last commit or since last published release.
        # For docs-only, check tip commit (or accumulated docs changes) so a docs PR
        # publishes cleanly without releasing binaries, whereas an internal/CI PR does not.
        tip_changes = list_changed_files(repo, f"{target_sha}^", target_sha) if previous_sha else changed_files
        tip_docs = [p for _, p in tip_changes if classify_path(p) == "docs"]
        if (tip_docs or (docs_files and not previous_sha)) and latest_published is not None:
            res = base_result(
                "docs-only",
                version="",
                bump="none",
                reason=f"documentation-only changes ({len(tip_docs or docs_files)} file(s)); preserving LASA {format_semver(latest_published)}",
                state="planned",
            )
            res["docs_files"] = sorted(set(tip_docs or docs_files))
            return res
        if mode != "release":
            return base_result(
                "none",
                reason="only internal, test, or workflow changes since last published release; no binary release required",
                state="none",
            )

    # 5. Calculate the highest required semantic version bump across ALL accumulated changes.
    best_bump = "none"
    reasons: list[str] = []
    if label_bumps:
        for lb in label_bumps:
            if BUMP_RANK[lb] > BUMP_RANK[best_bump]:
                best_bump = lb
                reasons.append(f"PR label release:{lb}")

    for c in commits:
        cbump, _is_brk, creason = bump_for_commit_text(c["subject"], c["body"])
        if BUMP_RANK[cbump] > BUMP_RANK[best_bump]:
            best_bump = cbump
            reasons.append(creason)

    if structural_minor and BUMP_RANK["minor"] > BUMP_RANK[best_bump]:
        best_bump = "minor"
        reasons.append("new CLI command, updater module, or Linux packaging format added")

    if best_bump == "none":
        best_bump = "patch"
        reasons.append("eligible functional/packaging change fallback to patch")

    candidate = apply_bump(latest_published, best_bump, explicit_major_label)

    # Honor an explicit higher CHANGELOG dated heading if present on this commit (legacy compatibility).
    cl_ver = changelog_newest_version(repo, target_sha)
    if cl_ver is not None and cl_ver > candidate and (latest_published is None or cl_ver > latest_published):
        candidate = cl_ver
        reasons.append(f"CHANGELOG heading requests {format_semver(cl_ver)}")

    # 6. Immutable version collision guard across tags and existing releases/drafts.
    if candidate in tags and tags[candidate] != target_sha:
        raise PlanError(
            f"Candidate version v{format_semver(candidate)} collides with existing tag at {tags[candidate]}"
        )
    if candidate in published_versions:
        raise PlanError(
            f"Candidate version v{format_semver(candidate)} is already a published GitHub release"
        )
    if candidate in draft_versions and tags.get(candidate) not in (None, target_sha):
        raise PlanError(
            f"Candidate version v{format_semver(candidate)} has a draft release referencing a different commit"
        )

    res = base_result(
        "release",
        version=format_semver(candidate),
        bump=best_bump,
        reason="; ".join(reasons[:3]),
        resumable=False,
        state="planned",
    )
    res["commits_count"] = len(commits)
    res["eligible_files_count"] = len(release_files)
    res["docs_files_count"] = len(docs_files)
    return res


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Git repository path")
    parser.add_argument("--commit", default="HEAD", help="Target commit ref/SHA")
    parser.add_argument("--mode", choices=("auto", "release", "docs-only", "dispatch"), default="auto")
    parser.add_argument("--requested-version", default="", help="Explicit X.Y.Z version (dispatch mode)")
    parser.add_argument("--releases-json", default="", help="Path to GitHub releases JSON")
    parser.add_argument("--prs-json", default="", help="Path to merged PR metadata JSON")
    parser.add_argument("--site-versions-json", default="", help="Path to distribution versions.json")
    parser.add_argument("--site-manifest-json", default="", help="Path to distribution releases/stable.json")
    parser.add_argument("--format", choices=("json", "version"), default="json")
    args = parser.parse_args()

    try:
        plan = plan_release(
            repo=Path(args.repo),
            commit_ref=args.commit,
            mode=args.mode,
            requested_version=args.requested_version,
            releases_data=load_json_file(args.releases_json),
            prs_data=load_json_file(args.prs_json),
            site_versions_data=load_json_file(args.site_versions_json),
            site_manifest_data=load_json_file(args.site_manifest_json),
        )
    except PlanError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.format == "version":
        if plan["action"] == "release" and plan["version"]:
            print(plan["version"])
        return 0

    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
