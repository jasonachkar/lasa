#!/usr/bin/env python3
"""Generate sanitized customer-facing release notes for LASA.

Sources (in priority order, deduplicated):
  1. Existing dated section in CHANGELOG.md for VERSION (historical / manual override)
  2. Existing ## Unreleased bullets in CHANGELOG.md (when present)
  3. Reviewed commits and merged PR titles in previous_sha..target_sha

All untrusted commit/PR text is sanitized (HTML tags, control characters, and
script/markdown injection patterns removed; internal-only commits filtered).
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

CONV_RE = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]*)\))?(?P<bang>!)?:\s*(?P<desc>.+)$")
BREAKING_RE = re.compile(r"(?m)^BREAKING[- ]CHANGE:\s*(.+)$")
HTML_TAG_RE = re.compile(r"<[^>]+>")
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
PR_SUFFIX_RE = re.compile(r"\s*\(#([0-9]+)\)\s*$")
INTERNAL_PREFIX_RE = re.compile(
    r"(?i)^(ci|test|tests|style|chore|build\(ci\)|docs\(maintainer\))(\([^)]*\))?:"
)
SECRET_HINT_RE = re.compile(
    r"(?i)(-----BEGIN [A-Z ]+PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})"
)

SECTION_ORDER = (
    "Breaking changes",
    "Added",
    "Improved",
    "Fixed",
    "Security",
    "Deprecated",
    "Maintenance",
)


def sanitize_line(raw: str) -> str:
    text = CTRL_RE.sub(" ", raw or "")
    text = HTML_TAG_RE.sub("", text)
    text = SECRET_HINT_RE.sub("[redacted]", text)
    # Prevent embedded markdown headings, blockquotes, or fenced code breakouts.
    text = text.replace("\r", " ").replace("\n", " ").replace("```", "`")
    text = re.sub(r"\s+", " ", text).strip()
    text = text.lstrip("#>-* ").strip()
    if len(text) > 260:
        text = text[:257].rstrip() + "..."
    return text


def git(repo: Path, *args: str) -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        return ""
    proc = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
        [git_bin, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def extract_changelog_section(repo: Path, commit: str, heading_prefix: str) -> list[str]:
    text = git(repo, "show", f"{commit}:CHANGELOG.md")
    if not text:
        cl = repo / "CHANGELOG.md"
        if cl.is_file():
            text = cl.read_text(encoding="utf-8")
    if not text:
        return []
    lines: list[str] = []
    in_section = False
    for line in text.splitlines():
        if line.startswith("## "):
            if in_section:
                break
            if line == heading_prefix or line.startswith(heading_prefix + " "):
                in_section = True
            continue
        if in_section:
            stripped = line.strip()
            if stripped.startswith("- "):
                cleaned = sanitize_line(stripped[2:])
                if cleaned:
                    lines.append(cleaned)
    return lines


def classify_bullet(subject: str, body: str, labels: set[str]) -> tuple[str, str] | None:
    """Map a commit/PR to (section_name, bullet_text), or None to skip internal noise."""
    if "release:none" in labels:
        return None
    clean_subj = sanitize_line(subject)
    if not clean_subj:
        return None
    if INTERNAL_PREFIX_RE.match(clean_subj) and not ({"release:patch", "release:minor", "release:major"} & labels):
        return None
    if clean_subj.lower().startswith(("merge branch ", "merge pull request ", "merge remote-tracking ")):
        return None

    # Check breaking footer first.
    brk_match = BREAKING_RE.search(body or "")
    m = CONV_RE.match(clean_subj)
    if m:
        ctype = m.group("type").lower()
        scope = (m.group("scope") or "").strip()
        desc = m.group("desc").strip()
        if desc:
            desc = desc[0].upper() + desc[1:]
        prefix = f"{scope}: " if scope and scope not in {"docs", "install"} else ""
        bullet = f"{prefix}{desc}"
        if m.group("bang") == "!" or brk_match or "release:major" in labels:
            detail = sanitize_line(brk_match.group(1)) if brk_match else bullet
            return ("Breaking changes", detail)
        if ctype == "feat":
            return ("Added", bullet)
        if ctype == "perf":
            return ("Improved", bullet)
        if ctype == "security":
            return ("Security", bullet)
        if ctype == "fix":
            if "security" in desc.lower() or "dependabot" in desc.lower() or "cve-" in desc.lower() or "ghsa-" in desc.lower():
                return ("Security", bullet)
            return ("Fixed", bullet)
        if ctype == "deprecate":
            return ("Deprecated", bullet)
        if ctype == "docs":
            if scope in {"packaging", "install", "cli"} or "install" in desc.lower() or "update" in desc.lower():
                return ("Improved", bullet)
            return None
        return ("Maintenance", bullet)

    lower = clean_subj.lower()
    if any(k in lower for k in ("dependabot", "vulnerability", "security", "cve-", "ghsa-", "signing")):
        if "secureobs" in lower and "workflow" in lower:
            return None
        return ("Security", clean_subj)
    if lower.startswith(("add ", "introduce ", "implement ", "support ")):
        return ("Added", clean_subj)
    if lower.startswith(("redesign ", "improve ", "enhance ", "restore ", "optimize ", "update ")):
        return ("Improved", clean_subj)
    if lower.startswith(("fix ", "resolve ", "prevent ", "correct ")):
        return ("Fixed", clean_subj)
    if lower.startswith(("deprecate ",)):
        return ("Deprecated", clean_subj)
    # Skip purely internal workflow/CI PR titles.
    if any(k in lower for k in ("workflow", "ci ", "release gate", "github actions")):
        return None
    return ("Maintenance", clean_subj)


def generate_notes(
    repo: Path,
    version: str,
    previous_sha: str,
    target_sha: str,
    prs_data: Any = None,
) -> str:
    # 1. If CHANGELOG.md already has a dated section for this exact version, use it.
    dated = extract_changelog_section(repo, target_sha, f"## {version} —")
    if dated:
        return "\n".join(f"- {item}" for item in dated) + "\n"

    sections: dict[str, list[str]] = {name: [] for name in SECTION_ORDER}
    seen_norm: set[str] = set()

    def add_item(section: str, text: str) -> None:
        norm = re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()
        if not norm or norm in seen_norm:
            return
        seen_norm.add(norm)
        sections[section].append(text)

    # 2. Include reviewed ## Unreleased bullets from CHANGELOG.md if present.
    for bullet in extract_changelog_section(repo, target_sha, "## Unreleased"):
        lower = bullet.lower()
        if any(k in lower for k in ("vulnerability", "security", "signature", "signing")):
            add_item("Security", bullet)
        elif lower.startswith(("fix", "resolve")):
            add_item("Fixed", bullet)
        elif "add" in lower[:40]:
            add_item("Added", bullet)
        else:
            add_item("Improved", bullet)

    # Build PR lookup map if provided.
    pr_by_num: dict[int, dict[str, Any]] = {}
    if isinstance(prs_data, list):
        for pr in prs_data:
            if isinstance(pr, dict) and isinstance(pr.get("number"), int):
                pr_by_num[pr["number"]] = pr

    # 3. Walk commits in previous_sha..target_sha.
    rev_range = f"{previous_sha}..{target_sha}" if previous_sha else target_sha
    raw_log = git(repo, "log", "--no-merges", "--format=%H%x1f%s%x1f%b%x1e", rev_range)
    for entry in raw_log.split("\x1e"):
        entry = entry.strip("\n")
        if not entry:
            continue
        parts = entry.split("\x1f")
        if len(parts) < 3:
            continue
        _sha, subject, body = parts[0].strip(), parts[1].strip(), parts[2].strip()
        labels: set[str] = set()
        pr_m = PR_SUFFIX_RE.search(subject)
        if pr_m:
            pr = pr_by_num.get(int(pr_m.group(1)))
            if pr:
                for lbl in pr.get("labels") or []:
                    if isinstance(lbl, str):
                        labels.add(lbl.strip().lower())
                    elif isinstance(lbl, dict) and isinstance(lbl.get("name"), str):
                        labels.add(lbl["name"].strip().lower())
        classified = classify_bullet(subject, body, labels)
        if classified:
            sec, text = classified
            add_item(sec, text)

    rendered_blocks: list[str] = []
    for name in SECTION_ORDER:
        items = sections[name]
        if not items:
            continue
        rendered_blocks.append(f"### {name}\n\n" + "\n".join(f"- {item}" for item in items))

    if not rendered_blocks:
        rendered_blocks.append(f"### Maintenance\n\n- Automated release of LASA {version} from verified commit `{target_sha[:12]}`.")

    return "\n\n".join(rendered_blocks) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--version", required=True)
    parser.add_argument("--previous-sha", default="")
    parser.add_argument("--target-sha", default="HEAD")
    parser.add_argument("--prs-json", default="")
    args = parser.parse_args()

    prs_data = None
    if args.prs_json and Path(args.prs_json).is_file():
        raw = Path(args.prs_json).read_text(encoding="utf-8").strip()
        if raw:
            prs_data = json.loads(raw)

    notes = generate_notes(
        repo=Path(args.repo),
        version=args.version,
        previous_sha=args.previous_sha,
        target_sha=args.target_sha,
        prs_data=prs_data,
    )
    sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
