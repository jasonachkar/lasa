#!/usr/bin/env python3
"""Comprehensive automated tests for LASA's semantic version planner, release
eligibility engine, sanitized release notes generator, and version consistency
checker. Runs entirely offline against temporary Git repositories.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "release"))

import notes as notes_mod  # noqa: E402
import plan as plan_mod  # noqa: E402


class TempGitRepo:
    def __init__(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.path = Path(self._td.name)
        self._git("init", "-q", "-b", "main")
        self._git("config", "user.name", "Test")
        self._git("config", "user.email", "test@example.invalid")

    def cleanup(self) -> None:
        self._td.cleanup()

    def _git(self, *args: str) -> str:
        git_bin = shutil.which("git")
        if not git_bin:
            raise RuntimeError("git executable not found on PATH")
        return subprocess.check_output([git_bin, "-C", str(self.path), *args], text=True).strip()  # nosec B603 # argv list, no shell; test-only inputs

    def write(self, rel: str, content: str) -> None:
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def commit(self, msg: str) -> str:
        self._git("add", "-A")
        self._git("commit", "-qm", msg)
        return self._git("rev-parse", "HEAD")

    def tag(self, name: str, target: str = "HEAD") -> None:
        self._git("tag", name, target)


class ReleasePlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = TempGitRepo()
        self.repo.write("cmd/lasa/main.go", "package main\n")
        self.repo.write("CHANGELOG.md", "# Changelog\n\n## 0.2.2 — base (2026-11-25)\n\n- Base.\n")
        self.base_sha = self.repo.commit("initial release")
        self.repo.tag("v0.2.2", self.base_sha)

    def tearDown(self) -> None:
        self.repo.cleanup()

    def test_no_unreleased_changes_returns_none(self) -> None:
        res = plan_mod.plan_release(self.repo.path, self.base_sha)
        self.assertEqual(res["action"], "none")
        self.assertEqual(res["previous_version"], "0.2.2")

    def test_patch_minor_major_and_numeric_ordering(self) -> None:
        # 0.2.9 -> 0.2.10 numeric SemVer ordering (never lexicographical).
        self.repo.write("internal/cli/fix.go", "package cli\n")
        sha9 = self.repo.commit("fix(cli): resolve edge case")
        self.repo.tag("v0.2.9", sha9)
        self.repo.write("internal/cli/fix.go", "package cli\n// patch\n")
        sha10 = self.repo.commit("fix(cli): another bug fix")
        res = plan_mod.plan_release(self.repo.path, sha10)
        self.assertEqual(res["action"], "release")
        self.assertEqual(res["previous_version"], "0.2.9")
        self.assertEqual(res["version"], "0.2.10")
        self.assertEqual(res["bump"], "patch")

    def test_pre_1_0_breaking_policy_and_explicit_major_promotion(self) -> None:
        self.repo.write("internal/cli/cli.go", "package cli\n// breaking\n")
        sha = self.repo.commit("feat(cli)!: change flag behavior\n\nBREAKING CHANGE: flag renamed")
        # Pre-1.0 without release:major bumps minor (0.2.2 -> 0.3.0), never patch.
        res = plan_mod.plan_release(self.repo.path, sha)
        self.assertEqual(res["action"], "release")
        self.assertEqual(res["version"], "0.3.0")
        # Explicit release:major promotes 0.x -> 1.0.0.
        prs = [{"number": 99, "merge_commit_sha": sha, "labels": [{"name": "release:major"}]}]
        res_major = plan_mod.plan_release(self.repo.path, sha, prs_data=prs)
        self.assertEqual(res_major["version"], "1.0.0")
        # Post-1.0 breaking bumps major (1.0.0 -> 2.0.0).
        self.repo.tag("v1.0.0", sha)
        self.repo.write("internal/cli/cli.go", "package cli\n// breaking v2\n")
        sha2 = self.repo.commit("refactor!: drop legacy format")
        res_v2 = plan_mod.plan_release(self.repo.path, sha2)
        self.assertEqual(res_v2["version"], "2.0.0")

    def test_eligibility_docs_only_and_test_only_and_accumulated_changes(self) -> None:
        # Test-only change -> no release.
        self.repo.write("test/new_test.sh", "#!/bin/sh\n")
        test_sha = self.repo.commit("test: add unit test")
        res_test = plan_mod.plan_release(self.repo.path, test_sha)
        self.assertEqual(res_test["action"], "none")

        # Docs-only change -> docs-only (no binary bump, preserves 0.2.2).
        self.repo.write("docs-site/src/content/docs/index.mdx", "# Home\n")
        docs_sha = self.repo.commit("docs: refine homepage")
        res_docs = plan_mod.plan_release(self.repo.path, docs_sha)
        self.assertEqual(res_docs["action"], "docs-only")
        self.assertEqual(res_docs["docs_version"], "0.2.2")
        self.assertEqual(res_docs["version"], "")

        # Functional Go change followed by a later docs-only merge MUST NOT lose the Go change!
        self.repo.write("internal/update/service.go", "package update\n")
        _feat_sha = self.repo.commit("Add lasa update command (#44)")
        self.repo.write("docs/customer/installation.md", "# Install\n")
        later_docs_sha = self.repo.commit("docs: fix typo in installation guide")
        res_acc = plan_mod.plan_release(self.repo.path, later_docs_sha)
        self.assertEqual(res_acc["action"], "release")
        self.assertEqual(res_acc["version"], "0.3.0")
        self.assertEqual(res_acc["bump"], "minor")

    def test_dependency_and_packaging_eligibility_and_release_none_label(self) -> None:
        self.repo.write("go.mod", "module example.com/lasa\n")
        dep_sha = self.repo.commit("Bump golang.org/x/sys")
        res = plan_mod.plan_release(self.repo.path, dep_sha)
        self.assertEqual(res["action"], "release")
        self.assertEqual(res["version"], "0.2.3")
        self.assertEqual(res["bump"], "patch")

        prs = [{"number": 50, "merge_commit_sha": dep_sha, "labels": ["release:none"]}]
        res_sup = plan_mod.plan_release(self.repo.path, dep_sha, prs_data=prs)
        self.assertEqual(res_sup["action"], "none")

    def test_resumable_tag_and_collision_rejection_and_unsorted_releases(self) -> None:
        self.repo.write("internal/cli/update.go", "package cli\n")
        sha = self.repo.commit("feat(cli): add update command")
        self.repo.tag("v0.3.0", sha)

        # Unsorted GitHub releases JSON where v0.2.2 is latest published, v0.3.0 not yet published.
        releases = [
            {"tag_name": "v0.1.2", "draft": False, "prerelease": False},
            {"tag_name": "v0.2.2", "draft": False, "prerelease": False},
            {"tag_name": "v0.2.1", "draft": False, "prerelease": False},
            {"tag_name": "v0.3.0", "draft": True, "prerelease": False},
        ]
        res = plan_mod.plan_release(self.repo.path, sha, releases_data=releases)
        self.assertEqual(res["action"], "release")
        self.assertEqual(res["version"], "0.3.0")
        self.assertTrue(res["resumable"])
        self.assertEqual(res["state"], "tagged")

        # When v0.3.0 is published on GitHub AND site manifest lags at 0.2.2 -> still resumable!
        releases_pub = [
            {"tag_name": "v0.2.2", "draft": False, "prerelease": False},
            {"tag_name": "v0.3.0", "draft": False, "prerelease": False},
        ]
        res_site_lag = plan_mod.plan_release(
            self.repo.path,
            sha,
            releases_data=releases_pub,
            site_manifest_data={"version": "0.2.2"},
        )
        self.assertEqual(res_site_lag["action"], "release")
        self.assertEqual(res_site_lag["version"], "0.3.0")
        self.assertTrue(res_site_lag["resumable"])

        # When site manifest AND versions.json match 0.3.0 -> fully done -> action=none.
        res_done = plan_mod.plan_release(
            self.repo.path,
            sha,
            releases_data=releases_pub,
            site_versions_data=[{"version": "0.3.0", "aliases": ["latest", "current"]}],
            site_manifest_data={"version": "0.3.0"},
        )
        self.assertEqual(res_done["action"], "none")

        # Tag collision on a different commit MUST raise PlanError.
        self.repo.write("internal/cli/update.go", "package cli\n// second\n")
        other_sha = self.repo.commit("fix(cli): follow-up")
        with self.assertRaises(plan_mod.PlanError):
            plan_mod.plan_release(self.repo.path, other_sha, mode="dispatch", requested_version="0.3.0")

    def test_invalid_versions_rejected(self) -> None:
        for bad in ("", "1.0", "v1.2.3", "01.0.0", "1.2.3-rc1", "abc"):
            with self.assertRaises(plan_mod.PlanError):
                plan_mod.parse_semver(bad)

    def test_sanitized_release_notes_and_deduplication(self) -> None:
        self.repo.write(
            "CHANGELOG.md",
            "# Changelog\n\n## Unreleased\n\n- Added compact terminal summary.\n\n## 0.2.2 — base (2026-11-25)\n\n- Base.\n",
        )
        self.repo.write("internal/cli/x.go", "package cli\n")
        sha = self.repo.commit(
            "feat(cli): add <script>alert(1)</script> updater with ghp_1234567890123456789012345"
        )
        out = notes_mod.generate_notes(self.repo.path, "0.3.0", self.base_sha, sha)
        self.assertIn("### Added", out)
        self.assertNotIn("<script>", out)
        self.assertNotIn("ghp_1234567890", out)
        self.assertIn("[redacted]", out)
        self.assertIn("compact terminal summary", out)

    def test_version_consistency_checker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            site = p / "site"
            (site / "Formula").mkdir(parents=True)
            (site / "releases").mkdir(parents=True)
            (site / "0.3.0").mkdir(parents=True)
            (site / "Formula" / "lasa.rb").write_text('class Lasa < Formula\n  version "0.3.0"\nend\n')
            (site / "releases" / "stable.json").write_text(json.dumps({"schema": "lasa.release/v1", "version": "0.3.0", "release_notes_url": "https://github.com/jasonachkar/lasa/releases/tag/v0.3.0"}))
            (site / "versions.json").write_text(json.dumps([{"version": "0.3.0", "aliases": ["latest", "current"]}]))
            (site / "0.3.0" / "build-info.json").write_text(json.dumps({"version": "0.3.0"}))

            cmd = [sys.executable, str(ROOT / "scripts" / "release" / "verify-version-consistency.py"), "0.3.0", "--site", str(site)]
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)  # nosec B603 # argv list, no shell; test-only inputs

            # Corrupt manifest version -> must fail!
            (site / "releases" / "stable.json").write_text(json.dumps({"schema": "lasa.release/v1", "version": "0.2.2", "release_notes_url": "https://github.com/jasonachkar/lasa/releases/tag/v0.2.2"}))
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)  # nosec B603 # argv list, no shell; test-only inputs


if __name__ == "__main__":
    unittest.main()
