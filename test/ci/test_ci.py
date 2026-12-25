#!/usr/bin/env python3
"""Prove the CI's own gates fail closed, using synthetic inputs only."""
import contextlib
import datetime
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ci"))
import exceptions  # noqa: E402
import fuzz  # noqa: E402
import gate  # noqa: E402
import policy  # noqa: E402


def run_gate(needs, require="a,b"):
    raw = needs if isinstance(needs, str) else json.dumps(needs)
    with patch.dict(os.environ, {"NEEDS": raw}), contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        os.environ.pop("GITHUB_STEP_SUMMARY", None)
        return gate.main(["--require", require])


OK = {"result": "success"}


class GateTest(unittest.TestCase):
    def test_all_success_passes(self):
        self.assertEqual(run_gate({"a": OK, "b": OK}), 0)

    def test_every_non_success_blocks(self):
        for result in ("failure", "cancelled", "abandoned", "skipped", "timed_out", "neutral", "", None):
            with self.subTest(result=result):
                self.assertEqual(run_gate({"a": OK, "b": {"result": result}}), 1)

    def test_qualification_requires_darwin_docker(self):
        workflows = ROOT / ".github/workflows"
        ci = yaml.safe_load((workflows / "ci.yml").read_text())["jobs"]
        required = ci["qualification"]["needs"]
        self.assertTrue({"gate", "darwin"}.issubset(required))
        for result in ("abandoned", "cancelled", "skipped", "failure"):
            with self.subTest(result=result):
                results = dict.fromkeys(required, OK)
                results["darwin"] = {"result": result}
                self.assertEqual(run_gate(results, ",".join(required)), 1)
        for name in ("ci.yml", "nightly-security.yml"):
            jobs = yaml.safe_load((workflows / name).read_text())["jobs"]
            self.assertEqual(jobs["darwin"]["uses"], "./.github/workflows/darwin.yml")
            self.assertEqual(jobs["windows"]["with"]["runner"], "windows-latest")
            self.assertNotIn("macos", jobs)
        docker = yaml.safe_load((workflows / "darwin.yml").read_text())["jobs"]["docker"]
        self.assertEqual(docker["runs-on"], "ubuntu-24.04-arm")
        self.assertTrue(any(s.get("run") == "bash test/darwin-docker.sh" and "if" not in s
                            for s in docker["steps"]))

    def test_missing_extra_and_unreadable_results_block(self):
        for needs in ({"a": OK}, {"a": OK, "b": OK, "c": OK}, {"a": OK, "b": "success"}, {}, "", "not json", "[]"):
            with self.subTest(needs=needs):
                self.assertEqual(run_gate(needs), 1)

    def test_empty_requirement_blocks(self):
        self.assertEqual(run_gate({}, require=""), 1)


WORKFLOW = """
on: [pull_request]
permissions: {}
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
"""


class PolicyTest(unittest.TestCase):
    def assertFlags(self, text, fragment, gated=False):
        found = policy.check_workflow("t.yml", text, gated)
        self.assertTrue(any(fragment in p for p in found), found)

    def test_clean_fixture(self):
        self.assertEqual(policy.check_workflow("t.yml", WORKFLOW, True), [])

    def test_unsafe_changes_are_rejected(self):
        cases = {
            "permissions": WORKFLOW.replace("permissions: {}\n", ""),
            "pull_request_target": WORKFLOW.replace("[pull_request]", "[pull_request_target]"),
            "pinned to a commit": WORKFLOW.replace("d23441a48e516b6c34aea4fa41551a30e30af803", "v6"),
            "GitHub-owned": WORKFLOW.replace("actions/checkout", "evil/checkout"),
            "persist-credentials": WORKFLOW.replace("persist-credentials: false", "fetch-depth: 0"),
            "continue-on-error": WORKFLOW + "        continue-on-error: true\n",
            "secrets": WORKFLOW + "      - run: echo ${{ secrets.TOKEN }}\n",
            "not pinned by digest": WORKFLOW + "      - run: docker run aquasec/trivy:latest\n",
            "self-hosted": WORKFLOW.replace("ubuntu-24.04", "self-hosted"),
        }
        for fragment, text in cases.items():
            with self.subTest(fragment=fragment):
                self.assertFlags(text, fragment)

    def test_hidden_artifact_path_is_rejected(self):
        upload = WORKFLOW + "      - uses: actions/upload-artifact@" + "a" * 40 + "\n        with:\n          path: PATH\n"
        self.assertFlags(upload.replace("PATH", ".build/report.json"), "hidden paths")
        self.assertFlags(upload.replace("PATH", "out/.cache/report.json"), "hidden paths")
        self.assertEqual(policy.check_workflow("t.yml", upload.replace("PATH", "reports/report.json")), [])

    def test_secret_workflow_may_not_run_for_pull_requests(self):
        found = policy.check_workflow("release.yml", WORKFLOW)
        self.assertTrue(any("must not run for pull requests" in p for p in found), found)

    def test_conditional_job_in_gated_workflow_is_rejected(self):
        self.assertFlags(WORKFLOW.replace("  j:\n", "  j:\n    if: false\n"), "skipped job", gated=True)

    def test_ungated_job_is_rejected(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertEqual(policy.check_gates(ci), [])
        self.assertTrue(any("not required" in p for p in
                            policy.check_gates(ci + "\n  stray:\n    runs-on: ubuntu-24.04\n")))

    def test_repository_workflows_comply(self):
        self.assertEqual(policy.check(), [])


class ExceptionTest(unittest.TestCase):
    today = datetime.date(2027, 1, 1)
    entry = dict(path="a.go", tool="gosec", rule="G1", count=1, reason="r", owner="o", expires="2027-06-01")
    found = {("a.go", "gosec", "G1"): 1}

    def problems(self, found=None, **change):
        return exceptions.check(self.found if found is None else found, [{**self.entry, **change}], self.today)

    def test_registered_passes(self):
        self.assertEqual(self.problems(), [])

    def test_expired_distant_incomplete_extra_and_stale_fail(self):
        self.assertIn("expired", self.problems(expires="2026-12-31")[0])
        self.assertIn("days away", self.problems(expires="2029-01-01")[0])
        self.assertIn("missing", self.problems(owner="")[0])
        self.assertIn("registered", self.problems({("a.go", "gosec", "G1"): 2})[0])
        self.assertIn("lower it", self.problems({})[0])

    def test_python_suppressions_are_read_from_comments_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text('x = "# nosec"\ny()  # nosec B404 B603 # reason\n')
            (root / "b.py").write_text("z()  # nosec\n")
            found, problems = exceptions.inventory(["a.py", "b.py"], root)
        self.assertEqual(found, {("a.py", "bandit", "B404"): 1, ("a.py", "bandit", "B603"): 1})
        self.assertEqual(len(problems), 1, problems)

    def test_blanket_suppression_and_ignore_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.go").write_text("x() // #nosec\n")
            (root / ".trivyignore").write_text("CVE-0000-0000\n")
            (root / ".gitleaksignore").write_text("*\n")
            _, problems = exceptions.inventory(["a.go", ".trivyignore", ".gitleaksignore"], root)
        self.assertEqual(len(problems), 3, problems)


class FuzzTest(unittest.TestCase):
    def test_shards_partition_every_target(self):
        targets = list(range(43))
        for total in (1, 3, 6, 8):
            parts = [fuzz.shard(targets, i, total) for i in range(1, total + 1)]
            self.assertEqual(sorted(sum(parts, [])), targets)
            self.assertLessEqual(max(map(len, parts)) - min(map(len, parts)), 1)

    def test_out_of_range_shard_fails(self):
        for index, total in ((0, 3), (4, 3), (1, 0)):
            with self.assertRaises(ValueError):
                fuzz.shard([1], index, total)

    def test_every_declared_target_is_reachable(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fuzz.verify(), 0)


if __name__ == "__main__":
    unittest.main()
