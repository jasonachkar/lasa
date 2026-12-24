#!/usr/bin/env python3
"""Static security invariants for LASA's GitHub Actions workflows.

zizmor and actionlint find generic problems; these are the repository's own
rules, including that the merge gate covers every job in ci.yml.
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
# Generated and maintained by SecureObs; its block must not be edited here.
MANAGED = {"security.yml"}
# The only workflows that may read secrets. None may run pull request code.
SECRET_WORKFLOWS = {"publish-channels.yml", "release.yml", "security.yml"}
GATES = {"gate": "LASA verification gate", "qualification": "LASA cross-platform qualification"}
PINNED = re.compile(r"^(actions|github)/[\w./-]+@[0-9a-f]{40}$")
IMAGE = re.compile(r"(?<![\w/.-])((?:ghcr\.io|docker\.io|quay\.io|gcr\.io|aquasec|hadolint)/[\w./-]+(?::[\w.-]+)?)(@sha256:[0-9a-f]{64})?")


def steps(job):
    return job.get("steps") or []


def check_workflow(name, text, called_by_gate=False):
    problems = []
    doc = yaml.safe_load(text)
    events = doc.get("on", doc.get(True)) or {}
    events = {events} if isinstance(events, str) else set(events)

    def fail(message):
        problems.append(f"{name}: {message}")

    if "permissions" not in doc:
        fail("missing top-level permissions")
    if "pull_request_target" in events:
        fail("pull_request_target is forbidden")
    if name in SECRET_WORKFLOWS and "pull_request" in events:
        fail("a workflow that reads secrets must not run for pull requests")
    if re.search(r"^\s*continue-on-error:", text, re.M):
        fail("continue-on-error hides failures")
    if "self-hosted" in text:
        fail("self-hosted runners are forbidden")
    if re.search(r"^\s*secrets:\s*inherit", text, re.M):
        fail("secrets: inherit is forbidden")
    if name not in SECRET_WORKFLOWS and re.search(r"\$\{\{[^}]*\bsecrets\.", text):
        fail("only release and SecureObs workflows may read secrets")
    for image, digest in IMAGE.findall(text):
        if not digest:
            fail(f"container image {image} is not pinned by digest")
    for job_id, job in (doc.get("jobs") or {}).items():
        if called_by_gate and "if" in job:
            fail(f"job {job_id}: a skipped job inside a gated workflow still reports success")
        uses = job.get("uses")
        if uses and not uses.startswith("./"):
            fail(f"job {job_id}: external reusable workflow {uses}")
        for step in steps(job):
            action = step.get("uses")
            if not action or action.startswith("./"):
                continue
            if not PINNED.match(action):
                fail(f"job {job_id}: {action} must be a GitHub-owned action pinned to a commit")
            options = step.get("with") or {}
            if action.startswith("actions/checkout@") and options.get("persist-credentials") is not False:
                fail(f"job {job_id}: checkout must set persist-credentials: false")
            if action.startswith("actions/setup-go@") and options.get("cache") is not False:
                fail(f"job {job_id}: setup-go must set cache: false")
            if action.startswith("actions/setup-node@") and options.get("package-manager-cache") is not False:
                fail(f"job {job_id}: setup-node must set package-manager-cache: false")
            if action.startswith("actions/upload-artifact@") and re.search(r"(^|/|\n)\.\w", str(options.get("path", ""))):
                fail(f"job {job_id}: upload-artifact silently skips hidden paths")
            if action.startswith("actions/cache"):
                fail(f"job {job_id}: caching is disabled by policy")
    return problems


def gated_workflows(ci):
    jobs = yaml.safe_load(ci)["jobs"]
    return {job["uses"].rsplit("/", 1)[1] for job in jobs.values() if "uses" in job}


def check_gates(ci):
    """Every ci.yml job must be required by a gate, and each gate must say so."""
    jobs = yaml.safe_load(ci)["jobs"]
    problems, covered = [], set()
    for gate, title in GATES.items():
        job = jobs.get(gate)
        if not job:
            problems.append(f"ci.yml: missing {gate} job")
            continue
        needs = job.get("needs") or []
        covered |= set(needs)
        if job.get("name") != title:
            problems.append(f"ci.yml: {gate} must be named {title!r}")
        if job.get("if") != "always()":
            problems.append(f"ci.yml: {gate} must run with if: always()")
        script = " ".join(str(step.get("run", "")) for step in steps(job))
        match = re.search(r"gate\.py --require ([\w,-]+)", script)
        if not match or set(match.group(1).split(",")) != set(needs):
            problems.append(f"ci.yml: {gate} --require list must equal its needs")
    for job_id, job in jobs.items():
        if job_id not in GATES and job_id not in covered:
            problems.append(f"ci.yml: job {job_id} is not required by any gate")
        if job_id not in GATES and "if" in job:
            problems.append(f"ci.yml: job {job_id} must not be conditional")
    return problems


def check(directory=ROOT / ".github/workflows"):
    texts = {p.name: p.read_text(encoding="utf-8") for p in sorted(directory.glob("*.yml"))}
    gated = gated_workflows(texts["ci.yml"])
    problems = [f"ci.yml calls missing workflow {n}" for n in sorted(gated - set(texts))]
    problems += check_gates(texts["ci.yml"])
    for name, text in texts.items():
        if name not in MANAGED:
            problems += check_workflow(name, text, name in gated)
    return problems


def main():
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"workflow policy: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
