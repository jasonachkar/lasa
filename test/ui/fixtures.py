#!/usr/bin/env python3
"""Expand an isolated LASA scan into labeled presentation fixtures."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("report", type=Path)
parser.add_argument("output", type=Path)
options = parser.parse_args()
record = json.loads(options.report.read_text())
out = options.output
out.mkdir(parents=True, exist_ok=True)
files = {item["id"]: item for item in record["files"]}
prototype = next((item for item in record["findings"] if item["subject"] in files), None)
if prototype is None:
    parser.error("the input report needs a finding on a dummy file")
file = files[prototype["subject"]]
severities = ("critical", "high", "medium", "low", "informational")


def identifier(value):
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def snapshot(count, coverage, adversarial=False):
    report = deepcopy(record)
    report["scan_id"] = identifier(f"fixture-{count}-{coverage}-{adversarial}")
    report["host"]["id"] = identifier("fixture-host")
    report["host"]["scope"] = "Generated presentation fixture from an isolated container scan."
    report["started"], report["completed"] = "2026-10-01T14:03:21Z", "2026-10-01T14:03:23.480Z"
    report["complete"] = coverage == "complete"
    if coverage == "complete":
        report["diagnostics"] = []
        for item in report["coverage"]:
            item.update(complete=True, inconclusive=0)
    elif coverage == "failed":
        for item in report["coverage"]:
            item.update(complete=False, successful=0, inconclusive=max(1, item["attempted"]))
    report["findings"] = []
    for i in range(count):
        resource = f"/fixture/etc/sudoers.d/workspace-{i + 1:04}"
        if i == 1:
            resource += "-権限-cafe\u0301-" + "archive-" * 22
        if adversarial:
            resource += "/<svg onload=alert(1)>\x1b]52;clipboard\x07"
        subject = identifier(resource)
        report["files"].append({**file, "id": subject, "path": resource})
        report["graph"]["nodes"].append({"id": subject, "stable_id": subject, "kind": "file", "label": resource})
        finding = deepcopy(prototype)
        finding.update(
            id=identifier(f"{resource}/finding"),
            subject=subject,
            subjects=[subject],
            stable_subject=subject,
            severity=severities[i % 5],
            priority=max(1, (96, 76, 52, 29, 8)[i % 5] - i // 20),
            suppressed=i % 7 == 5,
        )
        if finding["suppressed"]:
            finding["suppression_reason"] = "Temporary lab exception with recorded owner review."
        finding["attack_path"].update(id=identifier(f"{resource}/scenario"), entities=[subject])
        if i == 1 or adversarial:
            finding["title"] += " for a shared workspace with a separate deployment account"
        if adversarial:
            finding["title"] += " <script>alert(1)</script> \x1b[2J"
            finding["remediation"] += " </style><a href=javascript:alert(1)>example</a>"
            finding["description"] += " <iframe src=https://example.invalid>test</iframe>"
        finding["evidence"] = []
        for j, old_id in enumerate(prototype["evidence"]):
            original = next(obj for obj in record["observations"] if obj["id"] == old_id)
            observation = {**original, "id": identifier(f"{subject}/fact/{j}"), "subject": subject, "evidence": []}
            if adversarial or i == 1:
                observation["value"] = resource + "/" + ("metadata-" * 34)
            report["observations"].append(observation)
            finding["evidence"].append(observation["id"])
        finding["attack_path"]["evidence"] = finding["evidence"]
        if adversarial and i == 2 and report["processes"]:
            process = report["processes"][0]
            process.update(name="fixture <img onerror=alert(1)>", executable="")
            finding.update(subject=process["id"], subjects=[process["id"]], stable_subject=process["stable_id"])
            finding["attack_path"]["entities"] = [process["id"]]
        report["findings"].append(finding)
    return report


for name, count, coverage, adversarial in (
    ("0", 0, "complete", False), ("1", 1, "complete", False), ("3", 3, "partial", False),
    ("10", 10, "partial", False), ("50", 50, "complete", False), ("100", 100, "partial", False),
    ("1000", 1000, "partial", False), ("failed", 0, "failed", False), ("unsafe", 3, "partial", True),
):
    (out / f"{name}.json").write_text(json.dumps(snapshot(count, coverage, adversarial), ensure_ascii=False) + "\n")
