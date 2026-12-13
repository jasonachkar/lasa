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
    ("220", 220, "partial", False), ("1000", 1000, "partial", False), ("failed", 0, "failed", False), ("unsafe", 3, "partial", True),
):
    (out / f"{name}.json").write_text(json.dumps(snapshot(count, coverage, adversarial), ensure_ascii=False) + "\n")


def branched_snapshot():
    """Branched and cyclic attack paths across all severities with unknown conditions."""
    rep = snapshot(6, "partial", False)
    rep["scan_id"] = identifier("fixture-branched-paths")
    rep["host"]["distribution"] = "Ubuntu 24.04.2 LTS (synthetic fixture)"
    rep["host"]["kernel"] = "6.8.0-fixture"
    rep["profile"] = "standard"
    proc_id = identifier("fixture-proc-api")
    sock1_id = identifier("fixture-sock-8443")
    sock2_id = identifier("fixture-sock-9090")
    cap_id = identifier("fixture-cap-net-admin")
    exe_id = identifier("fixture-exe-api")
    obs_sock = identifier("fixture-obs-sock")
    obs_cap = identifier("fixture-obs-cap")
    obs_unk = identifier("fixture-obs-unk")

    rep["processes"].append({
        "id": proc_id, "stable_id": proc_id, "pid": 4120, "ppid": 1, "start_time_ticks": 1200,
        "name": "edge-proxy", "executable": "/usr/local/bin/edge-proxy",
        "identity": {"uid": [0, 0, 0, 0], "gid": [0, 0, 0, 0], "groups": [0], "uid_map": "0 0 4294967295", "gid_map": "0 0 4294967295"},
        "capabilities": {"CapEff": 4096}, "namespaces": {"pid": "pid:[4026531836]", "user": "user:[4026531837]"},
        "seccomp": 0, "seccomp_filters": 0, "no_new_privs": 0, "cgroups": [], "socket_inodes": [], "fd_complete": True, "container_hint": False,
    })
    # Synthetic JSON report fixture addresses (not socket binds).
    rep["sockets"].extend([
        {"id": sock1_id, "protocol": "tcp", "family": "ipv4", "address": "0.0.0.0", "port": 8443, "state": "LISTEN", "inode": 1001, "namespace": "net:[4026531992]", "exposure": "potential", "owners": [proc_id]},  # nosec B104
        {"id": sock2_id, "protocol": "tcp", "family": "ipv4", "address": "0.0.0.0", "port": 9090, "state": "LISTEN", "inode": 1002, "namespace": "net:[4026531992]", "exposure": "potential", "owners": [proc_id]},  # nosec B104
    ])
    rep["graph"]["nodes"].extend([
        {"id": proc_id, "stable_id": proc_id, "kind": "process", "label": "/usr/local/bin/edge-proxy"},
        {"id": sock1_id, "stable_id": sock1_id, "kind": "socket", "label": "tcp 0.0.0.0:8443"},
        {"id": sock2_id, "stable_id": sock2_id, "kind": "socket", "label": "tcp 0.0.0.0:9090"},
        {"id": cap_id, "stable_id": cap_id, "kind": "capability", "label": "CAP_NET_ADMIN in initial user namespace"},
        {"id": exe_id, "stable_id": exe_id, "kind": "file", "label": ""},
    ])
    rep["observations"].extend([
        {"id": obs_sock, "subject": proc_id, "key": "socket.endpoint", "value": "tcp 0.0.0.0:8443", "source": "/proc/net/tcp", "collector": "network", "state": "observed", "at": "2026-10-01T14:03:22Z", "derived": False, "redacted": False, "evidence": []},
        {"id": obs_cap, "subject": proc_id, "key": "network.potential", "value": "true", "source": "graph correlation", "collector": "graph", "state": "observed", "at": "2026-10-01T14:03:22Z", "derived": True, "redacted": False, "evidence": [obs_sock]},
        {"id": obs_unk, "subject": proc_id, "key": "network.confirmed", "value": "false", "source": "graph correlation", "collector": "graph", "state": "unknown", "at": "2026-10-01T14:03:22Z", "derived": True, "redacted": False, "evidence": []},
    ])
    edges = [
        {"from": proc_id, "to": sock1_id, "type": "LISTENS_ON", "evidence": [obs_sock]},
        {"from": proc_id, "to": sock2_id, "type": "LISTENS_ON", "evidence": [obs_sock]},
        {"from": proc_id, "to": cap_id, "type": "HAS_CAPABILITY", "evidence": [obs_cap]},
        {"from": cap_id, "to": proc_id, "type": "SCOPES_PROCESS", "evidence": [obs_cap]},
        {"from": proc_id, "to": exe_id, "type": "EXECUTES", "evidence": [obs_sock]},
    ]
    rep["graph"]["edges"].extend(edges)
    rep["findings"][0].update(
        id=identifier("fixture-branched-critical"),
        rule_id="LASA-001",
        title="Privileged network listener holds CAP_NET_ADMIN without seccomp",
        description="Process binds non-loopback TCP ports while running as euid 0 with CAP_NET_ADMIN and no seccomp filter.",
        subject=proc_id,
        subjects=[proc_id],
        stable_subject=proc_id,
        severity="critical",
        confidence="high",
        exposure="potential",
        priority=96,
        evidence=[obs_sock, obs_cap, obs_unk],
        prerequisites=[
            "Network traffic must reach tcp/8443 or tcp/9090 past host firewall and upstream routing.",
            "An attacker must first compromise or authenticate to edge-proxy.",
        ],
        warnings=[
            "Conditional scenario: no vulnerability, successful compromise, or exploitation has been established.",
            "Internet reachability is unknown from local socket metadata alone.",
        ],
        remediation="Run edge-proxy under a dedicated non-root account, drop CAP_NET_ADMIN, enable seccomp and NoNewPrivs, and restrict bind addresses.",
        factors=[
            {"name": "rule.severity", "contribution": 50, "reason": "Critical severity rule"},
            {"name": "privilege.host_root", "contribution": 26, "reason": "Effective UID 0 in initial user namespace"},
            {"name": "network.potential", "contribution": 20, "reason": "Wildcard non-loopback TCP listener observed"},
        ],
        attack_path={
            "id": identifier("fixture-branched-path"),
            "entities": [proc_id, sock1_id, sock2_id, cap_id, exe_id],
            "edges": edges,
            "evidence": [obs_sock, obs_cap, obs_unk],
            "entry_conditions": [
                "Network path to 0.0.0.0:8443 or 0.0.0.0:9090",
                "Application flaw or credential compromise in edge-proxy",
            ],
            "conditional_step": "If an attacker gains code execution in edge-proxy, CAP_NET_ADMIN and euid 0 could alter host network state.",
            "potential_impact": "Host network stack tampering or privilege escalation within visible namespaces.",
            "uncertainties": [
                "Upstream firewall, NAT, and cloud security groups are unknown.",
                "Application authentication and vulnerability posture were not tested.",
            ],
            "factors": [
                {"name": "rule.severity", "contribution": 50, "reason": "Critical severity rule"},
                {"name": "privilege.host_root", "contribution": 26, "reason": "Effective UID 0 in initial user namespace"},
                {"name": "network.potential", "contribution": 20, "reason": "Wildcard non-loopback TCP listener observed"},
            ],
        },
    )
    return rep


def missing_evidence_snapshot():
    """Finding with no attached observations and unknown prerequisites."""
    rep = snapshot(1, "partial", False)
    rep["scan_id"] = identifier("fixture-missing-evidence")
    rep["findings"][0].update(
        evidence=[],
        prerequisites=[],
        factors=[],
        warnings=["Supporting evidence was omitted or unavailable in this fixture."],
    )
    rep["findings"][0]["attack_path"].update(
        edges=[], evidence=[], entry_conditions=[],
        conditional_step="", potential_impact="",
        uncertainties=["Missing observation references; verify collector coverage."],
    )
    return rep


(out / "branched.json").write_text(json.dumps(branched_snapshot(), ensure_ascii=False) + "\n")
(out / "missing-evidence.json").write_text(json.dumps(missing_evidence_snapshot(), ensure_ascii=False) + "\n")
