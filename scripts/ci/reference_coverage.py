#!/usr/bin/env python3
"""Summarise how conclusive a LASA scan report is, and why each control is not.

Prints control IDs, reason codes and reasons only; observed values are never printed.
"""
import argparse
import collections
import json

CONCLUSIVE = {"PASS", "FAIL", "NOT_APPLICABLE"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report")
    parser.add_argument("--minimum", type=float, default=0.0,
                        help="fail when applicable conclusive coverage is below this percentage")
    args = parser.parse_args()
    with open(args.report, encoding="utf-8") as handle:
        report = json.load(handle)
    results = report["control_results"]

    counts = collections.Counter(item["status"] for item in results)
    applicable = [item for item in results if item["status"] != "NOT_APPLICABLE"]
    decided = sum(item["status"] in CONCLUSIVE for item in applicable)
    percent = 100.0 * decided / len(applicable) if applicable else 0.0
    print(f"controls={len(results)} {dict(sorted(counts.items()))}")
    print(f"applicable={len(applicable)} conclusive={decided} coverage={percent:.1f}%")
    undecided = [item for item in applicable if item["status"] not in CONCLUSIVE]
    for code, count in collections.Counter(i.get("reason_code", "") for i in undecided).most_common():
        print(f"reason {code or '(none)'}: {count}")
    for entry in (report.get("diagnostics") or [])[:40]:
        text = json.dumps(entry, sort_keys=True)
        print(f"diagnostic {text[:300]}")
    for item in sorted(undecided, key=lambda i: i["id"]):
        print(f"{item['id']}\t{item['status']}\t{item.get('reason_code', '')}\t{item.get('reason', '')[:220]}")
    return 1 if percent < args.minimum else 0


if __name__ == "__main__":
    raise SystemExit(main())
