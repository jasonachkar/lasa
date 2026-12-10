#!/usr/bin/env python3
"""Summarize local LASA presentation checks and fail on required errors."""
from collections import Counter
import argparse
import json
from pathlib import Path


def load(path):
    return json.loads(path.read_text())


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("candidate", type=Path)
parser.add_argument("go_log", type=Path)
options = parser.parse_args()
root = options.candidate
go_events = [json.loads(line) for line in options.go_log.read_text().splitlines()]
go = Counter(event["Action"] for event in go_events if "Test" in event)
package_failures = sum(event["Action"] == "fail" and "Test" not in event for event in go_events)
site = load(root / "docs/audit.json")
site_failures = sum(bool(case["failures"] or case.get("violations")) for case in site["results"])
reports = load(root / "report-screenshots/audit.json")
report_failures = sum(bool(case["overflow"] > 0 or case["violations"]) for case in reports)
playwright = load(root / "playwright.json")["stats"]
lighthouse = load(root / "lighthouse.json")
lighthouse_scores = {
    name: round(result["score"] * 100)
    for name, result in lighthouse["categories"].items()
}

print("# LASA presentation QA\n")
print("| Suite | Passed | Failed | Skipped |")
print("| --- | ---: | ---: | ---: |")
print(f"| Go tests | {go['pass']} | {go['fail']} | {go['skip']} |")
print(f"| Documentation functional | {playwright['expected']} | {playwright['unexpected']} | {playwright['skipped']} |")
print(f"| Documentation visual | {len(site['results']) - site_failures} | {site_failures} | 0 |")
print(f"| HTML reports | {len(reports) - report_failures} | {report_failures} | 0 |")
print()
for name, score in lighthouse_scores.items():
    print(f"- Lighthouse {name}: {score}")
for metric in ("largest-contentful-paint", "cumulative-layout-shift", "total-blocking-time"):
    audit = lighthouse["audits"][metric]
    print(f"- {audit['title']}: {audit['displayValue']}")
if package_failures or go["fail"]:
    print(f"- Go package failures: {package_failures}")
if site["errors"]:
    print(f"- Browser failures outside a page case: {len(site['errors'])}")

if not all((go["pass"], playwright["expected"], site["results"], reports)):
    raise SystemExit("One or more required suites produced no results.")
if package_failures or go["fail"] or playwright["unexpected"] or playwright["flaky"] or site["errors"] or site_failures or report_failures:
    raise SystemExit(1)
