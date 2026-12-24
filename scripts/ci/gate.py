#!/usr/bin/env python3
"""Fail closed unless every required job group reports exactly `success`.

GitHub treats a skipped required check as passing, so the aggregate gate reads
the whole `needs` context and rejects anything else, including a group that is
missing or one nobody declared.

    NEEDS='${{ toJSON(needs) }}' gate.py --require quality,fuzz
"""
import argparse
import json
import os
import sys


def evaluate(needs, required):
    problems = []
    if not isinstance(needs, dict) or not required:
        return ["no job results or no required groups"]
    for name in sorted(required):
        entry = needs.get(name)
        result = entry.get("result") if isinstance(entry, dict) else None
        if result != "success":
            problems.append(f"{name}: {result or 'missing'}")
    problems += [f"{name}: not declared as required" for name in sorted(set(needs) - set(required))]
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require", required=True)
    args = parser.parse_args(argv)
    required = [name for name in args.require.split(",") if name]
    try:
        needs = json.loads(os.environ.get("NEEDS") or "")
    except ValueError:
        print("NEEDS is not valid JSON", file=sys.stderr)
        return 1
    problems = evaluate(needs, required)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write("| Job group | Result |\n|---|---|\n")
            for name in sorted(required):
                out.write(f"| {name} | {(needs.get(name) or {}).get('result', 'missing')} |\n")
    for problem in problems:
        print(f"::error::{problem}")
    if not problems:
        print(f"all {len(required)} required job groups succeeded")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
