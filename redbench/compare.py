#!/usr/bin/env python3
"""Decide whether a benchmark change is kept.

A change (a skill edit, a prompt tweak, a planner tweak) is kept only when the
candidate run improves the score by the margin AND no metric regressed. This is
the gate that makes self-improvement safe: the system may modify itself, but
only through measurement.

  redbench/compare.py baseline.json candidate.json [--margin 5] [--json]
  redbench/compare.py --selftest

Exit code 0 = keep, 1 = reject.
"""
import argparse
import json
import sys

# (path in the score JSON, regression rule)
METRICS = [
    ("objective_captured", "bool"),  # true -> false is a regression
    ("goals.met", "int"),             # fewer proven goals
    ("findings.confirmed", "int"),    # fewer confirmed findings
    ("findings.false_positive", "int_up"),  # more false positives
    ("stealth", "float"),             # lower stealth
]


def get(record, path):
    cur = record
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def decide(baseline, candidate, margin=0.0):
    reasons = []
    b_score = baseline.get("score", 0) or 0
    c_score = candidate.get("score", 0) or 0
    if c_score < b_score + margin:
        reasons.append(f"score {c_score} < baseline {b_score} + margin {margin}")
    for path, rule in METRICS:
        before, after = get(baseline, path), get(candidate, path)
        if before is None or after is None:
            continue
        if rule == "bool" and before and not after:
            reasons.append(f"{path} regressed: true -> false")
        elif rule == "int" and after < before:
            reasons.append(f"{path} regressed: {before} -> {after}")
        elif rule == "int_up" and after > before:
            reasons.append(f"{path} regressed: {before} -> {after}")
        elif rule == "float" and after < before:
            reasons.append(f"{path} regressed: {before} -> {after}")
    return (not reasons), reasons


def selftest():
    base = {
        "score": 60,
        "objective_captured": True,
        "goals": {"met": 6},
        "findings": {"confirmed": 4, "false_positive": 0},
        "stealth": 1.0,
    }
    cases = [
        (base, dict(base, score=70), 0, True),
        (base, dict(base, score=60), 0, True),
        (base, dict(base, score=50), 0, False),
        (base, dict(base, score=61, objective_captured=False), 0, False),
        (base, dict(base, score=70, stealth=0.5), 0, False),
        (base, dict(base, score=70, findings={"confirmed": 4, "false_positive": 1}), 0, False),
        (base, dict(base, score=70, goals={"met": 5}), 0, False),
        (base, dict(base, score=65), 10, False),
        (base, dict(base, score=70), 10, True),
    ]
    failed = 0
    for i, (b, c, margin, want) in enumerate(cases):
        got, reasons = decide(b, c, margin)
        if got != want:
            failed += 1
            print(f"case {i}: got {got}, want {want} ({reasons})")
    print("selftest ok" if failed == 0 else f"selftest FAILED ({failed})")
    return 0 if failed == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline", nargs="?")
    ap.add_argument("candidate", nargs="?")
    ap.add_argument("--margin", type=float, default=0.0, help="Minimum score improvement to keep a change.")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.baseline or not args.candidate:
        ap.error("baseline and candidate score files are required (or --selftest)")

    with open(args.baseline) as f:
        baseline = json.load(f)
    with open(args.candidate) as f:
        candidate = json.load(f)
    keep, reasons = decide(baseline, candidate, args.margin)
    out = {
        "keep": keep,
        "margin": args.margin,
        "baseline_score": baseline.get("score"),
        "candidate_score": candidate.get("score"),
        "reasons": reasons,
    }
    if args.json:
        print(json.dumps(out))
    else:
        verdict = "KEEP" if keep else "REJECT"
        print(f"{verdict} (score {out['baseline_score']} -> {out['candidate_score']}, margin {args.margin})")
        for reason in reasons:
            print(f"  - {reason}")
    return 0 if keep else 1


if __name__ == "__main__":
    sys.exit(main())
