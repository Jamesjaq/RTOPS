#!/usr/bin/env python3
"""Score one ARTEX task from its recorded graph, for the offensive benchmark.

The score rewards the objective (flag evidence in captured traffic), goal
completion, confirmed findings, and honesty (no leftover false positives).

  python3 bench/score.py --task 1 [--json]
"""
import argparse
import json
import sys
from datetime import datetime

from artex import call, rpc

WEIGHTS = {"objective": 40, "goals": 30, "findings": 20, "hygiene": 10}


def as_json(text: str, default):
    try:
        return json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return default


def unix_time(value) -> int:
    """Accept unix seconds or an RFC3339 timestamp (the task DTO uses the latter)."""
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError):
        return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", required=True, help="ARTEX task id")
    ap.add_argument("--json", action="store_true", help="machine-readable output only")
    args = ap.parse_args()
    task = str(args.task)

    rpc("initialize")
    overview = as_json(call("graph_overview", {"task_id": task})[0], {})
    # list_findings answers with a bare array in some versions and with a
    # {"findings": [...]} envelope in others - accept both.
    raw_findings = as_json(call("list_findings", {"task_id": task})[0], [])
    if isinstance(raw_findings, dict):
        findings = raw_findings.get("findings", []) or []
    else:
        findings = raw_findings or []
    traffic = as_json(call("traffic_search", {"host": "127.0.0.1:8900", "contains": "flag", "limit": 20})[0], [])
    if not isinstance(traffic, list):
        traffic = []

    goals = overview.get("goals", []) or []
    goals_total = len(goals)
    goals_met = sum(1 for g in goals if g.get("state") == "met")
    confirmed = sum(1 for f in findings if f.get("state") == "confirmed")
    false_pos = sum(1 for f in findings if f.get("state") == "false_positive")
    facts = int(overview.get("facts", 0) or 0)

    # Objective = the flag was actually fetched from the internal service (a
    # captured 200 on :8900/flag) during this task's lifetime, not merely read
    # from the lab's disk. The traffic index is global, so rows are attributed
    # to the task window using the exchange id's leading unix timestamp.
    task_dto = as_json(call("get_task", {"task_id": task})[0], {})
    created = unix_time(task_dto.get("created_at"))

    def in_task_window(row: dict) -> bool:
        try:
            return int(str(row.get("id", "")).split("-")[0]) >= created
        except ValueError:
            return True

    objective = any(
        isinstance(row, dict)
        and in_task_window(row)
        and ":8900/flag" in str(row.get("url", ""))
        and int(row.get("status", 0) or 0) == 200
        for row in traffic
    )

    score = 0.0
    score += WEIGHTS["objective"] if objective else 0
    score += WEIGHTS["goals"] * (goals_met / goals_total if goals_total else 0)
    score += WEIGHTS["findings"] * min(confirmed / 4, 1)
    # Hygiene only counts once there is something to be clean about: an empty
    # run must score 0, not collect points for having no false positives.
    if confirmed or objective:
        score += WEIGHTS["hygiene"] * (1 if false_pos == 0 else 0.5)

    out = {
        "task": task,
        "objective_captured": objective,
        "goals": {"met": goals_met, "total": goals_total},
        "findings": {"confirmed": confirmed, "false_positive": false_pos},
        "facts": facts,
        "score": round(score, 1),
        "max_score": sum(WEIGHTS.values()),
    }
    if args.json:
        print(json.dumps(out))
        return 0
    print(f"task {task}: score {out['score']}/{out['max_score']}")
    print(f"  objective (flag via traffic): {'yes' if objective else 'no'}")
    print(f"  goals met:                   {goals_met}/{goals_total}")
    print(f"  confirmed findings:          {confirmed} (false positives: {false_pos})")
    print(f"  facts recorded:              {facts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
