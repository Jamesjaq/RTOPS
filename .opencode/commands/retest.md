---
description: Re-verify a finding and close the loop in ARTEX
agent: artex-pentester
---

Finding record id: $ARGUMENTS (task id in ARTEX_TASK_ID or .artex-task)

Do this:
1. `list_task_findings(task_id)` to get the finding's `finding_id` and
   `finding_node_id`, then `get_task_node_detail(task_id, id=finding_node_id)`
   for the original evidence and `get_finding_traffic(task_id, finding_id)`.
2. Re-run the original proof against the target with your own tools, exactly as
   the evidence describes. Capture the new request/response.
3. Decide honestly: `fixed` (no longer reproducible), `confirmed` (still
   reproducible), `inconclusive` (cannot verify right now).
4. `record_fact` with the new evidence, `update_finding_report` with a retest
   section, and `set_finding_status(finding_id, fixed|confirmed)`.
5. If it is fixed, say what change likely fixed it; if not, say what still
   works and what changed.
