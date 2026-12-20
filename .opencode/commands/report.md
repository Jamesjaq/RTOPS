---
description: Write the engagement report from ARTEX findings
agent: reporter
---

Task id: $ARGUMENTS

Do this:
1. `list_task_findings(task_id)` for every confirmed finding.
2. For each one: `get_task_node_detail(task_id, id=finding_node_id)` and
   `get_finding_traffic(task_id, finding_id)`.
3. Write a Markdown report per finding with `update_finding_report`:
   overview, affected asset, impact, reproduction, evidence, remediation,
   severity justification. Only what the evidence supports.
4. Produce the consolidated engagement report in the workspace
   (`/engagement/report-<task_id>.md`): executive summary, scope, methodology,
   findings table with severity, attack narrative, and what was not tested.

If a finding has captured but unbound traffic, say so and ask before binding it.
