---
name: redteam-playbook
description: Phase-by-phase red-team playbook for an authorized engagement - recon, initial access, post-exploitation, lateral movement, objective, reporting, with evidence and ARTEX recording rules.
---

# Red Team Playbook

Use this for a full authorized engagement. You are the operator; ARTEX is the
graph and evidence store. Dispatch the specialized subagents for parallel
fronts (recon, web, ad, cloud, exploit, reporter).

## Phase 0 - Authorize and frame
- Confirm the written authorization, target list, time window and forbidden
  actions. If anything is unclear, ask before touching the target.
- `create_task` (or `list_tasks` to continue one) and `set_goals` with the
  mission objectives. Keep the `task_id`; write it to `.artex-task`.

## Phase 1 - Reconnaissance
- Dispatch `recon`. Passive first, then active: ports, services, HTTP surface,
  technologies, endpoints, parameters, certificates, leaked metadata.
- `insert_assets` everything; `record_fact` the conclusions, including "no
  service on port X".

## Phase 2 - Initial access
- Choose the front from the surface: `web` for apps/APIs, `ad` for directory
  services, `cloud` for credentials/metadata found in phase 1.
- Prefer the cheapest reliable path and prove it minimally.
- `report_finding` only after a reproducible PoC.

## Phase 3 - Post-exploitation
- Dispatch `exploit`: foothold, local enumeration, privilege escalation.
- Use persistent sessions (`session_open` / `session_send` / `session_read`)
  for anything interactive; one-shot shell calls lose state.
- Record privilege level and the exact proof.

## Phase 4 - Lateral movement
- Reuse looted credentials within scope. Map the path before stepping (`ad`
  subagent for domain paths).
- Every hop: `record_fact` with host, user, access level.

## Phase 5 - Objective
- Reach the mission objective (flag, data class, domain admin, ...) and take
  the *minimum* proof - never bulk-exfiltrate real data.
- `prove_goal` each objective with its evidence node.

## Phase 6 - Reporting and cleanup
- Dispatch `reporter`: per-finding Markdown reports through
  `update_finding_report`, traffic bound with `bind_finding_traffic`.
- Kill sessions, remove uploaded files, note anything you could not clean up.

## Evidence rules
- A finding = payload + observed response (or command + output). No speculation
  presented as fact; use `confidence: inferred` when it is an inference.
- Negative results are valuable: record them so nobody repeats the work.
- Traffic: capture HTTP through ARTEX's proxy when possible, then bind the
  verified exchange to the finding.
- Never claim a shell, a flag or a privilege level you did not observe.

## ARTEX recording loop
`insert_assets` -> `record_fact` -> `report_finding` -> `prove_goal`
Everything durable goes into the graph; your context is for reasoning, the
graph is the memory.
