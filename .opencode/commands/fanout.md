---
description: Fan out parallel subagents over a target and merge their results
agent: orchestrator
---

Target: $ARGUMENTS

1. Resolve the task (`list_tasks` / `create_task`), then `engagement_digest`.
2. Dispatch these subagents IN PARALLEL (all in one message, they run in the
   background), each with the task id, the target and its own boundaries:
   - `recon` - surface mapping, asset registration
   - `web` - web/API testing on the discovered endpoints
   - `ad` - only if the target is a directory service
   - `cloud` - only if credentials or cloud metadata are in play
3. Each subagent must return: what it tested, confirmed findings with evidence,
   and what it could not test. Negative results are recorded as facts.
4. Wait for all of them, check every claim against its evidence, dedup, and
   update the goals (`prove_goal` when an objective is proven).
5. Summarize: attack surface, confirmed findings, open questions, next steps.
