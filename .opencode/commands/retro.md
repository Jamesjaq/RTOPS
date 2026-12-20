---
description: Post-engagement review and concrete improvements
agent: orchestrator
---

Task id: $ARGUMENTS

1. Call `task_retrospective(task_id)` and read every lever.
2. Judge each one honestly:
   - missing skills -> propose the skill (name, description, what it must cover);
   - open goals with no facts -> say what progress was never recorded;
   - findings without proven goals -> prove or dismiss them;
   - stale sessions -> close them;
   - coverage gaps -> list what was never tested.
3. Propose at most five concrete changes (skill files, agent prompt lines,
   playbook steps), each with the problem it fixes and the expected effect.
4. Ask before editing any skill or agent file; then write the approved changes.
5. Finish with a short "what went well / what to change next time" summary.
