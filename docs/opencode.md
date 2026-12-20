# Driving ARTEX from OpenCode (no LLM API in ARTEX)

ARTEX's own engine is LLM-driven: a planner emits intents and workers execute
them. This mode removes that requirement. **OpenCode is the agent; ARTEX is the
tool, state and evidence backend.** You prompt OpenCode directly, and ARTEX runs
with no LLM profile, no API key and no model.

```
you ── prompt ──▶ OpenCode (agent, your model)
                     │  MCP tools over HTTP
                     ▼
                 ARTEX  (/mcp)  ── PostgreSQL: asset graph, exploration graph,
                                    findings, traffic, guard/intercept
```

## What runs where

| Concern | Owner in this mode |
| --- | --- |
| Reasoning, planning, tool choice | OpenCode |
| Shell / browser / HTTP execution | OpenCode's own tools |
| Asset + exploration graph, findings | ARTEX |
| Traffic recording proxy, evidence | ARTEX |
| Tool-call guard / intercept rules | ARTEX (applied inside `/mcp`) |
| Web dashboard, approvals | ARTEX UI |

ARTEX's planner/worker loops are not started. The UI remains useful for
inspecting tasks, assets, findings, traffic and pending approvals.

## Install

One line:

```bash
curl -fsSL https://raw.githubusercontent.com/Jamesjaq/RTOPS/main/install-opencode.sh | bash
```

It clones the repository to `~/.local/share/rtops` and installs the integration
into your OpenCode config (set `RTOPS_PROJECT_DIR` to install into one project
instead, `ARTEX_URL` if ARTEX is not on `127.0.0.1:8787`).

## Start

1. PostgreSQL and the ARTEX server (no LLM configuration needed):

   ```bash
   ./start.sh            # or: go run ./cmd/artex
   ```

2. OpenCode, from this repository (it picks up `opencode.json`):

   ```bash
   opencode
   ```

   If you run OpenCode from somewhere else, copy `opencode.json` (and the
   `.opencode/` directory) there, or run `opencode /path/to/ARTEX-Ultra`.

3. Prompt in plain language, for example:

   ```text
   /pentest https://lab.example.com
   ```

   or just: "Create an ARTEX task for lab.example.com and start with recon."

## The MCP endpoint

- URL: `http://127.0.0.1:8787/mcp` (the same port as the UI/API).
- Transport: Streamable HTTP, classic `initialize` handshake
  (`"protocol": "legacy"` in `opencode.json`).
- Authentication:
  - `ARTEX_MCP_TOKEN` set on the server → send it as
    `Authorization: Bearer <token>`;
  - otherwise a valid ARTEX JWT is accepted;
  - otherwise only loopback callers are allowed (the default bind address is
    `127.0.0.1`).

### Tools

Task management: `list_tasks`, `create_task`, `get_task`.

Per task (pass `task_id`): `graph_overview`, `node_detail`, `list_facts`,
`add_intent`, `record_fact`, `report_finding`, `list_findings`, `list_goals`,
`set_goals`, `prove_goal`, `set_constraints`, `add_hint`, `expand_digest`,
`list_worker_traces`, `search_all_worker_traces`, `get_worker_trace`,
`add_task_scope`, `list_untested_assets`.

Asset graph (task optional): `insert_assets`, `list_assets`, `list_companies`,
`add_company_scope`.

Traffic: `traffic_search`, `traffic_get`, `traffic_blob`, and
`set_traffic_capture` to turn recording on/off.

Finding workflow: `get_finding_traffic`, `bind_finding_traffic` (both take
`task_id`), `update_finding_report`, `list_task_findings`,
`get_task_node_detail`, `set_agent_traffic_binding`, `set_finding_status`.

Proof-carrying findings: `add_proof` (HTTP request or recorded command plus the
expected observation), `list_proofs`, `replay_proof` and `verify_findings`. A
replayed HTTP proof is classified reproduced / drifted / unproven, so a report
can be audited instead of trusted.

MCP ecosystem security: `mcp_audit` connects to an MCP server, inventories its
catalog, and reports metadata injection, hidden unicode, sensitive references,
read-only tools with execution parameters, auth/TLS hygiene and rug-pull changes
against the stored baseline. Run it on any server before trusting it - and on
our own `/mcp`.

Persistent sessions (tmux-backed, when tmux is installed): `session_open`,
`session_send`, `session_read`, `session_list`, `session_kill`. They hold a
shell between calls, which a one-shot shell cannot - use them for reverse
shells, ssh hops and exploit consoles. Sessions are namespaced `artex-*`.

Sliver C2 (when a Sliver binary is installed): `c2_status`, `c2_open`,
`c2_send`, `c2_read`, `c2_kill` drive the server/client consoles in persistent
sessions; the `sliver-c2` skill is the operational playbook.

`create_task` seeds the target asset from the description/goal but deliberately
does **not** start ARTEX's engine; the task is persisted as paused so a restart
cannot start ARTEX's planner/workers on a task that belongs to OpenCode.

## Subagents, skills and the browser

- Subagents in `.opencode/agents/`: `recon`, `web`, `ad`, `cloud`, `exploit`,
  `reporter`. Dispatch them from the main operator for parallel fronts.
- Skills in `skills/` are shared with ARTEX: `redteam-playbook`,
  `web-methodology`, `ad-attack`, `cloud-attack`, `privesc`, `pivot`,
  `credential-attacks`, `sliver-c2`, plus the existing `api-recon`,
  `playwright-cli` and `scopesentry`.
- `opencode.json` registers the Playwright MCP (`browser`) for browser-driven
  testing in this project. It is project-local; the global installer does not
  add it.

## Guard and approvals

Tool calls made through `/mcp` for a task are evaluated by the same guard as
the in-app agents: intercept rules, risk assessment and the emergency stop. A
rule that resolves to `ask` creates a pending approval, visible in the ARTEX UI;
the MCP call waits for it, bounded by `ARTEX_MCP_GUARD_TIMEOUT` (default `5m`).

Set `ARTEX_MCP_GUARD=off` to bypass guard evaluation for troubleshooting.

**OpenCode's own shell and edit actions.** The bundled `artex-guard` OpenCode
plugin (`.opencode/plugins/artex-guard/`) relays OpenCode permission decisions
through `POST /guard/check`, so commands OpenCode runs itself are judged by the
same intercept rules, risk engine, emergency stop and egress policy. A `deny`
verdict becomes a denial, and an `ask` verdict opens OpenCode's own confirmation
prompt.

- The endpoint has the same authentication as `/mcp` (loopback by default,
  `ARTEX_MCP_TOKEN`, or an ARTEX JWT).
- The guard is scoped to a task when `ARTEX_TASK_ID` is set, or when a
  `.artex-task` file containing the id exists in the project directory;
  otherwise the global rules and risk engine still apply.
- If ARTEX is unreachable the plugin keeps OpenCode's own decision. Set
  `ARTEX_GUARD_FAIL_CLOSED=1` to ask for confirmation instead.
- `ARTEX_GUARD_TIMEOUT_MS` (default `5000`) bounds the check.
- `ARTEX_GUARD_DISABLED=1` turns the relay off entirely.

**Activity mirror.** The same plugin posts OpenCode's tool actions to
`POST /activity`, so they appear in the task's timeline in the ARTEX console
(display-only rows, never fed back to an agent). `ARTEX_MIRROR_ACTIVITY=0`
disables it.

## Notes and limits

- The ARTEX chat page and the Auto/pentest chat agents still require an LLM
  profile; this mode does not replace them. Prompt OpenCode instead.
- `HTTP_PROXY`/`HTTPS_PROXY` for OpenCode's shell can point at the ARTEX
  recording proxy (`-proxy`, default `127.0.0.1:8788`) to capture HTTP traffic
  into ARTEX; trust its CA certificate for HTTPS.
