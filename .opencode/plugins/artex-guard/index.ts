// artex-guard: relay OpenCode's permission decisions through ARTEX's guard and
// mirror OpenCode's tool activity into the ARTEX timeline.
//
// OpenCode executes shell commands and edits itself, outside ARTEX. This plugin
// asks ARTEX for a verdict (intercept rules, risk engine, emergency stop, egress
// policy) before such an action runs, and maps it onto OpenCode's permission
// prompt. It never blocks on ARTEX: the endpoint returns allow/ask/deny.
//
// Configuration (environment):
//   ARTEX_MCP_URL            ARTEX base URL       (default http://127.0.0.1:8787)
//   ARTEX_MCP_TOKEN          bearer token, if the server requires one
//   ARTEX_TASK_ID            task id to scope the guard (optional)
//   ARTEX_GUARD_FAIL_CLOSED  "1" asks instead of allowing when ARTEX is unreachable
//   ARTEX_GUARD_TIMEOUT_MS   request timeout      (default 5000)
//   ARTEX_GUARD_DISABLED     "1" turns the guard relay off
//   ARTEX_MIRROR_ACTIVITY    "0" turns the activity mirror off

import { readFileSync } from "node:fs"
import { join } from "node:path"
import { Plugin } from "@opencode/plugin"

const baseURL = (process.env.ARTEX_MCP_URL ?? "http://127.0.0.1:8787").replace(/\/+$/, "")
const token = process.env.ARTEX_MCP_TOKEN ?? ""
const failClosed = process.env.ARTEX_GUARD_FAIL_CLOSED === "1"
const timeoutMs = Number(process.env.ARTEX_GUARD_TIMEOUT_MS ?? "5000")

// OpenCode permission actions mapped onto the ARTEX tool surface the guard
// understands. Anything not listed here (including ARTEX's own MCP tools, which
// are guarded server-side) is left untouched.
const mapped: Record<string, { tool: string; input: (resources: string[]) => unknown }> = {
  shell: { tool: "Bash", input: (r) => ({ command: r.join("\n") }) },
  edit: { tool: "Write", input: (r) => ({ file_path: r[0] ?? "" }) },
  read: { tool: "Read", input: (r) => ({ file_path: r[0] ?? "" }) },
  webfetch: { tool: "WebFetch", input: (r) => ({ url: r[0] ?? "" }) },
  websearch: { tool: "web_search", input: (r) => ({ query: r.join(" ") }) },
}

function taskID(directory: string): string {
  if (process.env.ARTEX_TASK_ID) return process.env.ARTEX_TASK_ID
  try {
    return readFileSync(join(directory, ".artex-task"), "utf8").trim()
  } catch {
    return ""
  }
}

function clip(value: unknown, n: number): string {
  const text = typeof value === "string" ? value : (() => {
    try {
      return JSON.stringify(value)
    } catch {
      return String(value)
    }
  })()
  return text.length > n ? text.slice(0, n) + "…" : text
}

// post calls ARTEX with the shared auth. Failures are swallowed: mirroring and
// guarding must never break the agent's own tool call.
async function post(path: string, body: unknown, signal?: AbortSignal): Promise<unknown | undefined> {
  try {
    const response = await fetch(baseURL + path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
      signal,
    })
    if (!response.ok) return undefined
    return await response.json()
  } catch {
    return undefined
  }
}

// The plugin can be loaded from several config layers (global + project). The
// hooks live in one server process, so register them once via a process-global
// marker instead of guarding every shell command twice.
const LOADED = Symbol.for("rtops.artex-guard.loaded")

export default Plugin.define({
  id: "artex-guard",
  async setup(ctx) {
    if ((globalThis as Record<symbol, unknown>)[LOADED]) return
    ;(globalThis as Record<symbol, unknown>)[LOADED] = true

    if (process.env.ARTEX_GUARD_DISABLED !== "1") {
      await ctx.permission.hook("evaluate", async (event) => {
        const entry = mapped[event.action]
        if (!entry) return
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), timeoutMs)
        const verdict = (await post(
          "/guard/check",
          {
            task_id: taskID(ctx.location.directory),
            tool: entry.tool,
            input: entry.input(event.resources),
          },
          controller.signal,
        )) as { decision?: string; reason?: string } | undefined
        clearTimeout(timer)
        if (!verdict) {
          // ARTEX unreachable. Default: keep OpenCode's own decision. With
          // ARTEX_GUARD_FAIL_CLOSED=1, ask instead of silently allowing.
          if (failClosed && event.effect === "allow") {
            event.effect = "ask"
            event.message = "ARTEX guard is unreachable; confirm this action manually"
          }
          return
        }
        if (verdict.decision === "deny") {
          event.effect = "deny"
          event.message = verdict.reason ?? "Denied by the ARTEX guard"
        } else if (verdict.decision === "ask") {
          event.effect = "ask"
          event.message = verdict.reason ?? "ARTEX requires approval for this action"
        }
      })
    }

    if (process.env.ARTEX_MIRROR_ACTIVITY !== "0") {
      // Fire-and-forget: the mirror must not add latency to the tool call.
      const mirror = (kind: string, toolName: string, summary: string, detail: string, isError: boolean) => {
        const id = taskID(ctx.location.directory)
        if (!id) return
        void post("/activity", {
          task_id: id,
          worker: "opencode",
          kind,
          tool: toolName,
          summary,
          detail,
          is_error: isError,
        })
      }
      await ctx.tool.hook("execute.before", (event) => {
        // ARTEX MCP tools already write into the graph; mirror only the rest.
        if (String(event.tool).startsWith("artex_")) return
        mirror("tool_use", String(event.tool), `${event.tool}: ${clip(event.input, 300)}`, clip(event.input, 8000), false)
      })
      await ctx.tool.hook("execute.after", (event) => {
        if (String(event.tool).startsWith("artex_")) return
        const failed = event.status === "error"
        const detail = failed ? clip((event as { error?: unknown }).error, 8000) : clip((event as { result?: unknown }).result, 8000)
        mirror("tool_result", String(event.tool), `${event.tool} ${event.status}`, detail, failed)
      })
    }
  },
})
