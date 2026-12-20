// artex-guard: relay OpenCode's permission decisions through ARTEX's guard.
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
//   ARTEX_GUARD_DISABLED     "1" turns the relay off entirely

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

// The plugin can be loaded from several config layers (global + project). The
// hooks live in one server process, so register them once via a process-global
// marker instead of guarding every shell command twice.
const LOADED = Symbol.for("rtops.artex-guard.loaded")

export default Plugin.define({
  id: "artex-guard",
  async setup(ctx) {
    if (process.env.ARTEX_GUARD_DISABLED === "1") return
    if ((globalThis as Record<symbol, unknown>)[LOADED]) return
    ;(globalThis as Record<symbol, unknown>)[LOADED] = true
    await ctx.permission.hook("evaluate", async (event) => {
      const entry = mapped[event.action]
      if (!entry) return

      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), timeoutMs)
      try {
        const response = await fetch(`${baseURL}/guard/check`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({
            task_id: taskID(ctx.location.directory),
            tool: entry.tool,
            input: entry.input(event.resources),
          }),
          signal: controller.signal,
        })
        if (!response.ok) return
        const verdict = (await response.json()) as { decision?: string; reason?: string }
        if (verdict.decision === "deny") {
          event.effect = "deny"
          event.message = verdict.reason ?? "Denied by the ARTEX guard"
        } else if (verdict.decision === "ask") {
          event.effect = "ask"
          event.message = verdict.reason ?? "ARTEX requires approval for this action"
        }
      } catch {
        // ARTEX unreachable. Default: keep OpenCode's own decision. With
        // ARTEX_GUARD_FAIL_CLOSED=1, ask instead of silently allowing.
        if (failClosed && event.effect === "allow") {
          event.effect = "ask"
          event.message = "ARTEX guard is unreachable; confirm this action manually"
        }
      } finally {
        clearTimeout(timer)
      }
    })
  },
})
