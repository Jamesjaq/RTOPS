package server

// Guard check endpoint for external agents. OpenCode executes shell commands
// and edits itself, outside ARTEX; its artex-guard plugin calls this endpoint
// before running an action, so the ARTEX guard (intercept rules, risk engine,
// emergency stop, egress policy) still decides. The verdict is advisory to the
// external agent's own permission UI; the same guard remains authoritative for
// every call that actually goes through /mcp.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

type guardCheckReq struct {
	TaskID string          `json:"task_id"`
	Tool   string          `json:"tool"`
	Input  json.RawMessage `json:"input"`
}

type guardCheckResp struct {
	Decision string `json:"decision"` // allow | ask | deny
	Reason   string `json:"reason,omitempty"`
}

// guardCheckHandler answers POST /guard/check. Authentication is the same as
// /mcp (loopback, ARTEX_MCP_TOKEN or an ARTEX JWT).
func (s *Server) guardCheckHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.mcpAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req guardCheckReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	tool := strings.TrimSpace(req.Tool)
	if tool == "" {
		writeErr(w, http.StatusBadRequest, "tool is required")
		return
	}
	input := normalizeGuardInput(req.Input)

	ctx := r.Context()
	taskID := strings.TrimSpace(req.TaskID)
	var g *guard.Guard
	var task *Task
	if taskID != "" {
		t, ok := s.m.Task(taskID)
		if !ok {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		task, g = t, t.Guard
		ctx = intercept.WithTaskContext(ctx, taskID, "opencode", func(db.Activity) {})
	} else {
		// No task: the same guard wiring as the platform chat (intercept rules
		// + risk engine), without a task-scoped store.
		g = s.chatGuard()
	}
	decision, reason := g.Evaluate(ctx, tool, input)
	// Authorization is separate from risk: a host outside the task's declared
	// scope is refused even when the risk verdict is benign.
	if task != nil && scopeRelevantTool(tool) {
		taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
		if as := s.m.Assets(); as != nil {
			if entries, err := as.ListTaskScope(taskNum); err == nil {
				if targets := outOfScopeTargets(entries, scopeText(tool, input)); len(targets) > 0 {
					decision = "deny"
					reason = "target outside the task scope: " + strings.Join(targets, ", ") +
						" (declare it with add_task_scope or an allow rule)"
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, guardCheckResp{Decision: decision, Reason: reason})
}

// scopeRelevantTool reports whether a tool contacts targets (and so must be
// checked against the declared scope).
func scopeRelevantTool(tool string) bool {
	switch tool {
	case "Bash", "shell_open", "shell_send", "WebFetch":
		return true
	}
	return false
}

// scopeText is everything in the call that could name a target: the decoded
// fields plus the raw JSON (so nothing is hidden by a field we did not name).
func scopeText(_ string, input json.RawMessage) string {
	var a struct {
		Command string `json:"command"`
		URL     string `json:"url"`
		Text    string `json:"text"`
	}
	_ = json.Unmarshal(input, &a)
	return stripProxySpecs(strings.Join([]string{a.Command, a.URL, a.Text, string(input)}, "\n"))
}

// normalizeGuardInput accepts either a JSON object (the ARTEX tool input) or a
// bare string (a command/URL), which is wrapped as {"command": ...} so risk and
// intercept rules see the same surface they do for a shell call.
func normalizeGuardInput(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, `"`) {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			b, _ := json.Marshal(map[string]string{"command": text})
			return b
		}
	}
	return raw
}
