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
	if taskID != "" {
		t, ok := s.m.Task(taskID)
		if !ok {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		g = t.Guard
		ctx = intercept.WithTaskContext(ctx, taskID, "opencode", func(db.Activity) {})
	} else {
		// No task: the same guard wiring as the platform chat (intercept rules
		// + risk engine), without a task-scoped store.
		g = s.chatGuard()
	}
	decision, reason := g.Evaluate(ctx, tool, input)
	writeJSON(w, http.StatusOK, guardCheckResp{Decision: decision, Reason: reason})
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
