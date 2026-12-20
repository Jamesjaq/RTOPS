package server

// Activity mirroring for the external agent. OpenCode executes the work, so
// without this its shell/edit actions are invisible in ARTEX's console. The
// artex-guard plugin posts each action here and it lands in the task's normal
// activity stream (display-only rows without a node id, so they are never fed
// back into any agent's context).

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type mirrorActivityReq struct {
	TaskID  string `json:"task_id"`
	Worker  string `json:"worker"`
	Kind    string `json:"kind"`
	Tool    string `json:"tool"`
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
	IsError bool   `json:"is_error"`
}

const (
	mirrorMaxSummary = 2000
	mirrorMaxDetail  = 64 << 10
	mirrorMaxTool    = 100
	mirrorMaxWorker  = 100
	mirrorMaxBody    = mirrorMaxDetail + 4096
)

func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// POST /activity - appends one external-agent action to a task's activity
// stream. Same authentication as /mcp and /guard/check.
func (s *Server) mirrorActivityHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.mcpAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req mirrorActivityReq
	if err := json.NewDecoder(io.LimitReader(r.Body, mirrorMaxBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		writeErr(w, http.StatusBadRequest, "task_id is required")
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	kind := strings.TrimSpace(req.Kind)
	switch kind {
	case "tool_use", "tool_result", "text":
	default:
		kind = "text"
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "opencode"
	}
	s.engine.emitActivity(t, db.Activity{
		Worker:  clipString(worker, mirrorMaxWorker),
		Kind:    kind,
		Tool:    clipString(strings.TrimSpace(req.Tool), mirrorMaxTool),
		Summary: clipString(req.Summary, mirrorMaxSummary),
		Detail:  clipString(req.Detail, mirrorMaxDetail),
		IsError: req.IsError,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
