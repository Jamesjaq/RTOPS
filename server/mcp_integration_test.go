package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestMCPEndpoint drives the /mcp endpoint through the real mux and database:
// handshake, catalog, task creation without an engine, and a task-scoped write.
func TestMCPEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping MCP endpoint test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping MCP endpoint test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()

	var nextID int
	call := func(method string, params any) map[string]any {
		t.Helper()
		nextID++
		body := map[string]any{"jsonrpc": "2.0", "id": nextID, "method": method}
		if params != nil {
			body["params"] = params
		}
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(b)))
		req.RemoteAddr = "127.0.0.1:4242"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d body %s", method, rec.Code, rec.Body.String())
		}
		var resp struct {
			Result map[string]any `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: decode %q: %v", method, rec.Body.String(), err)
		}
		if resp.Error != nil {
			t.Fatalf("%s: rpc error %d %s", method, resp.Error.Code, resp.Error.Message)
		}
		return resp.Result
	}

	init := call("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}})
	if init["protocolVersion"] == nil {
		t.Fatalf("initialize result = %v", init)
	}

	list := call("tools/list", nil)
	tools, _ := list["tools"].([]any)
	names := map[string]bool{}
	for _, raw := range tools {
		if tool, ok := raw.(map[string]any); ok {
			names[fmt.Sprint(tool["name"])] = true
		}
	}
	for _, want := range []string{"list_tasks", "create_task", "record_fact", "graph_overview", "report_finding", "list_assets"} {
		if !names[want] {
			t.Fatalf("tool %q missing from catalog (%d tools)", want, len(names))
		}
	}

	toolText := func(name string, args map[string]any) (string, bool) {
		t.Helper()
		res := call("tools/call", map[string]any{"name": name, "arguments": args})
		content, _ := res["content"].([]any)
		var text string
		if len(content) > 0 {
			if block, ok := content[0].(map[string]any); ok {
				text, _ = block["text"].(string)
			}
		}
		isErr, _ := res["isError"].(bool)
		return text, isErr
	}

	// Create a task through MCP: no LLM profile, and the engine is not started.
	text, isErr := toolText("create_task", map[string]any{
		"description": "MCP integration test",
		"goal":        "exercise the MCP endpoint",
		"name":        fmt.Sprintf("mcp-itest-%d", nextID),
	})
	if isErr {
		t.Fatalf("create_task failed: %s", text)
	}
	var created struct {
		ID           string `json:"id"`
		EnginePaused bool   `json:"engine_paused"`
	}
	if err := json.Unmarshal([]byte(text), &created); err != nil || created.ID == "" {
		t.Fatalf("create_task result %q: %v", text, err)
	}
	if s.engine.Started(created.ID) {
		t.Fatalf("external task %s must not start the ARTEX engine", created.ID)
	}
	if !created.EnginePaused {
		t.Fatalf("external task %s should be persisted as paused: %s", created.ID, text)
	}

	// A task-scoped write lands in the task's exploration graph.
	factText, isErr := toolText("record_fact", map[string]any{
		"task_id":    created.ID,
		"summary":    "MCP record_fact writes a fact node",
		"detail":     "integration test",
		"confidence": "observed",
	})
	if isErr {
		t.Fatalf("record_fact failed: %s", factText)
	}
	overview, isErr := toolText("graph_overview", map[string]any{"task_id": created.ID})
	if isErr {
		t.Fatalf("graph_overview failed: %s", overview)
	}
	if !strings.Contains(overview, "MCP record_fact writes a fact node") {
		t.Fatalf("graph_overview does not show the recorded fact: %s", overview)
	}

	// Missing task_id on a task-scoped tool is a clear tool error, not a panic.
	if text, isErr := toolText("record_fact", map[string]any{"summary": "no task"}); !isErr || !strings.Contains(text, "task_id") {
		t.Fatalf("record_fact without task_id = (%q, %v)", text, isErr)
	}
}
