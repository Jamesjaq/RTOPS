package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testServer() *Server {
	return &Server{
		Name:    "artex",
		Version: "test",
		Tools: func(context.Context) []Tool {
			return []Tool{
				{
					Name:        "echo",
					Description: "Echo the input",
					InputSchema: map[string]any{
						"type":       "object",
						"properties": map[string]any{"text": map[string]any{"type": "string"}},
					},
					Call: func(_ context.Context, args json.RawMessage) (string, bool, error) {
						var a struct{ Text string }
						_ = json.Unmarshal(args, &a)
						return "echo: " + a.Text, false, nil
					},
				},
				{
					Name: "boom",
					Call: func(context.Context, json.RawMessage) (string, bool, error) {
						panic("boom")
					},
				},
			}
		},
	}
}

func post(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeResponse(t *testing.T, rec *httptest.ResponseRecorder) response {
	t.Helper()
	var resp response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return resp
}

func TestInitialize(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	resp := decodeResponse(t, rec)
	if resp.Error != nil {
		t.Fatalf("unexpected error: %+v", resp.Error)
	}
	res := resp.Result.(map[string]any)
	if res["protocolVersion"] != protocolVersion {
		t.Fatalf("protocolVersion = %v", res["protocolVersion"])
	}
	caps := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Fatalf("capabilities missing tools: %v", caps)
	}
	info := res["serverInfo"].(map[string]any)
	if info["name"] != "artex" || info["version"] != "test" {
		t.Fatalf("serverInfo = %v", info)
	}
}

func TestInitializeNegotiatesVersion(t *testing.T) {
	h := testServer()
	check := func(requested, want string) {
		t.Helper()
		rec := post(t, h, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+requested+`"}}`)
		res := decodeResponse(t, rec).Result.(map[string]any)
		if got := res["protocolVersion"]; got != want {
			t.Fatalf("requested %s: got %v, want %s", requested, got, want)
		}
	}
	check("2025-11-25", "2025-11-25") // known legacy revision is echoed
	check("2026-07-28", protocolVersion)
	check("", protocolVersion)
}

func TestNotificationGets202(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("notification answered with body %q", rec.Body.String())
	}
}

func TestToolsList(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":"abc","method":"tools/list"}`)
	resp := decodeResponse(t, rec)
	if string(resp.ID) != `"abc"` {
		t.Fatalf("id not preserved: %s", resp.ID)
	}
	res := resp.Result.(map[string]any)
	tools := res["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("tools = %d", len(tools))
	}
	first := tools[0].(map[string]any)
	if first["name"] != "echo" || first["description"] != "Echo the input" {
		t.Fatalf("tool = %v", first)
	}
	if _, ok := first["inputSchema"].(map[string]any); !ok {
		t.Fatalf("missing inputSchema: %v", first)
	}
}

func TestToolsCall(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	resp := decodeResponse(t, rec)
	res := resp.Result.(map[string]any)
	if _, ok := res["isError"]; ok {
		t.Fatalf("unexpected isError: %v", res)
	}
	content := res["content"].([]any)
	block := content[0].(map[string]any)
	if block["type"] != "text" || block["text"] != "echo: hi" {
		t.Fatalf("content = %v", block)
	}
}

func TestToolsCallUnknown(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`)
	resp := decodeResponse(t, rec)
	if resp.Error == nil || resp.Error.Code != codeInvalidParams {
		t.Fatalf("error = %+v", resp.Error)
	}
}

func TestToolsCallPanicIsolated(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"boom"}}`)
	resp := decodeResponse(t, rec)
	if resp.Error != nil {
		t.Fatalf("panic should be a tool error, got protocol error %+v", resp.Error)
	}
	res := resp.Result.(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected isError, got %v", res)
	}
}

func TestUnknownMethod(t *testing.T) {
	rec := post(t, testServer(), `{"jsonrpc":"2.0","id":5,"method":"server/discover"}`)
	resp := decodeResponse(t, rec)
	if resp.Error == nil || resp.Error.Code != codeMethodNotFound {
		t.Fatalf("error = %+v", resp.Error)
	}
}

func TestParseError(t *testing.T) {
	rec := post(t, testServer(), `{not json`)
	resp := decodeResponse(t, rec)
	if resp.Error == nil || resp.Error.Code != codeParseError {
		t.Fatalf("error = %+v", resp.Error)
	}
}

func TestBatchNotificationsOnly(t *testing.T) {
	rec := post(t, testServer(), `[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
}

func TestGetAndDelete(t *testing.T) {
	h := testServer()
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if get.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", get.Code)
	}
	del := httptest.NewRecorder()
	h.ServeHTTP(del, httptest.NewRequest(http.MethodDelete, "/mcp", nil))
	if del.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d", del.Code)
	}
}

func TestEmptyCatalog(t *testing.T) {
	h := &Server{Name: "artex"}
	rec := post(t, h, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`)
	resp := decodeResponse(t, rec)
	res := resp.Result.(map[string]any)
	tools, _ := res["tools"].([]any)
	if len(tools) != 0 {
		t.Fatalf("tools = %v", tools)
	}
}
