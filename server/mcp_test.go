package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestWithMCPTaskParamAddsPropertyAndRequirement(t *testing.T) {
	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"summary": map[string]any{"type": "string"}},
		"required":   []any{"summary"},
	}
	out := withMCPTaskParam(schema, true)
	props := out["properties"].(map[string]any)
	if _, ok := props["task_id"]; !ok {
		t.Fatalf("task_id missing from properties: %v", props)
	}
	if _, ok := props["summary"]; !ok {
		t.Fatalf("original property lost: %v", props)
	}
	req := out["required"].([]any)
	if len(req) != 2 || req[1] != "task_id" {
		t.Fatalf("required = %v", req)
	}
	// The input schema must not be mutated: the probe tool is shared.
	if _, ok := schema["properties"].(map[string]any)["task_id"]; ok {
		t.Fatal("withMCPTaskParam mutated its input schema")
	}
}

func TestWithMCPTaskParamOptional(t *testing.T) {
	out := withMCPTaskParam(map[string]any{"type": "object"}, false)
	if _, ok := out["required"]; ok {
		t.Fatalf("optional task_id should not add required: %v", out)
	}
	if _, ok := out["properties"].(map[string]any)["task_id"]; !ok {
		t.Fatalf("task_id missing: %v", out)
	}
}

func TestWithMCPTaskParamStringRequired(t *testing.T) {
	out := withMCPTaskParam(map[string]any{"required": []string{"a"}}, true)
	req := out["required"].([]any)
	if len(req) != 2 || req[0] != "a" || req[1] != "task_id" {
		t.Fatalf("required = %v", req)
	}
}

func TestSplitMCPTaskID(t *testing.T) {
	cases := []struct {
		raw     string
		wantID  int64
		wantKey bool
	}{
		{`{"task_id": 5, "summary": "x"}`, 5, false},
		{`{"task_id": "7"}`, 7, false},
		{`{"summary": "x"}`, 0, false},
		{`{}`, 0, false},
	}
	for _, tc := range cases {
		args, id, err := splitMCPTaskID(json.RawMessage(tc.raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if id != tc.wantID {
			t.Fatalf("%s: id = %d, want %d", tc.raw, id, tc.wantID)
		}
		var m map[string]any
		_ = json.Unmarshal(args, &m)
		if _, ok := m["task_id"]; ok != tc.wantKey {
			t.Fatalf("%s: task_id still present in %s", tc.raw, args)
		}
	}
	if _, _, err := splitMCPTaskID(json.RawMessage(`[1]`)); err == nil {
		t.Fatal("expected an error for a non-object argument")
	}
}

func TestParseMCPID(t *testing.T) {
	if got := parseMCPID(json.RawMessage(`12`)); got != 12 {
		t.Fatalf("number = %d", got)
	}
	if got := parseMCPID(json.RawMessage(`"12"`)); got != 12 {
		t.Fatalf("string = %d", got)
	}
	if got := parseMCPID(json.RawMessage(`"nope"`)); got != 0 {
		t.Fatalf("bad string = %d", got)
	}
	if got := parseMCPID(nil); got != 0 {
		t.Fatalf("nil = %d", got)
	}
}

func TestMCPResultText(t *testing.T) {
	text, isErr := mcpResultText(actool.Text("hello"))
	if text != "hello" || isErr {
		t.Fatalf("text = %q err = %v", text, isErr)
	}
	text, isErr = mcpResultText(actool.Errorf("bad"))
	if text != "bad" || !isErr {
		t.Fatalf("text = %q err = %v", text, isErr)
	}
}

func TestMCPAuthorizedLoopback(t *testing.T) {
	t.Setenv("ARTEX_MCP_TOKEN", "")
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	if !s.mcpAuthorized(req) {
		t.Fatal("loopback without a token should be authorized")
	}
	req.RemoteAddr = "192.0.2.10:12345"
	if s.mcpAuthorized(req) {
		t.Fatal("non-loopback without a token must not be authorized")
	}
}

func TestMCPAuthorizedToken(t *testing.T) {
	t.Setenv("ARTEX_MCP_TOKEN", "s3cret")
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	if s.mcpAuthorized(req) {
		t.Fatal("missing token must be rejected")
	}
	req.Header.Set("Authorization", "Bearer s3cret")
	if !s.mcpAuthorized(req) {
		t.Fatal("matching token should be authorized")
	}
	req.Header.Set("Authorization", "Bearer wrong")
	if s.mcpAuthorized(req) {
		t.Fatal("wrong token must be rejected")
	}
}
