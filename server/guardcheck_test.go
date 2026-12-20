package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeGuardInput(t *testing.T) {
	if got := string(normalizeGuardInput(json.RawMessage(`"ls -la"`))); got != `{"command":"ls -la"}` {
		t.Fatalf("bare string = %s", got)
	}
	if got := string(normalizeGuardInput(json.RawMessage(`{"command":"id"}`))); got != `{"command":"id"}` {
		t.Fatalf("object should pass through, got %s", got)
	}
	if got := string(normalizeGuardInput(nil)); got != `{}` {
		t.Fatalf("empty = %s", got)
	}
}

// TestGuardCheckEndpoint exercises POST /guard/check through the real mux.
func TestGuardCheckEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping guard check test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping guard check test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()

	do := func(body string, remote string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/guard/check", strings.NewReader(body))
		req.RemoteAddr = remote
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	decode := func(rec *httptest.ResponseRecorder) guardCheckResp {
		t.Helper()
		var out guardCheckResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return out
	}

	t.Setenv("ARTEX_MCP_TOKEN", "")
	rec := do(`{"tool":"Bash","input":{"command":"ls -la"}}`, "127.0.0.1:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback call: %d %s", rec.Code, rec.Body.String())
	}
	if v := decode(rec); v.Decision != "allow" {
		t.Fatalf("benign command decision = %q (%s)", v.Decision, v.Reason)
	}

	// A bare string input is accepted.
	if rec := do(`{"tool":"Bash","input":"ls"}`, "127.0.0.1:1234", nil); rec.Code != http.StatusOK {
		t.Fatalf("string input: %d %s", rec.Code, rec.Body.String())
	}

	// Validation and lookup errors.
	if rec := do(`{"input":{}}`, "127.0.0.1:1234", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing tool = %d, want 400", rec.Code)
	}
	if rec := do(`{"tool":"Bash","task_id":"999999"}`, "127.0.0.1:1234", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task = %d, want 404", rec.Code)
	}
	if rec := do(`not json`, "127.0.0.1:1234", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d, want 400", rec.Code)
	}

	// Non-loopback without a token is refused.
	if rec := do(`{"tool":"Bash"}`, "192.0.2.10:1234", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback = %d, want 401", rec.Code)
	}

	// With a configured token, the bearer is required.
	t.Setenv("ARTEX_MCP_TOKEN", "s3cret")
	if rec := do(`{"tool":"Bash"}`, "192.0.2.10:1234", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token = %d, want 401", rec.Code)
	}
	if rec := do(`{"tool":"Bash"}`, "192.0.2.10:1234", map[string]string{"Authorization": "Bearer s3cret"}); rec.Code != http.StatusOK {
		t.Fatalf("valid token = %d %s", rec.Code, rec.Body.String())
	}

	// Task-scoped verdict reuses the task's guard.
	t.Setenv("ARTEX_MCP_TOKEN", "")
	task, err := m.CreateTask("guard check test", "exercise the guard endpoint", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	rec = do(`{"tool":"Bash","task_id":"`+task.ID+`","input":{"command":"ls"}}`, "127.0.0.1:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("task call: %d %s", rec.Code, rec.Body.String())
	}

	// GET is not allowed.
	req := httptest.NewRequest(http.MethodGet, "/guard/check", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, req)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", getRec.Code)
	}
}
