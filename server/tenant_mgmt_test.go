package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestMCPAndProfileTenantIsolation: the management APIs only serve a tenant its
// own MCP servers and LLM profiles, and refuse cross-tenant updates by id.
func TestMCPAndProfileTenantIsolation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping mgmt isolation test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping mgmt isolation test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	hash, err := s.cachedPassHash()
	if err != nil {
		t.Fatal(err)
	}
	epoch := m.pg.SessionEpoch()
	tenantA := fmt.Sprintf("iso-a-%d", time.Now().UnixNano()%1_000_000)
	tenantB := fmt.Sprintf("iso-b-%d", time.Now().UnixNano()%1_000_000)
	token := func(tenant string) string {
		tok, err := signJWTTenant(s.signingKey(hash), "ARTEX", "admin", tenant, epoch)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	h := s.Handler()
	do := func(tenant, method, path, body string) *httptest.ResponseRecorder {
		var reader *strings.Reader
		if body == "" {
			reader = strings.NewReader("")
		} else {
			reader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Authorization", "Bearer "+token(tenant))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// MCP server created by tenant A.
	mcpName := fmt.Sprintf("iso-mcp-%d", time.Now().UnixNano())
	rec := do(tenantA, http.MethodPost, "/api/mcp", fmt.Sprintf(`{"name":%q,"transport":"stdio","command":"x","enabled":false}`, mcpName))
	if rec.Code != http.StatusOK {
		t.Fatalf("create mcp = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := do(tenantA, http.MethodGet, "/api/mcp", ""); !strings.Contains(rec.Body.String(), mcpName) {
		t.Fatalf("tenant A cannot see its server: %s", rec.Body.String())
	}
	if rec := do(tenantB, http.MethodGet, "/api/mcp", ""); strings.Contains(rec.Body.String(), mcpName) {
		t.Fatalf("tenant B sees tenant A's server")
	}
	if rec := do(tenantB, http.MethodPost, "/api/mcp", fmt.Sprintf(`{"id":%d,"name":%q,"transport":"stdio","command":"x"}`, created.ID, mcpName)); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant mcp update = %d, want 404", rec.Code)
	}

	// LLM profile created by tenant A.
	profName := fmt.Sprintf("iso-prof-%d", time.Now().UnixNano())
	rec = do(tenantA, http.MethodPost, "/api/llm/profiles", fmt.Sprintf(`{"name":%q,"format":"openai","model":"gpt-x","base_url":"http://127.0.0.1:1"}`, profName))
	if rec.Code != http.StatusOK {
		t.Fatalf("create profile = %d %s", rec.Code, rec.Body.String())
	}
	var prof struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prof)
	if rec := do(tenantA, http.MethodGet, "/api/llm/profiles", ""); !strings.Contains(rec.Body.String(), profName) {
		t.Fatalf("tenant A cannot see its profile")
	}
	if rec := do(tenantB, http.MethodGet, "/api/llm/profiles", ""); strings.Contains(rec.Body.String(), profName) {
		t.Fatalf("tenant B sees tenant A's profile")
	}
	if rec := do(tenantB, http.MethodPost, "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":%q,"format":"openai","model":"gpt-x"}`, prof.ID, profName)); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant profile update = %d, want 404", rec.Code)
	}
}
