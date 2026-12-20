package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestHTTPTaskTenantGuard: the web API never serves one tenant's task to
// another, for direct access or in the list.
func TestHTTPTaskTenantGuard(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping HTTP tenant test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping HTTP tenant test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	tenantB := fmt.Sprintf("http-b-%d", time.Now().UnixNano()%1_000_000)
	taskB, err := m.CreateTaskWithOptions("tenant B task", "isolation", db.TaskCreateOptions{TenantID: tenantB})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := s.cachedPassHash()
	if err != nil {
		t.Fatal(err)
	}
	epoch := m.pg.SessionEpoch()
	token := func(tenant string) string {
		t.Helper()
		tok, err := signJWTTenant(s.signingKey(hash), "ARTEX", "admin", tenant, epoch)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	h := s.Handler()
	do := func(tenant, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token(tenant))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := do("default", "/api/tasks/"+taskB.ID); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant task = %d, want 404", rec.Code)
	}
	if rec := do(tenantB, "/api/tasks/"+taskB.ID); rec.Code != http.StatusOK {
		t.Fatalf("own task = %d %s", rec.Code, rec.Body.String())
	}

	marker := `"id":"` + taskB.ID + `"`
	if rec := do("default", "/api/tasks"); strings.Contains(rec.Body.String(), marker) {
		t.Fatalf("tenant B task leaked into the default list")
	}
	if rec := do(tenantB, "/api/tasks"); !strings.Contains(rec.Body.String(), marker) {
		t.Fatalf("tenant B cannot see its own task in the list")
	}
}
