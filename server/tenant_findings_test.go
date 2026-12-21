package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// TestFindingsLibraryTenantIsolation: the global findings library only serves a
// tenant findings of its own tasks, for the list, the detail and the stats.
func TestFindingsLibraryTenantIsolation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping findings isolation test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping findings isolation test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	hash, err := s.cachedPassHash()
	if err != nil {
		t.Fatal(err)
	}
	epoch := m.pg.SessionEpoch()
	stamp := time.Now().UnixNano() % 1_000_000
	tenantA := fmt.Sprintf("find-a-%d", stamp)
	tenantB := fmt.Sprintf("find-b-%d", stamp)
	token := func(tenant string) string {
		tok, err := signJWTTenant(s.signingKey(hash), "ARTEX", "admin", tenant, epoch)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	h := s.Handler()
	get := func(tenant, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token(tenant))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	marker := fmt.Sprintf("marker-%d", stamp)
	makeFinding := func(tenant, suffix string) int64 {
		t.Helper()
		task, err := m.CreateTaskWithOptions("findings "+tenant, "goal", db.TaskCreateOptions{TenantID: tenant})
		if err != nil {
			t.Fatal(err)
		}
		taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
		ctx := db.WithTenant(context.Background(), tenant)
		ts, _ := s.mcpToolSet(ctx, taskNum)
		var report actool.CoreTool
		for _, cand := range ts.MCPDomainTools() {
			if cand.Name() == "report_finding" {
				report = cand
				break
			}
		}
		if report == nil {
			t.Fatal("report_finding not available")
		}
		out, err := report.Call(ctx, []byte(fmt.Sprintf(
			`{"summary":"%s %s","vulnclass":"SQLi","severity":"high"}`, marker, suffix)), nil)
		if err != nil || out.IsError {
			t.Fatalf("report_finding: %+v %v", out, err)
		}
		return taskNum
	}
	taskA := makeFinding(tenantA, "alpha")
	_ = makeFinding(tenantB, "beta")

	listA := get(tenantA, "/api/exploration/findings?page=1&limit=50").Body.String()
	if !strings.Contains(listA, "alpha") || strings.Contains(listA, "beta") {
		t.Fatalf("tenant A list leaked or missed: %s", listA[:min(len(listA), 400)])
	}

	// The detail endpoint refuses the other tenant's finding.
	rowsA, err := m.pg.ListFindingsByTenant(tenantA, 10)
	if err != nil || len(rowsA) == 0 {
		t.Fatalf("no finding for A: %v", err)
	}
	fid := rowsA[0].ID
	if rec := get(tenantA, fmt.Sprintf("/api/exploration/findings/%d", fid)); rec.Code != http.StatusOK {
		t.Fatalf("tenant A detail = %d", rec.Code)
	}
	if rec := get(tenantB, fmt.Sprintf("/api/exploration/findings/%d", fid)); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail = %d, want 404", rec.Code)
	}

	// Stats are scoped too (the task dropdown is the leak-prone part).
	statsA := get(tenantA, "/api/exploration/findings/stats").Body.String()
	if !strings.Contains(statsA, "findings "+tenantA) || strings.Contains(statsA, "findings "+tenantB) {
		t.Fatalf("tenant A stats leaked or missed: %s", statsA[:min(len(statsA), 400)])
	}
	_ = taskA
}
