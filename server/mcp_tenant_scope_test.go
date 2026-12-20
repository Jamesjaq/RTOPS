package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestTaskTenantIsolation: a task is only visible to its own tenant through the
// MCP task surface, and newly created tasks inherit the caller's tenant.
func TestTaskTenantIsolation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping isolation test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping isolation test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	ctxDefault := db.WithTenant(context.Background(), "default")
	tenantB := fmt.Sprintf("tenant-b-%d", time.Now().UnixNano()%1_000_000)
	taskB, err := m.CreateTaskWithOptions("tenant B task", "isolation", db.TaskCreateOptions{TenantID: tenantB})
	if err != nil {
		t.Fatal(err)
	}
	ctxB := db.WithTenant(context.Background(), tenantB)

	// get_task is refused across the boundary.
	if text, isErr, _ := s.mcpGetTaskTool().Call(ctxDefault, json.RawMessage(fmt.Sprintf(`{"task_id":%q}`, taskB.ID))); !isErr || !strings.Contains(text, "not found") {
		t.Fatalf("cross-tenant get_task = (%s, %v)", text, isErr)
	}

	// list_tasks hides it.
	listFor := func(ctx context.Context) string {
		t.Helper()
		text, isErr, err := s.mcpListTasksTool().Call(ctx, nil)
		if err != nil || isErr {
			t.Fatalf("list_tasks: %s %v", text, err)
		}
		return text
	}
	if strings.Contains(listFor(ctxDefault), `"id":"`+taskB.ID+`"`) {
		t.Fatalf("tenant B task leaked into the default list")
	}
	if !strings.Contains(listFor(ctxB), `"id":"`+taskB.ID+`"`) {
		t.Fatalf("tenant B does not see its own task")
	}

	// The shared ToolSet choke point refuses the other tenant's task.
	taskBNum, _ := strconv.ParseInt(taskB.ID, 10, 64)
	if _, task := s.mcpToolSet(ctxDefault, taskBNum); task != nil {
		t.Fatalf("default tenant got tenant B's ToolSet")
	}
	if _, task := s.mcpToolSet(ctxB, taskBNum); task == nil {
		t.Fatalf("tenant B cannot resolve its own task")
	}

	// create_task stamps the caller's tenant.
	created, isErr, err := s.mcpCreateTaskTool().Call(ctxB, json.RawMessage(`{"description":"created by B","goal":"stay in B"}`))
	if err != nil || isErr {
		t.Fatalf("create_task: %s %v", created, err)
	}
	var made struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(created), &made)
	stored, ok := m.Task(made.ID)
	if !ok || stored.TenantID != tenantB {
		t.Fatalf("created task tenant = %+v (want %s)", stored, tenantB)
	}
}
