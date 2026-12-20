package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorldStateAndPlanPaths(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping planner test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping planner test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	task, err := m.CreateTask("planner test", "reach domain admin", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindLoot, map[string]any{"type": "hash", "host": "dc01", "label": "svc NTLM"}, 5, "active", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindAccess, map[string]any{"host": "dc01", "principal": "svc", "privilege": "admin"}, 5, "granted", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{"vulnclass": "ADCS"}, 5, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	text, isErr, err := s.mcpWorldStateTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q,"extra":["domain"]}`, task.ID)))
	if err != nil || isErr {
		t.Fatalf("world_state: %s %v", text, err)
	}
	for _, want := range []string{"access", "admin", "admin:dc01", "credential", "loot:hash", "cred:dc01", "vuln:adcs", "domain"} {
		if !strings.Contains(text, fmt.Sprintf("%q", want)) {
			t.Fatalf("world_state missing %q: %s", want, text)
		}
	}

	text, isErr, err = s.mcpPlanPathsTool().Call(ctx, json.RawMessage(fmt.Sprintf(
		`{"task_id":%q,"goal":["domain_admin"],"facts":["domain"],"sensitivity":true}`, task.ID)))
	if err != nil || isErr {
		t.Fatalf("plan_paths: %s %v", text, err)
	}
	var report struct {
		Found bool `json:"found"`
		Plans []struct {
			Actions []struct {
				ID string `json:"id"`
			} `json:"actions"`
			Cost float64 `json:"cost"`
		} `json:"plans"`
		Sensitivity []map[string]any `json:"sensitivity"`
	}
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatalf("decode %q: %v", text, err)
	}
	if !report.Found || len(report.Plans) == 0 {
		t.Fatalf("no plan: %s", text)
	}
	// access + vuln:adcs is the shortest path to domain_admin.
	if got := report.Plans[0].Actions[0].ID; got != "adcs_abuse" {
		t.Fatalf("first action = %q, want adcs_abuse", got)
	}
	if len(report.Sensitivity) == 0 {
		t.Fatalf("sensitivity missing: %s", text)
	}
}
