package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestEmulationPlan(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping emulation test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping emulation test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	task, err := m.CreateTask("emulation test", "exercise the plan tools", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	text, isErr, err := s.mcpEmulationStartTool().Call(ctx, json.RawMessage(fmt.Sprintf(
		`{"task_id":%q,"name":"lab-actor","actor":"APT-lab","steps":[{"technique":"T1558.003","action":"kerberoast"},{"technique":"t1003.006"}]}`, task.ID)))
	if err != nil || isErr {
		t.Fatalf("emulation_start: %s %v", text, err)
	}
	var started struct {
		PlanID int64 `json:"plan_id"`
		Steps  int   `json:"steps"`
	}
	if err := json.Unmarshal([]byte(text), &started); err != nil || started.PlanID == 0 || started.Steps != 2 {
		t.Fatalf("emulation_start = %q (%v)", text, err)
	}

	coverage := func() map[string]any {
		t.Helper()
		text, isErr, err := s.mcpEmulationCoverageTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q,"plan_id":%d}`, task.ID, started.PlanID)))
		if err != nil || isErr {
			t.Fatalf("emulation_coverage: %s %v", text, err)
		}
		var page struct {
			Plans []map[string]any `json:"plans"`
		}
		_ = json.Unmarshal([]byte(text), &page)
		if len(page.Plans) != 1 {
			t.Fatalf("plans = %s", text)
		}
		return page.Plans[0]
	}
	if c := coverage(); c["executed"] != float64(0) || c["total"] != float64(2) {
		t.Fatalf("initial coverage = %+v", c)
	}

	step := func(extra string) string {
		t.Helper()
		text, isErr, err := s.mcpEmulationStepTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q,"plan_id":%d%s}`, task.ID, started.PlanID, extra)))
		if err != nil || isErr {
			t.Fatalf("emulation_step: %s %v", text, err)
		}
		return text
	}
	if out := step(`,"technique":"T1558.003","verdict":"done","evidence":"kerberoast hash cracked"`); !strings.Contains(out, `"counts":{"done":1`) {
		t.Fatalf("step 1 = %s", out)
	}
	if c := coverage(); c["executed"] != float64(1) {
		t.Fatalf("coverage after one step = %+v", c)
	}
	if out := step(`,"technique":"T1003.006","verdict":"failed","evidence":"no replication rights"`); !strings.Contains(out, `"complete":true`) {
		t.Fatalf("final step = %s", out)
	}
	c := coverage()
	if c["coverage"] != float64(1) || c["state"] != "done" {
		t.Fatalf("final coverage = %+v", c)
	}

	// The evidence facts are chained to the plan.
	facts, _ := task.Store.ListByKind("fact", 100)
	if len(facts) < 2 {
		t.Fatalf("expected evidence facts, got %d", len(facts))
	}

	// Validation.
	if text, isErr, _ := s.mcpEmulationStartTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q,"techniques":["not-a-technique"]}`, task.ID))); !isErr || !strings.Contains(text, "invalid ATT&CK") {
		t.Fatalf("invalid technique accepted: %s", text)
	}
	if text, isErr, _ := s.mcpEmulationStepTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q,"plan_id":%d,"technique":"T9999","verdict":"done"}`, task.ID, started.PlanID))); !isErr {
		t.Fatalf("unknown step accepted: %s", text)
	}
}
