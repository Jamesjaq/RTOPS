package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestExperienceLoop: an emulation failure becomes experience, and the planner
// prices the technique higher when experience is enabled.
func TestExperienceLoop(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping experience test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping experience test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	task, err := m.CreateTask("experience test", "learn from emulation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	startText, isErr, _ := s.mcpEmulationStartTool().Call(ctx, json.RawMessage(fmt.Sprintf(
		`{"task_id":%q,"actor":"lab-stack","techniques":["T1003.006"]}`, task.ID)))
	if isErr {
		t.Fatalf("emulation_start: %s", startText)
	}
	var started struct {
		PlanID int64 `json:"plan_id"`
	}
	_ = json.Unmarshal([]byte(startText), &started)
	if text, isErr, _ := s.mcpEmulationStepTool().Call(ctx, json.RawMessage(fmt.Sprintf(
		`{"task_id":%q,"plan_id":%d,"technique":"T1003.006","verdict":"failed","evidence":"no replication rights"}`, task.ID, started.PlanID))); isErr {
		t.Fatalf("emulation_step: %s", text)
	}

	recordText, isErr, _ := s.mcpExperienceRecordTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q}`, task.ID)))
	if isErr || !strings.Contains(recordText, `"recorded":1`) {
		t.Fatalf("experience_record = %s", recordText)
	}
	statsText, isErr, _ := s.mcpExperienceStatsTool().Call(ctx, json.RawMessage(`{"technique":"T1003.006"}`))
	if isErr {
		t.Fatalf("experience_stats: %s", statsText)
	}
	var stats struct {
		Experience []struct {
			Technique   string  `json:"technique"`
			Attempts    int     `json:"attempts"`
			SuccessRate float64 `json:"success_rate"`
		} `json:"experience"`
	}
	if err := json.Unmarshal([]byte(statsText), &stats); err != nil || len(stats.Experience) == 0 {
		t.Fatalf("experience_stats = %s (%v)", statsText, err)
	}
	if stats.Experience[0].Attempts < 1 || stats.Experience[0].SuccessRate >= 1 {
		t.Fatalf("experience after a failure = %+v", stats.Experience[0])
	}

	planCost := func(experience bool) float64 {
		t.Helper()
		text, isErr, err := s.mcpPlanPathsTool().Call(ctx, json.RawMessage(fmt.Sprintf(
			`{"facts":["domain_admin_access","domain"],"goal":["domain_admin"],"experience":%v}`, experience)))
		if err != nil || isErr {
			t.Fatalf("plan_paths(experience=%v): %s %v", experience, text, err)
		}
		var report struct {
			Plans []struct {
				Cost float64 `json:"cost"`
			} `json:"plans"`
			ExperienceApplied int `json:"experience_applied"`
		}
		if err := json.Unmarshal([]byte(text), &report); err != nil || len(report.Plans) == 0 {
			t.Fatalf("plan_paths(experience=%v) = %s (%v)", experience, text, err)
		}
		if experience && report.ExperienceApplied == 0 {
			t.Fatalf("experience was not applied: %s", text)
		}
		return report.Plans[0].Cost
	}
	plain, adjusted := planCost(false), planCost(true)
	if adjusted <= plain {
		t.Fatalf("experience-adjusted cost %v should exceed the plain cost %v", adjusted, plain)
	}
}
