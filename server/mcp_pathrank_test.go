package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestPathRankPipeline: outcomes are recorded, the model trains, and it ranks a
// cheap plan above an expensive one.
func TestPathRankPipeline(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping path rank test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping path rank test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	ctx := context.Background()

	planJSON := func(cost float64) string {
		return fmt.Sprintf(`{"actions":[{"id":"a","grants":["access"],"cost":%v,"noise":1}],"cost":%v,"noise":1}`, cost, cost)
	}
	for i := 0; i < 30; i++ {
		for _, sample := range []struct {
			cost    float64
			success bool
		}{{1, true}, {9, false}} {
			text, isErr, err := s.mcpRecordPathOutcomeTool().Call(ctx, json.RawMessage(fmt.Sprintf(
				`{"plan":%s,"success":%v,"note":"synthetic test pattern"}`, planJSON(sample.cost), sample.success)))
			if err != nil || isErr {
				t.Fatalf("record_path_outcome: %s %v", text, err)
			}
		}
	}

	text, isErr, err := s.mcpPathRankTrainTool().Call(ctx, nil)
	if err != nil || isErr {
		t.Fatalf("path_rank_train: %s %v", text, err)
	}
	status, isErr, _ := s.mcpPathRankStatusTool().Call(ctx, nil)
	if isErr || !strings.Contains(status, `"model_active":true`) {
		t.Fatalf("path_rank_status = %s", status)
	}

	score := func(cost float64) float64 {
		t.Helper()
		text, isErr, err := s.mcpPathRankScoreTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"plan":%s}`, planJSON(cost))))
		if err != nil || isErr {
			t.Fatalf("path_rank_score: %s %v", text, err)
		}
		var out struct {
			Score float64 `json:"score"`
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("decode %q: %v", text, err)
		}
		return out.Score
	}
	if cheap, expensive := score(1), score(9); cheap <= expensive {
		t.Fatalf("model ranks cheap=%v <= expensive=%v", cheap, expensive)
	}
}
