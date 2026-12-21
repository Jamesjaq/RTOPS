package server

// Learned path ranking over MCP. The deterministic ranker (chain severity) is
// always available; this records labelled plan outcomes, trains a model only
// once there is enough data, and scores new plans with it. The model is a
// logistic regression today - the Score interface is what a graph model would
// replace later.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/planner"
)

func (s *Server) mcpPathRankTools() []mcpserver.Tool {
	return []mcpserver.Tool{
		s.mcpRecordPathOutcomeTool(), s.mcpPathRankTrainTool(),
		s.mcpPathRankStatusTool(), s.mcpPathRankScoreTool(),
	}
}

func (s *Server) mcpRecordPathOutcomeTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "record_path_outcome",
		Description: "Record whether a planned path succeeded (the label the learned path ranker trains on). " +
			"Pass the plan object from plan_paths and what actually happened.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
				"plan": map[string]any{
					"type":        "object",
					"description": "A plan from plan_paths (actions, cost, noise, final_facts).",
				},
				"success": map[string]any{"type": "boolean", "description": "Did following it produce the objective?"},
				"note":    map[string]any{"type": "string", "description": "Why it worked or not."},
			},
			"required": []any{"plan", "success"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID  json.RawMessage `json:"task_id"`
				Plan    planner.Plan    `json:"plan"`
				Success bool            `json:"success"`
				Note    string          `json:"note"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			if len(a.Plan.Actions) == 0 {
				return "plan with at least one action is required", true, nil
			}
			features, err := json.Marshal(planner.PlanFeatures(a.Plan))
			if err != nil {
				return err.Error(), true, nil
			}
			id, err := s.m.pg.AddPathOutcome(parseMCPID(a.TaskID), features, a.Success, a.Note)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"id": id, "features": json.RawMessage(features)})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpPathRankTrainTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "path_rank_train",
		Description: fmt.Sprintf("Train the path ranker from recorded outcomes. Refuses below %d samples instead of producing a decorative model.", planner.MinTrainingSamples),
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(_ context.Context, _ json.RawMessage) (string, bool, error) {
			rows, err := s.m.pg.ListPathOutcomes(10000)
			if err != nil {
				return err.Error(), true, nil
			}
			samples := make([]planner.Sample, 0, len(rows))
			for _, row := range rows {
				features := map[string]float64{}
				if err := json.Unmarshal(row.Features, &features); err != nil {
					continue // stale feature rows are ignored, not guessed
				}
				samples = append(samples, planner.Sample{Features: features, Success: row.Success})
			}
			model, err := planner.TrainModelGated(samples)
			if err != nil {
				return err.Error(), true, nil
			}
			model.TrainedAt = time.Now().UTC().Format(time.RFC3339)
			encoded, err := json.Marshal(model)
			if err != nil {
				return err.Error(), true, nil
			}
			if err := s.m.pg.SavePathRankModel(encoded, model.Samples); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"samples": model.Samples, "weights": model.Weights, "bias": model.Bias, "trained_at": model.TrainedAt})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpPathRankStatusTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "path_rank_status",
		Description: "Show how much training data exists and whether a model is active.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(_ context.Context, _ json.RawMessage) (string, bool, error) {
			rows, err := s.m.pg.ListPathOutcomes(10000)
			if err != nil {
				return err.Error(), true, nil
			}
			weights, samples, err := s.m.pg.GetPathRankModel()
			if err != nil {
				return err.Error(), true, nil
			}
			report := map[string]any{
				"outcomes": len(rows), "min_samples": planner.MinTrainingSamples,
				"model_active": weights != nil, "model_samples": samples,
			}
			if weights != nil {
				report["weights"] = json.RawMessage(weights)
			}
			if len(rows) < planner.MinTrainingSamples {
				report["note"] = "collect more outcomes before training"
			}
			b, _ := json.Marshal(report)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpPathRankScoreTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "path_rank_score",
		Description: "Score one plan with the trained ranker (probability that it succeeds). Fails clearly when no model is active.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"plan": map[string]any{"type": "object", "description": "Plan from plan_paths."},
			},
			"required": []any{"plan"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Plan planner.Plan `json:"plan"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			weights, _, err := s.m.pg.GetPathRankModel()
			if err != nil {
				return err.Error(), true, nil
			}
			if weights == nil {
				return "no model is active: record outcomes and run path_rank_train", true, nil
			}
			model := &planner.LinearModel{}
			if err := json.Unmarshal(weights, model); err != nil {
				return "stored model is corrupt: " + err.Error(), true, nil
			}
			score := model.Score(planner.PlanFeatures(a.Plan))
			b, _ := json.Marshal(map[string]any{"score": score, "samples": model.Samples})
			return string(b), false, nil
		},
	}
}
