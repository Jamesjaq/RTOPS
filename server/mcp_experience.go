package server

// Cross-engagement experience over MCP: record what an engagement taught about
// each technique, read the aggregates back, and let the planner price actions
// by their historical reliability. This is the loop that makes the system
// better across engagements, not just within one.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
)

// experienceAdjustedCost raises the cost of an unreliable technique:
// rate 1 keeps the cost, rate 0 doubles it.
func experienceAdjustedCost(cost, rate float64) float64 {
	if cost <= 0 {
		cost = 1
	}
	if rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	return cost * (2 - rate)
}

func (s *Server) mcpExperienceTools() []mcpserver.Tool {
	return []mcpserver.Tool{s.mcpExperienceRecordTool(), s.mcpExperienceStatsTool()}
}

func (s *Server) mcpExperienceRecordTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "experience_record",
		Description: "Learn from a task's emulation plans: every executed technique (done/failed) updates the cross-engagement experience store.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."}},
			"required":   []any{"task_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			plans, err := task.Store.ListByKind(db.KindEmulation, 200)
			if err != nil {
				return err.Error(), true, nil
			}
			recorded := 0
			for _, node := range plans {
				var plan emulationPlan
				if err := json.Unmarshal(node.Payload, &plan); err != nil {
					continue
				}
				for _, step := range plan.Steps {
					if step.Status != "done" && step.Status != "failed" {
						continue
					}
					if err := s.m.pg.BumpTechniqueExperience(step.Technique, plan.Actor, step.Status == "done", 1, step.Status); err != nil {
						return err.Error(), true, nil
					}
					recorded++
				}
			}
			b, _ := json.Marshal(map[string]any{"recorded": recorded})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpExperienceStatsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "experience_stats",
		Description: "Cross-engagement technique statistics: attempts, successes, success rate and last outcome.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"technique": map[string]any{"type": "string", "description": "Filter by technique id (optional)."},
				"limit":     map[string]any{"type": "integer", "description": "Rows (default 100)."},
			},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Technique string `json:"technique"`
				Limit     int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			rows, err := s.m.pg.ListTechniqueExperience(a.Limit)
			if err != nil {
				return err.Error(), true, nil
			}
			out := []map[string]any{}
			for _, row := range rows {
				if a.Technique != "" && !strings.Contains(strings.ToLower(row.Technique), strings.ToLower(a.Technique)) {
					continue
				}
				rate := 0.0
				if row.Attempts > 0 {
					rate = float64(row.Successes) / float64(row.Attempts)
				}
				out = append(out, map[string]any{
					"technique": row.Technique, "tech_stack": row.TechStack,
					"attempts": row.Attempts, "successes": row.Successes,
					"success_rate": rate, "last_outcome": row.LastOutcome,
				})
			}
			b, _ := json.Marshal(map[string]any{"count": len(out), "experience": out})
			return string(b), false, nil
		},
	}
}
