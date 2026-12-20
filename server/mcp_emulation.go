package server

// Adversary emulation over MCP. A plan is a set of ATT&CK techniques with a
// per-technique status; executing a step records the evidence as a fact and
// advances the plan, and coverage answers "how much of this actor's behavior
// did we actually exercise?". It follows the structure of SCEN&R / CTID
// emulation plans (steps bound to a session, explicit pre/post state) without
// inventing a new execution engine: the agent executes, ARTEX records.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
)

var techniqueIDRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// emulationStep is one technique attempt within a plan.
type emulationStep struct {
	Technique string `json:"technique"`
	Action    string `json:"action,omitempty"`
	Status    string `json:"status"` // pending|done|failed|skipped
	Evidence  string `json:"evidence,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// emulationPlan is the node payload of a db.KindEmulation node.
type emulationPlan struct {
	Name    string          `json:"name"`
	Actor   string          `json:"actor,omitempty"`
	Created string          `json:"created_by,omitempty"`
	Steps   []emulationStep `json:"steps"`
}

func (p *emulationPlan) counts() map[string]int {
	out := map[string]int{"pending": 0, "done": 0, "failed": 0, "skipped": 0}
	for _, step := range p.Steps {
		out[step.Status]++
	}
	return out
}

func (p *emulationPlan) terminal() bool {
	for _, step := range p.Steps {
		if step.Status == "pending" {
			return false
		}
	}
	return true
}

// loadEmulationPlan reads and validates a plan node of the given task.
func loadEmulationPlan(task *Task, planID int64) (*emulationPlan, error) {
	node, err := task.Store.GetNode(planID)
	if err != nil {
		return nil, err
	}
	if node == nil || node.Kind != db.KindEmulation {
		return nil, fmt.Errorf("node %d is not an emulation plan of this task", planID)
	}
	plan := &emulationPlan{}
	if err := json.Unmarshal(node.Payload, plan); err != nil {
		return nil, fmt.Errorf("plan %d payload: %w", planID, err)
	}
	return plan, nil
}

func normalizeTechnique(raw string) (string, error) {
	tech := strings.ToUpper(strings.TrimSpace(raw))
	if !techniqueIDRe.MatchString(tech) {
		return "", fmt.Errorf("invalid ATT&CK technique id %q (expected T1234 or T1234.001)", raw)
	}
	return tech, nil
}

func (s *Server) mcpEmulationTools() []mcpserver.Tool {
	return []mcpserver.Tool{s.mcpEmulationStartTool(), s.mcpEmulationStepTool(), s.mcpEmulationCoverageTool()}
}

func (s *Server) mcpEmulationStartTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "emulation_start",
		Description: "Create an adversary-emulation plan: a named set of ATT&CK techniques to execute and prove. " +
			"Pass steps ([{technique, action}]) or techniques ([T1558.003, ...]). Then run them and call emulation_step.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id":    map[string]any{"type": "integer", "description": "ARTEX task id."},
				"name":       map[string]any{"type": "string", "description": "Plan name."},
				"actor":      map[string]any{"type": "string", "description": "Emulated actor/sector (optional)."},
				"techniques": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ATT&CK technique ids."},
				"steps": map[string]any{"type": "array", "items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"technique": map[string]any{"type": "string"},
						"action":    map[string]any{"type": "string"},
					},
					"required": []any{"technique"},
				}, "description": "Alternative to techniques: ordered steps with an action description."},
			},
			"required": []any{"task_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID     json.RawMessage `json:"task_id"`
				Name       string          `json:"name"`
				Actor      string          `json:"actor"`
				Techniques []string        `json:"techniques"`
				Steps      []struct {
					Technique string `json:"technique"`
					Action    string `json:"action"`
				} `json:"steps"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			steps := []emulationStep{}
			for _, step := range a.Steps {
				tech, err := normalizeTechnique(step.Technique)
				if err != nil {
					return err.Error(), true, nil
				}
				steps = append(steps, emulationStep{Technique: tech, Action: step.Action, Status: "pending"})
			}
			if len(steps) == 0 {
				for _, rawTech := range a.Techniques {
					tech, err := normalizeTechnique(rawTech)
					if err != nil {
						return err.Error(), true, nil
					}
					steps = append(steps, emulationStep{Technique: tech, Status: "pending"})
				}
			}
			if len(steps) == 0 {
				return "techniques or steps is required", true, nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				name = "emulation-" + time.Now().Format("20060102-150405")
			}
			plan := emulationPlan{Name: name, Actor: a.Actor, Created: "opencode", Steps: steps}
			payload, _ := json.Marshal(plan)
			var payloadMap map[string]any
			_ = json.Unmarshal(payload, &payloadMap)
			planID, err := task.Store.AddNode(db.KindEmulation, payloadMap, 5, "planned", "opencode", nil)
			if err != nil {
				return err.Error(), true, nil
			}
			if origin, _ := task.Store.OriginFactID(); origin > 0 {
				_ = task.Store.Link(origin, db.RelSpawns, planID)
			}
			b, _ := json.Marshal(map[string]any{"plan_id": planID, "name": name, "steps": len(steps)})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpEmulationStepTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "emulation_step",
		Description: "Mark one emulation step executed (done/failed/skipped) with its evidence. The plan advances and the evidence is recorded as a fact.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id":    map[string]any{"type": "integer"},
				"plan_id":    map[string]any{"type": "integer", "description": "Plan node id from emulation_start."},
				"technique":  map[string]any{"type": "string", "description": "Technique of the step to update (first pending match)."},
				"step_index": map[string]any{"type": "integer", "description": "Zero-based step index (overrides technique)."},
				"verdict":    map[string]any{"type": "string", "enum": []string{"done", "failed", "skipped"}},
				"evidence":   map[string]any{"type": "string", "description": "Command/output or finding that proves the step."},
			},
			"required": []any{"task_id", "plan_id", "verdict"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID    json.RawMessage `json:"task_id"`
				PlanID    int64           `json:"plan_id"`
				Technique string          `json:"technique"`
				StepIndex *int            `json:"step_index"`
				Verdict   string          `json:"verdict"`
				Evidence  string          `json:"evidence"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			switch a.Verdict {
			case "done", "failed", "skipped":
			default:
				return "verdict must be done, failed or skipped", true, nil
			}
			plan, err := loadEmulationPlan(task, a.PlanID)
			if err != nil {
				return err.Error(), true, nil
			}
			idx := -1
			if a.StepIndex != nil {
				if *a.StepIndex >= 0 && *a.StepIndex < len(plan.Steps) {
					idx = *a.StepIndex
				}
			} else if a.Technique != "" {
				tech, err := normalizeTechnique(a.Technique)
				if err != nil {
					return err.Error(), true, nil
				}
				for i, step := range plan.Steps {
					if step.Technique == tech && step.Status == "pending" {
						idx = i
						break
					}
				}
			}
			if idx < 0 {
				return "no matching pending step (give technique or step_index)", true, nil
			}
			plan.Steps[idx].Status = a.Verdict
			plan.Steps[idx].Evidence = a.Evidence
			plan.Steps[idx].UpdatedAt = time.Now().Format(time.RFC3339)
			payload, _ := json.Marshal(plan)
			if err := task.Store.UpdateNodePayload(a.PlanID, payload); err != nil {
				return err.Error(), true, nil
			}
			// Evidence becomes a fact, chained to the plan.
			step := plan.Steps[idx]
			factPayload := map[string]any{
				"summary":    fmt.Sprintf("Emulation %s %s", step.Technique, a.Verdict),
				"detail":     strings.TrimSpace(step.Action + " " + a.Evidence),
				"confidence": "observed",
			}
			if factID, err := task.Store.AddNode(db.KindFact, factPayload, 5, "confirmed", "opencode", nil); err == nil {
				_ = task.Store.Link(a.PlanID, db.RelYields, factID)
			}
			if plan.terminal() {
				_ = task.Store.SetNodeState(a.PlanID, "done")
			} else {
				_ = task.Store.SetNodeState(a.PlanID, "running")
			}
			counts := plan.counts()
			b, _ := json.Marshal(map[string]any{
				"plan_id": a.PlanID, "technique": step.Technique, "status": step.Status,
				"counts": counts, "complete": plan.terminal(),
			})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpEmulationCoverageTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "emulation_coverage",
		Description: "Report ATT&CK technique coverage of a task's emulation plans (per-technique status and totals).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer"},
				"plan_id": map[string]any{"type": "integer", "description": "Optional single plan."},
			},
			"required": []any{"task_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				PlanID int64           `json:"plan_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			nodes, err := task.Store.ListByKind(db.KindEmulation, 100)
			if err != nil {
				return err.Error(), true, nil
			}
			plans := []map[string]any{}
			for _, node := range nodes {
				if a.PlanID > 0 && node.ID != a.PlanID {
					continue
				}
				plan := &emulationPlan{}
				if err := json.Unmarshal(node.Payload, plan); err != nil {
					continue
				}
				counts := plan.counts()
				total := len(plan.Steps)
				executed := counts["done"] + counts["failed"] + counts["skipped"]
				pct := 0.0
				if total > 0 {
					pct = float64(executed) / float64(total)
				}
				plans = append(plans, map[string]any{
					"plan_id": node.ID, "name": plan.Name, "actor": plan.Actor, "state": node.State,
					"counts": counts, "executed": executed, "total": total, "coverage": pct,
					"steps": plan.Steps,
				})
			}
			b, _ := json.Marshal(map[string]any{"plans": plans, "count": len(plans)})
			return string(b), false, nil
		},
	}
}
