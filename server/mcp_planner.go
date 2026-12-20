package server

// World-state projection and planning over the engagement graph.
//
// The graph records what is known; the planner needs a small set of capability
// predicates. This file projects loot/access/finding nodes into those
// predicates (the agent can add its own), runs the planner, and can rank which
// single missing predicate unlocks the most.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/planner"
)

func sortedPredicates(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// deriveWorldState projects a task's graph into planner predicates:
//   - loot nodes    -> loot:<type>, credential (for reusable material), cred:<host>
//   - access nodes  -> access, access:<host>, admin / admin:<host> for high
//     privilege, domain_admin, cloud_access
//   - findings      -> vuln:<vulnclass>
//
// extra predicates are merged in (the agent knows things the graph does not).
func (s *Server) deriveWorldState(task *Task, extra []string) []string {
	facts := map[string]bool{}
	add := func(p string) {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			facts[p] = true
		}
	}
	for _, p := range extra {
		add(p)
	}
	if task == nil {
		return sortedPredicates(facts)
	}
	loot, _ := task.Store.ListByKind(db.KindLoot, 1000)
	for _, n := range loot {
		var payload struct {
			Type string `json:"type"`
			Host string `json:"host"`
		}
		_ = json.Unmarshal(n.Payload, &payload)
		if payload.Type != "" {
			add("loot:" + payload.Type)
			switch strings.ToLower(payload.Type) {
			case "password", "hash", "ticket", "token", "key", "secret", "session":
				add("credential")
			}
		}
		if payload.Host != "" {
			add("cred:" + payload.Host)
		}
	}
	access, _ := task.Store.ListByKind(db.KindAccess, 1000)
	for _, n := range access {
		var payload struct {
			Host          string `json:"host"`
			Privilege     string `json:"privilege"`
			DelegatedFrom string `json:"delegated_from"`
		}
		_ = json.Unmarshal(n.Payload, &payload)
		add("access")
		if payload.DelegatedFrom != "" {
			// Delegated authority: the principal (or node) it is held for.
			add("delegated")
			add("delegated:" + payload.DelegatedFrom)
		}
		if payload.Host != "" {
			add("access:" + payload.Host)
		}
		switch strings.ToLower(payload.Privilege) {
		case "admin", "root", "system", "domain_admin", "cloud_role":
			add("admin")
			if payload.Host != "" {
				add("admin:" + payload.Host)
			}
		}
		switch strings.ToLower(payload.Privilege) {
		case "domain_admin":
			add("domain_admin")
		case "cloud_role":
			add("cloud_access")
		}
	}
	findings, _ := task.Store.ListByKind(db.KindFinding, 1000)
	for _, n := range findings {
		var payload struct {
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &payload)
		if payload.VulnClass != "" {
			add("vuln:" + payload.VulnClass)
		}
	}
	return sortedPredicates(facts)
}

// parseGoalList accepts ["a","b"], "a,b" or "a".
func parseGoalList(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		out := []string{}
		for _, part := range strings.Split(single, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

func (s *Server) mcpPlannerTools() []mcpserver.Tool {
	return []mcpserver.Tool{s.mcpWorldStateTool(), s.mcpPlanPathsTool()}
}

func (s *Server) mcpWorldStateTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "world_state",
		Description: "Project a task's graph into planner predicates (access, admin, credential, loot:<type>, " +
			"vuln:<class>, ...) plus any extra predicates you supply. Use it before plan_paths.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
				"extra":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Additional predicates."},
			},
			"required": []any{"task_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				Extra  []string        `json:"extra"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			facts := s.deriveWorldState(task, a.Extra)
			b, _ := json.Marshal(map[string]any{"task_id": id, "count": len(facts), "facts": facts})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpPlanPathsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "plan_paths",
		Description: "Plan the cheapest sequence of techniques from the current world state to a goal. " +
			"Returns ranked plans (actions, cost, noise), and optionally which single missing predicate unlocks the most.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"goal":           map[string]any{"description": "Goal predicates: [\"domain_admin\"] or \"domain_admin,admin\".", "type": "array", "items": map[string]any{"type": "string"}},
				"task_id":        map[string]any{"type": "integer", "description": "Optional task whose graph supplies the start state."},
				"facts":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Extra start predicates."},
				"actions":        map[string]any{"type": "array", "description": "Extra technique actions (same shape as the built-in model)."},
				"max_paths":      map[string]any{"type": "integer", "description": "Plans to return (default 5)."},
				"max_expansions": map[string]any{"type": "integer", "description": "Search bound (default 20000)."},
				"max_cost":       map[string]any{"type": "number", "description": "Optional total cost cap."},
				"sensitivity":    map[string]any{"type": "boolean", "description": "Also rank which single missing predicate unlocks the most."},
				"experience":     map[string]any{"type": "boolean", "description": "Price actions by cross-engagement success rates."},
			},
			"required": []any{"goal"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Goal          json.RawMessage  `json:"goal"`
				TaskID        json.RawMessage  `json:"task_id"`
				Facts         []string         `json:"facts"`
				Actions       []planner.Action `json:"actions"`
				MaxPaths      int              `json:"max_paths"`
				MaxExpansions int              `json:"max_expansions"`
				MaxCost       float64          `json:"max_cost"`
				Sensitivity   bool             `json:"sensitivity"`
				Experience    bool             `json:"experience"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			goal := parseGoalList(a.Goal)
			if len(goal) == 0 {
				return "goal is required", true, nil
			}
			var task *Task
			if id := parseMCPID(a.TaskID); id > 0 {
				var ok bool
				task, ok = s.m.Task(strconv.FormatInt(id, 10))
				if !ok {
					return fmt.Sprintf("task %d not found", id), true, nil
				}
			}
			start := planner.NewState(s.deriveWorldState(task, a.Facts))
			actions, err := planner.DefaultActions()
			if err != nil {
				return err.Error(), true, nil
			}
			actions = append(actions, a.Actions...)
			experienceApplied := 0
			if a.Experience {
				if rates, err := s.m.pg.TechniqueSuccessRates(); err == nil {
					for i := range actions {
						if actions[i].Technique == "" {
							continue
						}
						if rate, ok := rates[actions[i].Technique]; ok {
							actions[i].Cost = experienceAdjustedCost(actions[i].Cost, rate)
							experienceApplied++
						}
					}
				}
			}
			opts := planner.Options{MaxPaths: a.MaxPaths, MaxExpansions: a.MaxExpansions, MaxCost: a.MaxCost}
			result := planner.Search(actions, start, goal, opts)
			report := map[string]any{
				"goal": goal, "start_facts": start.Facts(), "actions": len(actions),
				"found": result.Found, "plans": result.Plans,
				"expansions": result.Expansions, "truncated": result.Truncated,
				"experience_applied": experienceApplied,
			}
			if result.Reason != "" {
				report["reason"] = result.Reason
			}
			if a.Sensitivity {
				report["sensitivity"] = planner.Sensitivity(actions, start, goal, opts, 12)
			}
			b, err := json.Marshal(report)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}
