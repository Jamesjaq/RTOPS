package server

// task_retrospective: a deterministic post-engagement review for the knowledge
// flywheel. It aggregates what the task actually did (outcomes, skills reached
// for, tools used, open work) and derives concrete levers - no model involved,
// so the same input always gives the same review. The agent can then act on it
// (write missing skills, prove open goals, close sessions) or a human can.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpProposeImprovementsTool is the flywheel's proposal step: it runs the
// retrospective and persists every lever as a hint node on the task, so the
// improvement is durable and reviewable instead of a transient log line.
func (s *Server) mcpProposeImprovementsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "task_propose_improvements",
		Description: "Run task_retrospective and persist each lever as a hint on the task (an actionable proposal). Returns the created hint ids.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
			},
			"required": []any{"task_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			text, isErr, err := s.mcpRetrospectiveTool().Call(ctx, raw)
			if err != nil || isErr {
				return text, true, err
			}
			var retro struct {
				Levers []string `json:"levers"`
			}
			if err := json.Unmarshal([]byte(text), &retro); err != nil {
				return "retrospective output: " + err.Error(), true, nil
			}
			if len(retro.Levers) == 0 {
				return `{"proposals":[],"note":"no levers - nothing to propose"}`, false, nil
			}
			ts, task := s.mcpToolSet(id)
			var hint actool.CoreTool
			for _, cand := range ts.MCPDomainTools() {
				if cand.Name() == "add_hint" {
					hint = cand
					break
				}
			}
			if hint == nil {
				return "add_hint is unavailable", true, nil
			}
			hints := make([]map[string]any, 0, len(retro.Levers))
			for _, lever := range retro.Levers {
				hints = append(hints, map[string]any{"text": "Flywheel proposal: " + lever})
			}
			payload, _ := json.Marshal(map[string]any{"hints": hints})
			resText, resErr, callErr := s.mcpCall(ctx, task, hint, payload)
			if callErr != nil || resErr {
				return resText, true, callErr
			}
			return resText, false, nil
		},
	}
}

func (s *Server) mcpRetrospectiveTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "task_retrospective",
		Description: "Deterministic post-engagement review: outcomes, skill usage, tool usage, open work and concrete " +
			"levers (missing skills, unproven findings, stale sessions, coverage gaps).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
			},
			"required": []any{"task_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			t, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
			out := map[string]any{"task": map[string]any{"id": t.ID, "name": t.Name, "status": s.resolvedTaskStatus(t)}}
			levers := []string{} // always an array, never null

			// Outcomes.
			goals, _ := t.Store.ListByKind(db.KindGoal, 500)
			openGoals, metGoals := 0, 0
			for _, g := range goals {
				if g.State == "met" {
					metGoals++
				} else {
					openGoals++
				}
			}
			findings, _ := t.Store.ListByKind(db.KindFinding, 500)
			facts, _ := t.Store.ListByKind(db.KindFact, 500)
			// The task root is itself a fact (state=origin); it is not progress.
			progressFacts := 0
			for _, f := range facts {
				if f.State != db.StateOrigin {
					progressFacts++
				}
			}
			out["outcomes"] = map[string]any{
				"goals_met": metGoals, "goals_open": openGoals,
				"findings": len(findings), "facts": len(facts),
			}
			out["recent_findings"] = compactDigestNodes(findings, 5)

			// Skills actually reached for (resolved calls only) and the misses.
			if skills, err := s.m.pg.SkillCallsByTask(taskNum); err == nil {
				out["skills_used"] = skills
			}
			if misses, err := s.m.pg.MissingSkillStats(10); err == nil && len(misses) > 0 {
				out["skills_missing"] = misses
				names := make([]string, 0, len(misses))
				for _, miss := range misses {
					names = append(names, miss.Skill)
				}
				levers = append(levers, "skills requested but unavailable: "+fmt.Sprint(names))
			}

			// Tool usage from the task's activity stream.
			toolCounts := map[string]int{}
			kindCounts := map[string]int{}
			if rows, _, err := t.Store.ActivityList(nil, 0, 1000); err == nil {
				for _, row := range rows {
					if row.Tool != "" {
						toolCounts[row.Tool]++
					}
					if row.Kind != "" {
						kindCounts[row.Kind]++
					}
				}
			}
			out["tool_usage"] = toolCounts
			out["activity_kinds"] = kindCounts

			// Infrastructure left behind.
			if sessions, err := listArtexSessions(ctx); err == nil && len(sessions) > 0 {
				out["sessions"] = sessions
				levers = append(levers, fmt.Sprintf("%d interactive session(s) still open - close them when done", len(sessions)))
			}
			loot, _ := t.Store.ListByKind(db.KindLoot, 500)
			access, _ := t.Store.ListByKind(db.KindAccess, 500)
			out["access_graph"] = map[string]any{"loot": len(loot), "access": len(access)}

			// Coverage.
			if as := s.m.Assets(); as != nil {
				if cov, err := as.TaskCoverageWithSources(taskNum); err == nil {
					out["coverage"] = map[string]any{"pct": cov.Pct, "tested": cov.Tested, "denominator": cov.Denominator}
					if cov.Denominator > cov.Tested {
						levers = append(levers, "untested assets remain - list_untested_assets then decide")
					}
				}
			}

			// Deterministic levers.
			if openGoals > 0 && progressFacts == 0 {
				levers = append(levers, "open goals but no facts recorded - no progress is documented")
			}
			if len(findings) > 0 && metGoals == 0 {
				levers = append(levers, "confirmed findings but no goal proven - prove_goal them")
			}
			if openGoals == 0 && len(goals) > 0 && len(findings) == 0 {
				levers = append(levers, "every goal is met but no finding was recorded - double-check the proof")
			}
			if len(toolCounts) == 0 && len(facts) > 0 {
				levers = append(levers, "facts exist without tool activity - the activity mirror may be off (ARTEX_MIRROR_ACTIVITY)")
			}
			sort.Strings(levers)
			out["levers"] = levers

			b, err := json.Marshal(out)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}
