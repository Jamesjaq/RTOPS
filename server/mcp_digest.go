package server

// engagement_digest: one compact, cross-cutting view of an engagement for the
// external agent's planning rounds. It exists because context is the scarce
// resource: instead of paging graph_overview + list_goals + list_findings +
// session_list one by one, the agent starts from a single bounded object.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
)

// digestNodeLimit bounds each node window in the digest.
const digestNodeLimit = 10

// compactDigestNodes renders nodes as {id, state, <key fields>} so the digest
// stays small while naming what each node is about.
func compactDigestNodes(ns []*db.Node, limit int) []map[string]any {
	out := make([]map[string]any, 0, limit)
	for _, n := range ns {
		if len(out) >= limit {
			break
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "state": n.State}
		for _, key := range []string{
			"summary", "text", "name", "vulnclass", "severity", "confidence",
			"label", "type", "host", "principal", "privilege", "username",
		} {
			if v, ok := p[key]; ok && v != nil && v != "" {
				m[key] = v
			}
		}
		out = append(out, m)
	}
	return out
}

func (s *Server) mcpEngagementDigestTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "engagement_digest",
		Description: "One compact view of an engagement: task, scope, coverage, goals, findings, facts, " +
			"sessions and recent activity. Start each planning round from this instead of re-reading the graph.",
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

			digest := map[string]any{
				"task": map[string]any{
					"id": t.ID, "name": t.Name, "description": t.Description, "goal": t.Goal,
					"status": s.resolvedTaskStatus(t), "created_at": t.CreatedAt,
					"coverage_enabled": t.CoverageEnabled,
				},
			}

			if as := s.m.Assets(); as != nil {
				if scope, err := as.ListTaskScope(taskNum); err == nil {
					entries := make([]map[string]any, 0, len(scope))
					for _, sc := range scope {
						e := map[string]any{"kind": sc.Kind}
						if sc.Domain != "" {
							e["domain"] = sc.Domain
						}
						if sc.Net != "" {
							e["net"] = sc.Net
						}
						if sc.Value != "" {
							e["value"] = sc.Value
						}
						if sc.CompanyID != nil && *sc.CompanyID > 0 {
							e["company_id"] = *sc.CompanyID
						}
						entries = append(entries, e)
					}
					digest["scope"] = map[string]any{"count": len(entries), "entries": entries}
				}
				if cov, err := as.TaskCoverageWithSources(taskNum); err == nil {
					digest["coverage"] = cov
				}
			}

			if goals, err := t.Store.ListByKind(db.KindGoal, 500); err == nil {
				open, met := []map[string]any{}, []map[string]any{}
				for _, g := range goals {
					item := compactDigestNodes([]*db.Node{g}, 1)
					if g.State == "met" {
						met = append(met, item...)
					} else {
						open = append(open, item...)
					}
				}
				digest["goals"] = map[string]any{"open": open, "met": met}
			}
			if facts, err := t.Store.ListByKind(db.KindFact, digestNodeLimit); err == nil {
				digest["recent_facts"] = compactDigestNodes(facts, digestNodeLimit)
			}
			if findings, err := t.Store.ListByKind(db.KindFinding, digestNodeLimit); err == nil {
				digest["recent_findings"] = compactDigestNodes(findings, digestNodeLimit)
			}
			// Access graph: what the operator holds and where it got in.
			loot, _ := t.Store.ListByKind(db.KindLoot, digestNodeLimit)
			access, _ := t.Store.ListByKind(db.KindAccess, digestNodeLimit)
			digest["access_graph"] = map[string]any{
				"loot": compactDigestNodes(loot, digestNodeLimit), "access": compactDigestNodes(access, digestNodeLimit),
			}
			if rows, _, err := t.Store.ActivityList(nil, 0, digestNodeLimit); err == nil {
				digest["recent_activity"] = rows
			}
			if sessions, err := listArtexSessions(ctx); err == nil && len(sessions) > 0 {
				digest["sessions"] = sessions
			}

			b, err := json.Marshal(digest)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}
