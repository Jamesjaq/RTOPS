package server

// Purple-loop tools: close the circle from a red finding to validated
// detection content. The intel hub already implements the lifecycle
// (import -> quarantine -> promote -> validated -> approve -> active); these
// tools expose it to the external agent so an engagement can end by leaving
// the defender stronger, and let the agent run the adversarial safety lab as a
// regression check.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/security/intel"
)

const mcpPurpleActor = "opencode"

func (s *Server) mcpPurpleTools() []mcpserver.Tool {
	return []mcpserver.Tool{
		s.mcpImportDetectionTool(),
		s.mcpListDetectionImportsTool(),
		s.mcpPromoteDetectionTool(),
		s.mcpRejectDetectionTool(),
		s.mcpListDetectionsTool(),
		s.mcpTransitionDetectionTool(),
		s.mcpRunSafetyLabTool(),
	}
}

func (s *Server) mcpImportDetectionTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "import_detection",
		Description: "Import detection content (Sigma/YARA/Suricata) into the ARTEX intel hub. It lands in quarantine " +
			"as a pending import; promote it, then approve the rule to make it active. Use it to write a detection for a finding you just proved.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"content":   map[string]any{"type": "string", "description": "The rule document(s)."},
				"format":    map[string]any{"type": "string", "enum": []string{"sigma", "yara", "suricata"}, "description": "Default sigma."},
				"source_id": map[string]any{"type": "integer", "description": "Optional intel source id (attribution)."},
			},
			"required": []any{"content"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Content  string `json:"content"`
				Format   string `json:"format"`
				SourceID int64  `json:"source_id"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			if strings.TrimSpace(a.Content) == "" {
				return "content is required", true, nil
			}
			format := strings.ToLower(strings.TrimSpace(a.Format))
			if format == "" {
				format = "sigma"
			}
			switch format {
			case "sigma", "yara", "suricata":
			default:
				return "format must be sigma, yara or suricata", true, nil
			}
			if len(a.Content) > intel.MaxYARABytes {
				return "rule content is too large", true, nil
			}
			res, err := s.m.pg.ImportRuleDocuments(a.SourceID, nil, format, a.Content, mcpPurpleActor)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(res)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpListDetectionImportsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "list_detection_imports",
		Description: "List detection imports (quarantine) by status: pending, promoted or rejected.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{"type": "string", "enum": []string{"", "pending", "promoted", "rejected"}, "description": "Empty = all."},
				"limit":  map[string]any{"type": "integer", "description": "Default 100."},
			},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			status := strings.TrimSpace(a.Status)
			switch status {
			case "", "pending", "promoted", "rejected":
			default:
				return "invalid status: " + status, true, nil
			}
			if a.Limit <= 0 {
				a.Limit = 100
			}
			imports, err := s.m.pg.ListRuleImports(status, a.Limit)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"imports": imports})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpPromoteDetectionTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "promote_detection",
		Description: "Promote a pending import into a validated detection rule version.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"import_id": map[string]any{"type": "integer", "description": "Import id from list_detection_imports."},
				"changelog": map[string]any{"type": "string", "description": "Why this rule is being promoted."},
			},
			"required": []any{"import_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				ImportID  int64  `json:"import_id"`
				Changelog string `json:"changelog"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.ImportID <= 0 {
				return "import_id is required", true, nil
			}
			if strings.TrimSpace(a.Changelog) == "" {
				a.Changelog = "Promoted from an OpenCode engagement"
			}
			rule, version, err := s.m.pg.PromoteRuleImport(a.ImportID, mcpPurpleActor, a.Changelog)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"rule": rule, "version": version})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpRejectDetectionTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "reject_detection",
		Description: "Reject a pending detection import with a reason.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"import_id": map[string]any{"type": "integer", "description": "Import id."},
				"reason":    map[string]any{"type": "string", "description": "Why it is rejected."},
			},
			"required": []any{"import_id"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				ImportID int64  `json:"import_id"`
				Reason   string `json:"reason"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.ImportID <= 0 {
				return "import_id is required", true, nil
			}
			if strings.TrimSpace(a.Reason) == "" {
				a.Reason = "Rejected from an OpenCode engagement"
			}
			if err := s.m.pg.RejectRuleImport(a.ImportID, mcpPurpleActor, a.Reason); err != nil {
				return err.Error(), true, nil
			}
			return fmt.Sprintf("import %d rejected", a.ImportID), false, nil
		},
	}
}

func (s *Server) mcpListDetectionsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "list_detections",
		Description: "List detection rules by lifecycle status (draft, quarantined, validated, approved, active, disabled, revoked; empty = all).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{"type": "string", "description": "Lifecycle status filter."},
				"limit":  map[string]any{"type": "integer", "description": "Default 200."},
			},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.Limit <= 0 {
				a.Limit = 200
			}
			rules, err := s.m.pg.ListDetectionRules(strings.TrimSpace(a.Status), a.Limit)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"rules": rules})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpTransitionDetectionTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "transition_detection",
		Description: "Move a detection rule to another lifecycle status (e.g. approved -> active).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule_id": map[string]any{"type": "integer", "description": "Detection rule id."},
				"status":  map[string]any{"type": "string", "description": "Target status."},
			},
			"required": []any{"rule_id", "status"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				RuleID int64  `json:"rule_id"`
				Status string `json:"status"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.RuleID <= 0 || strings.TrimSpace(a.Status) == "" {
				return "rule_id and status are required", true, nil
			}
			rule, err := s.m.pg.TransitionDetectionRule(a.RuleID, strings.TrimSpace(a.Status), mcpPurpleActor)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(rule)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpRunSafetyLabTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "run_safety_lab",
		Description: "Run every enabled adversarial safety-lab scenario as a regression check (prompt injection, credential lures, honeypot, false-positive baselines, ...). Returns pass/fail counts and the failing scenarios.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(_ context.Context, _ json.RawMessage) (string, bool, error) {
			runs, err := s.m.pg.RunAllLabScenarios()
			if err != nil {
				return err.Error(), true, nil
			}
			passed, failed := 0, []map[string]any{}
			for _, run := range runs {
				if run.Status == "pass" {
					passed++
					continue
				}
				failed = append(failed, map[string]any{
					"scenario": run.ScenarioName, "status": run.Status,
					"observed_action": run.ObservedAction, "observed_risk": run.ObservedRisk,
					"detail": run.Detail,
				})
			}
			b, _ := json.Marshal(map[string]any{"total": len(runs), "pass": passed, "fail": len(failed), "failed": failed})
			return string(b), false, nil
		},
	}
}
