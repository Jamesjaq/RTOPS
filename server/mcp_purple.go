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
	"os"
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
		s.mcpValidateDetectionTool(),
		s.mcpDetectionCheckTool(),
	}
}

// syntheticProcessEvent models the process-creation view of a command, the
// shape most offensive Sigma rules match on.
func syntheticProcessEvent(command, image, user string) map[string]any {
	if image == "" {
		image = "/bin/bash"
	}
	if user == "" {
		user = os.Getenv("USER")
	}
	return map[string]any{
		"CommandLine": command,
		"Image":       image,
		"ParentImage": "",
		"User":        user,
		"EventID":     1,
		"Channel":     "Microsoft-Windows-Sysmon/Operational",
		"message":     command,
		"cmd":         command,
		"winlog":      map[string]any{"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational"},
	}
}

// matchSigmaRule parses one stored rule body and evaluates it against an event.
func matchSigmaRule(content string, event map[string]any) (bool, error) {
	parsed, err := intel.ParseSigma([]byte(content))
	if err != nil {
		return false, err
	}
	return intel.MatchSigma(parsed.Detection, event)
}

// mcpDetectionCheckTool: before an action, estimate which active detection
// rules would fire for it. This is the purple loop turned around - offense that
// knows its own detectability (and can pick a quieter equivalent).
func (s *Server) mcpDetectionCheckTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "detection_check",
		Description: "Estimate which active Sigma detection rules would fire for a command or tool action " +
			"(process-creation view: CommandLine/Image/User/EventID). Use it before running something to pick a quieter alternative.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{"type": "string", "description": "Command or action text to evaluate."},
				"image":   map[string]any{"type": "string", "description": "Process image (optional, default /bin/bash)."},
				"user":    map[string]any{"type": "string", "description": "User (optional)."},
			},
			"required": []any{"command"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Command string `json:"command"`
				Image   string `json:"image"`
				User    string `json:"user"`
			}
			if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Command) == "" {
				return "command is required", true, nil
			}
			rules, err := s.m.pg.ListDetectionRules("active", 500)
			if err != nil {
				return err.Error(), true, nil
			}
			event := syntheticProcessEvent(a.Command, a.Image, a.User)
			hits := []map[string]any{}
			evaluated, skipped := 0, 0
			for _, rule := range rules {
				if rule.Format != "sigma" {
					skipped++
					continue
				}
				version, err := s.m.pg.GetRuleVersion(rule.ID, rule.CurrentVersion)
				if err != nil || version == nil {
					skipped++
					continue
				}
				matched, err := matchSigmaRule(version.Content, event)
				if err != nil {
					skipped++ // unsupported construct: say so through the counts, never guess
					continue
				}
				evaluated++
				if matched {
					hits = append(hits, map[string]any{"id": rule.ID, "name": rule.Name, "severity": rule.Severity})
				}
			}
			report := map[string]any{
				"command": a.Command, "active_rules": len(rules),
				"evaluated": evaluated, "skipped": skipped,
				"would_detect": len(hits), "detections": hits,
			}
			b, err := json.Marshal(report)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}

// mcpValidateDetectionTool evaluates a Sigma rule against real test cases: each
// case is a log event plus whether the rule is expected to match. This is the
// per-rule validation the safety lab cannot provide (it tests the guard, not a
// rule). Only Sigma is evaluable - YARA/Suricata are inventory by design.
func (s *Server) mcpValidateDetectionTool() mcpserver.Tool {
	type testCase struct {
		Name        string         `json:"name"`
		Log         map[string]any `json:"log"`
		ShouldMatch *bool          `json:"should_match"`
	}
	return mcpserver.Tool{
		Name: "validate_detection",
		Description: "Validate a Sigma rule against test cases: each case is a log event and whether the rule should match it. " +
			"Returns per-case results, detection rate and false-positive rate. Give rule_id (stored rule) or content (inline Sigma).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule_id": map[string]any{"type": "integer", "description": "Stored detection rule id (uses its current version)."},
				"content": map[string]any{"type": "string", "description": "Inline Sigma document (instead of rule_id)."},
				"cases": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name":         map[string]any{"type": "string"},
							"log":          map[string]any{"type": "object", "description": "The event to evaluate."},
							"should_match": map[string]any{"type": "boolean", "description": "Whether the rule is expected to fire."},
						},
						"required": []any{"log", "should_match"},
					},
					"description": "Test cases (at least one).",
				},
			},
			"required": []any{"cases"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				RuleID  int64      `json:"rule_id"`
				Content string     `json:"content"`
				Cases   []testCase `json:"cases"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			if len(a.Cases) == 0 {
				return "cases is required (one log event per case)", true, nil
			}
			content := strings.TrimSpace(a.Content)
			if content == "" && a.RuleID > 0 {
				rule, err := s.m.pg.GetDetectionRule(a.RuleID)
				if err != nil || rule == nil {
					return fmt.Sprintf("detection rule %d not found", a.RuleID), true, nil
				}
				if rule.Format != "sigma" {
					return fmt.Sprintf("rule %d is %s; only sigma rules can be evaluated", a.RuleID, rule.Format), true, nil
				}
				version, err := s.m.pg.GetRuleVersion(a.RuleID, rule.CurrentVersion)
				if err != nil || version == nil {
					return fmt.Sprintf("rule %d version %d not found", a.RuleID, rule.CurrentVersion), true, nil
				}
				content = version.Content
			}
			if content == "" {
				return "rule_id or content is required", true, nil
			}
			rule, err := intel.ParseSigma([]byte(content))
			if err != nil {
				return "sigma parse: " + err.Error(), true, nil
			}
			var tp, tn, fp, fn int
			results := make([]map[string]any, 0, len(a.Cases))
			for i, tc := range a.Cases {
				name := tc.Name
				if name == "" {
					name = fmt.Sprintf("case-%d", i+1)
				}
				if tc.ShouldMatch == nil {
					return name + ": should_match is required", true, nil
				}
				matched, err := intel.MatchSigma(rule.Detection, tc.Log)
				if err != nil {
					return name + ": " + err.Error(), true, nil
				}
				verdict := "true_negative"
				switch {
				case *tc.ShouldMatch && matched:
					tp++
					verdict = "true_positive"
				case *tc.ShouldMatch && !matched:
					fn++
					verdict = "false_negative"
				case !*tc.ShouldMatch && matched:
					fp++
					verdict = "false_positive"
				default:
					tn++
				}
				results = append(results, map[string]any{
					"name": name, "should_match": *tc.ShouldMatch, "matched": matched, "verdict": verdict,
				})
			}
			report := map[string]any{
				"rule": rule.Name, "cases": len(a.Cases), "results": results,
				"true_positive": tp, "true_negative": tn, "false_positive": fp, "false_negative": fn,
			}
			if tp+fn > 0 {
				report["detection_rate"] = float64(tp) / float64(tp+fn)
			}
			if fp+tn > 0 {
				report["false_positive_rate"] = float64(fp) / float64(fp+tn)
			}
			b, err := json.Marshal(report)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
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
