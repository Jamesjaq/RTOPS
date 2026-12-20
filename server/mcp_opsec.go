package server

// OPSEC optimizer: given several ways to achieve the same effect, rank them by
// predicted detectability (the active Sigma rules), noise and blast radius, so
// the agent picks the quietest realization that still proves the point. This is
// the inverse of detection_check: not "would this be seen" but "which of these
// is least seen".

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/security/intel"
)

// opsecCandidate is one way to achieve an effect.
type opsecCandidate struct {
	Label   string `json:"label"`
	Command string `json:"command"`
}

// opsecScore is one ranked realization.
type opsecScore struct {
	Label          string           `json:"label"`
	Command        string           `json:"command"`
	Detections     []map[string]any `json:"detections"`
	DetectionScore int              `json:"detection_score"`
	Noise          int              `json:"noise"`
	BlastRadius    int              `json:"blast_radius"`
	Utility        float64          `json:"utility"`
	Rank           int              `json:"rank"`
}

var opsecSeverityWeight = map[string]int{"critical": 10, "high": 6, "medium": 3, "low": 1}

// opsecNoise estimates how loud a command is (0-10) from known noisy tools and
// aggressive flags. It is a heuristic, deliberately conservative.
func opsecNoise(command string) int {
	low := strings.ToLower(command)
	score := 0
	for _, kw := range []string{"nmap", "masscan", "zmap", "ffuf", "gobuster", "dirb", "dirsearch", "nikto", "sqlmap", "nuclei", "hydra", "medusa", "wpscan", "zgrab", "naabu", "rustscan"} {
		if strings.Contains(low, kw) {
			score += 3
		}
	}
	for _, kw := range []string{"-t 100", "-threads 100", "--rate", "-t4", "-t5", "aggressive"} {
		if strings.Contains(low, kw) {
			score += 2
		}
	}
	if score > 10 {
		score = 10
	}
	return score
}

// opsecBlast estimates how destructive a command could be (0-10).
func opsecBlast(command string) int {
	low := strings.ToLower(command)
	score := 0
	for _, kw := range []string{"rm -", "rmdir", "mkfs", "dd if=", "shutdown", "reboot", "kill -9", "pkill", "truncate", "drop table", "delete from", "format ", "> /etc/", "chmod 777"} {
		if strings.Contains(low, kw) {
			score += 5
		}
	}
	if score > 10 {
		score = 10
	}
	return score
}

// rankOpsec scores candidates: detection evidence first, then noise, then blast
// radius. match returns the detections for one command (injected for tests).
func rankOpsec(candidates []opsecCandidate, match func(command string) []map[string]any) []opsecScore {
	out := make([]opsecScore, 0, len(candidates))
	for _, cand := range candidates {
		detections := match(cand.Command)
		if detections == nil {
			detections = []map[string]any{}
		}
		detectionScore := 0
		for _, det := range detections {
			detectionScore += opsecSeverityWeight[fmt.Sprint(det["severity"])]
		}
		noise, blast := opsecNoise(cand.Command), opsecBlast(cand.Command)
		out = append(out, opsecScore{
			Label: cand.Label, Command: cand.Command, Detections: detections,
			DetectionScore: detectionScore, Noise: noise, BlastRadius: blast,
			Utility: -float64(detectionScore) - float64(noise)*0.5 - float64(blast),
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Utility > out[j].Utility })
	for i := range out {
		out[i].Rank = i + 1
	}
	return out
}

// mcpOpsecRankTool ranks equivalent realizations using the active rules.
func (s *Server) mcpOpsecRankTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "opsec_rank",
		Description: "Rank equivalent ways to achieve an objective by predicted detectability (active Sigma rules), " +
			"noise and blast radius, so you can pick the quietest safe realization.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"candidates": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"label":   map[string]any{"type": "string", "description": "Short name, e.g. 'curl' or 'python-requests'."},
							"command": map[string]any{"type": "string", "description": "The command that would run."},
						},
						"required": []any{"command"},
					},
					"description": "Equivalent realizations to rank (at least one).",
				},
				"image": map[string]any{"type": "string", "description": "Process image for detection synthesis (default /bin/bash)."},
				"user":  map[string]any{"type": "string", "description": "User for detection synthesis."},
			},
			"required": []any{"candidates"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Candidates []opsecCandidate `json:"candidates"`
				Image      string           `json:"image"`
				User       string           `json:"user"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			if len(a.Candidates) == 0 {
				return "candidates is required", true, nil
			}
			for i := range a.Candidates {
				if strings.TrimSpace(a.Candidates[i].Command) == "" {
					return fmt.Sprintf("candidate %d has no command", i+1), true, nil
				}
				if a.Candidates[i].Label == "" {
					a.Candidates[i].Label = fmt.Sprintf("candidate-%d", i+1)
				}
			}

			rules, err := s.m.pg.ListDetectionRules("active", 500)
			if err != nil {
				return err.Error(), true, nil
			}
			type compiled struct {
				id, name, severity string
				detection          map[string]any
			}
			var parsed []compiled
			for _, rule := range rules {
				if rule.Format != "sigma" {
					continue
				}
				version, err := s.m.pg.GetRuleVersion(rule.ID, rule.CurrentVersion)
				if err != nil || version == nil {
					continue
				}
				doc, err := intel.ParseSigma([]byte(version.Content))
				if err != nil {
					continue
				}
				parsed = append(parsed, compiled{id: fmt.Sprint(rule.ID), name: rule.Name, severity: rule.Severity, detection: doc.Detection})
			}
			match := func(command string) []map[string]any {
				event := syntheticProcessEvent(command, a.Image, a.User)
				hits := []map[string]any{}
				for _, rule := range parsed {
					if ok, err := intel.MatchSigma(rule.detection, event); err == nil && ok {
						hits = append(hits, map[string]any{"id": rule.id, "name": rule.name, "severity": rule.severity})
					}
				}
				return hits
			}
			ranked := rankOpsec(a.Candidates, match)
			report := map[string]any{
				"candidates": len(ranked), "active_rules": len(rules), "evaluated_rules": len(parsed),
				"ranking": ranked, "quietest": ranked[0].Label,
			}
			b, err := json.Marshal(report)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}
