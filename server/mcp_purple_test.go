package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestPurpleRelease runs the one-call purple loop: import -> promote ->
// validate -> activate, and proves a failing validation aborts before the rule
// is activated.
func TestPurpleRelease(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping purple release test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping purple release test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	ctx := context.Background()
	stamp := time.Now().UnixNano() % 1_000_000_000_000

	rule := func(marker string) string {
		return fmt.Sprintf(`title: rtops test rule %s
id: 11111111-2222-3333-4444-%012d
level: low
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|contains: '%s'
  condition: sel
`, marker, stamp, marker)
	}
	body := func(content string, logValue string, shouldMatch bool) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{
			"content": content,
			"cases": []map[string]any{
				{"name": "attack", "log": map[string]any{"CommandLine": logValue}, "should_match": shouldMatch},
				{"name": "benign", "log": map[string]any{"CommandLine": "nothing to see"}, "should_match": false},
			},
		})
		return raw
	}

	// Happy path: the case reproduces, so the rule is activated.
	text, isErr, err := s.mcpPurpleReleaseTool().Call(ctx, body(rule("marker-ok"), "run marker-ok", true))
	if err != nil || isErr {
		t.Fatalf("purple_release: %s %v", text, err)
	}
	var report struct {
		OK     bool   `json:"ok"`
		RuleID int64  `json:"rule_id"`
		Status string `json:"status"`
		Steps  []struct {
			Step string `json:"step"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(text), &report); err != nil || !report.OK || report.RuleID == 0 || report.Status != "active" {
		t.Fatalf("purple_release = %s (%v)", text, err)
	}
	steps := map[string]bool{}
	for _, step := range report.Steps {
		steps[step.Step] = true
	}
	for _, want := range []string{"import", "promote", "validate", "activate"} {
		if !steps[want] {
			t.Fatalf("missing step %q: %s", want, text)
		}
	}

	// A case that should match but does not aborts before activation.
	text, isErr, err = s.mcpPurpleReleaseTool().Call(ctx, body(rule("marker-never"), "no match here", true))
	if err != nil {
		t.Fatalf("purple_release (bad case) transport error: %v", err)
	}
	if !isErr || !strings.Contains(text, `"step":"validate"`) {
		t.Fatalf("a failing validation must abort: %s", text)
	}
}
