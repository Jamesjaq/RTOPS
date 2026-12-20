package guard

import (
	"context"
	"encoding/json"
	"testing"
)

// Evaluate is the non-blocking sibling of the PreToolUse hook used by external
// agents. With no interceptor/risk engine it must simply allow.
func TestEvaluateAllowsByDefault(t *testing.T) {
	g := New()
	input, _ := json.Marshal(map[string]string{"command": "ls -la"})
	if d, _ := g.Evaluate(context.Background(), "Bash", input); d != "allow" {
		t.Fatalf("decision = %s, want allow", d)
	}
}

func TestEvaluateNilGuard(t *testing.T) {
	var g *Guard
	if d, _ := g.Evaluate(context.Background(), "Bash", nil); d != "allow" {
		t.Fatalf("nil guard decision = %s, want allow", d)
	}
}

func TestEvaluateEmergencyStop(t *testing.T) {
	g := New().WithEmergencyStop(true)
	if d, reason := g.Evaluate(context.Background(), "Bash", []byte(`{"command":"ls"}`)); d != "deny" || reason == "" {
		t.Fatalf("decision = %s reason = %q, want deny with a reason", d, reason)
	}
}

func TestEvaluateEgressPolicy(t *testing.T) {
	input, _ := json.Marshal(map[string]string{"command": "ssh admin@198.51.100.9"})
	enforcing := New().WithEgressPolicy(true, false)
	if d, _ := enforcing.Evaluate(context.Background(), "Bash", input); d != "deny" {
		t.Fatalf("enforcing allowlist should deny non-proxy egress, got %s", d)
	}
	allowAll := New().WithEgressPolicy(true, true)
	if d, _ := allowAll.Evaluate(context.Background(), "Bash", input); d != "allow" {
		t.Fatalf("`*` allowlist should allow, got %s", d)
	}
	if d, _ := enforcing.Evaluate(context.Background(), "web_search", []byte(`{"query":"x"}`)); d != "deny" {
		t.Fatalf("web_search should be denied while enforcing, got %s", d)
	}
}
