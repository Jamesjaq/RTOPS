package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSessionTargetValidation(t *testing.T) {
	for _, name := range []string{"a", "recon-1", "shell_2", strings.Repeat("x", 40)} {
		if got, err := sessionTarget(name); err != nil || got != mcpSessionPrefix+name {
			t.Fatalf("sessionTarget(%q) = %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"", "UPPER", "../x", "a b", "a;b", strings.Repeat("x", 41)} {
		if _, err := sessionTarget(name); err == nil {
			t.Fatalf("sessionTarget(%q) should fail", name)
		}
	}
}

// TestMCPSessionRoundTrip exercises the tmux-backed session tools end to end.
// No database is needed: without task_id the guard is not involved.
func TestMCPSessionRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	s := &Server{}
	ctx := context.Background()
	name := fmt.Sprintf("t%d", time.Now().UnixNano()%1_000_000_000)
	t.Cleanup(func() {
		_, _, _ = s.mcpSessionKillTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q}`, name)))
	})

	if text, isErr, _ := s.mcpSessionOpenTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q}`, name))); isErr {
		t.Fatalf("session_open: %s", text)
	}
	if text, isErr, _ := s.mcpSessionSendTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q,"text":"echo session-roundtrip-marker"}`, name))); isErr {
		t.Fatalf("session_send: %s", text)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		text, isErr, _ := s.mcpSessionReadTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q,"lines":50}`, name)))
		if isErr {
			t.Fatalf("session_read: %s", text)
		}
		if strings.Contains(text, "session-roundtrip-marker") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker not observed in session output:\n%s", text)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if text, isErr, _ := s.mcpSessionKillTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q}`, name))); isErr {
		t.Fatalf("session_kill: %s", text)
	}
}
