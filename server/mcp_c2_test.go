package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestC2RoleValidation(t *testing.T) {
	for _, role := range []string{"", "server", "client", "CLIENT"} {
		if _, _, err := c2Role(role); err != nil {
			t.Fatalf("c2Role(%q): %v", role, err)
		}
	}
	for _, role := range []string{"daemon", "client x", "../x"} {
		if _, _, err := c2Role(role); err == nil {
			t.Fatalf("c2Role(%q) should fail", role)
		}
	}
	if _, target, _ := c2Role("client"); target != mcpSessionPrefix+"c2-client" {
		t.Fatalf("target = %q", target)
	}
}

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"/bin/sh", "--config", "/tmp/a b/c.cfg", "x'y"})
	want := `/bin/sh --config '/tmp/a b/c.cfg' 'x'\''y'`
	if got != want {
		t.Fatalf("shellJoin = %q, want %q", got, want)
	}
}

// TestC2ConsoleWithStub exercises the console mechanics against a stub binary
// (real Sliver is only present when the operator installs it).
func TestC2ConsoleWithStub(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "sliver-client")
	script := "#!/bin/sh\necho stub-sliver-ready\nexec cat\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	s := &Server{}
	tools := s.mcpC2Tools()
	if len(tools) != 5 {
		t.Fatalf("c2 tools = %d, want 5", len(tools))
	}
	byName := map[string]func(context.Context, json.RawMessage) (string, bool, error){}
	for _, tool := range tools {
		byName[tool.Name] = tool.Call
	}
	ctx := context.Background()
	t.Cleanup(func() { _, _, _ = byName["c2_kill"](ctx, json.RawMessage(`{"role":"client"}`)) })

	if text, isErr, _ := byName["c2_open"](ctx, json.RawMessage(`{"role":"client"}`)); isErr {
		t.Fatalf("c2_open: %s", text)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		text, isErr, _ := byName["c2_read"](ctx, json.RawMessage(`{"role":"client","lines":50}`))
		if isErr {
			t.Fatalf("c2_read: %s", text)
		}
		if strings.Contains(text, "stub-sliver-ready") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stub banner not observed:\n%s", text)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if text, isErr, _ := byName["c2_send"](ctx, json.RawMessage(`{"role":"client","text":"hello-from-c2"}`)); isErr {
		t.Fatalf("c2_send: %s", text)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		text, _, _ := byName["c2_read"](ctx, json.RawMessage(`{"role":"client","lines":50}`))
		if strings.Contains(text, "hello-from-c2") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("echo not observed:\n%s", text)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if text, isErr, _ := byName["c2_kill"](ctx, json.RawMessage(`{"role":"client"}`)); isErr {
		t.Fatalf("c2_kill: %s", text)
	}
}
