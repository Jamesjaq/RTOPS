package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestFindingProofs drives add_proof -> replay_proof -> verify_findings with a
// live HTTP target that first reproduces and then drifts.
func TestFindingProofs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping proof test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping proof test")
	}
	t.Setenv("ARTEX_MCP_GUARD", "off") // deterministic: no approval queue in this test
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	task, err := m.CreateTask("proof test", "prove and replay", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "lab SQLi"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	vulnerable := true
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if vulnerable {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "marker-vulnerable")
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "patched")
	}))
	defer target.Close()
	ctx := context.Background()

	add := func(extra string) int64 {
		t.Helper()
		text, isErr, err := s.mcpAddProofTool().Call(ctx, json.RawMessage(fmt.Sprintf(
			`{"task_id":%q,"finding_node_id":%d%s}`, task.ID, findingID, extra)))
		if err != nil || isErr {
			t.Fatalf("add_proof: %s %v", text, err)
		}
		var id int64
		if _, err := fmt.Sscanf(text, "proof added: %d", &id); err != nil || id == 0 {
			t.Fatalf("add_proof result %q", text)
		}
		return id
	}
	replay := func(id int64) string {
		t.Helper()
		text, isErr, err := s.mcpReplayProofTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"proof_id":%d}`, id)))
		if err != nil || isErr {
			t.Fatalf("replay_proof: %s %v", text, err)
		}
		return text
	}

	proofID := add(fmt.Sprintf(`,"kind":"http","request":{"method":"GET","url":%q},"expected":{"status":200,"contains":"marker-vulnerable"}`, target.URL))
	if out := replay(proofID); !strings.Contains(out, `"verdict":"reproduced"`) {
		t.Fatalf("first replay = %s", out)
	}

	vulnerable = false
	if out := replay(proofID); !strings.Contains(out, `"verdict":"drifted"`) {
		t.Fatalf("after the target changed, replay = %s", out)
	}

	text, isErr, err := s.mcpVerifyFindingsTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"task_id":%q}`, task.ID)))
	if err != nil || isErr {
		t.Fatalf("verify_findings: %s %v", text, err)
	}
	if !strings.Contains(text, `"drifted":1`) {
		t.Fatalf("verify_findings = %s", text)
	}

	// A command proof is recorded evidence, not replayed automatically.
	cmdID := add(`,"kind":"command","command":"id","output":"uid=1000"`)
	if out := replay(cmdID); !strings.Contains(out, "recorded evidence") {
		t.Fatalf("command replay = %s", out)
	}

	// A non-finding node is refused.
	if text, isErr, _ := s.mcpAddProofTool().Call(ctx, json.RawMessage(fmt.Sprintf(
		`{"task_id":%q,"finding_node_id":999999,"kind":"http","request":{"url":"http://127.0.0.1/"}}`, task.ID))); !isErr || !strings.Contains(text, "finding") {
		t.Fatalf("non-finding node accepted: %s", text)
	}
	_ = strconv.Itoa(0)
}
