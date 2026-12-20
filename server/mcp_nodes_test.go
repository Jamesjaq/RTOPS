package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestNodeRevocation: register, revoke, verify the signed artifact, check
// membership, and refuse a tampered artifact.
func TestNodeRevocation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping node test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping node test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	ctx := context.Background()

	register := func(name string) (int64, string) {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key := hex.EncodeToString(pub)
		text, isErr, err := s.mcpNodeRegisterTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"name":%q,"public_key":%q}`, name, key)))
		if err != nil || isErr {
			t.Fatalf("node_register: %s %v", text, err)
		}
		var node struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal([]byte(text), &node)
		if node.ID == 0 {
			t.Fatalf("node_register = %s", text)
		}
		return node.ID, key
	}

	name := fmt.Sprintf("edge-%d", time.Now().UnixNano())
	nodeID, nodeKey := register(name)
	otherID, _ := register(name + "-other")

	// Keep the shared artifact intact for other tests.
	before, err := m.pg.GetRevocationState()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.SaveRevocationState(before.Version, before.Body, before.Signature)
	})

	if text, isErr, _ := s.mcpNodeRevokeTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"node_id":%d,"reason":"lab test"}`, nodeID))); isErr {
		t.Fatalf("node_revoke: %s", text)
	}

	listText, isErr, err := s.mcpRevocationListTool().Call(ctx, nil)
	if err != nil || isErr {
		t.Fatalf("revocation_list: %s %v", listText, err)
	}
	var list struct {
		Version  int64 `json:"version"`
		Verified bool  `json:"verified"`
		Body     struct {
			Nodes []struct {
				ID        int64  `json:"id"`
				PublicKey string `json:"public_key"`
				Reason    string `json:"reason"`
			} `json:"nodes"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(listText), &list); err != nil {
		t.Fatalf("decode %q: %v", listText, err)
	}
	if !list.Verified || list.Version < 1 {
		t.Fatalf("artifact not verified: %s", listText)
	}
	found := false
	for _, node := range list.Body.Nodes {
		if node.ID == nodeID && node.PublicKey == nodeKey && node.Reason == "lab test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("revoked node missing from the artifact: %s", listText)
	}

	check := func(id int64) string {
		t.Helper()
		text, isErr, err := s.mcpRevocationCheckTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"node_id":%d}`, id)))
		if err != nil || isErr {
			t.Fatalf("revocation_check: %s %v", text, err)
		}
		return text
	}
	if out := check(nodeID); !strings.Contains(out, `"revoked":true`) {
		t.Fatalf("revoked node check = %s", out)
	}
	if out := check(otherID); !strings.Contains(out, `"revoked":false`) {
		t.Fatalf("active node check = %s", out)
	}

	// Key revocation: a withdrawn key is reported by the artifact and by the
	// release-verify helper, and a fresh key stays trusted.
	revokedPub, _, _ := ed25519.GenerateKey(rand.Reader)
	revokedHex := hex.EncodeToString(revokedPub)
	trustedPub, _, _ := ed25519.GenerateKey(rand.Reader)
	trustedHex := hex.EncodeToString(trustedPub)
	if text, isErr, _ := s.mcpRevokeKeyTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"public_key":%q,"reason":"lab key"}`, revokedHex))); isErr {
		t.Fatalf("revoke_key: %s", text)
	}
	for key, want := range map[string]bool{revokedHex: true, trustedHex: false} {
		out, isErr, err := s.mcpRevocationCheckTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"public_key":%q}`, key)))
		if err != nil || isErr {
			t.Fatalf("revocation_check(%s): %s %v", key, out, err)
		}
		if strings.Contains(out, `"revoked":true`) != want {
			t.Fatalf("revocation_check(%s) = %s, want revoked=%v", key, out, want)
		}
		if revoked, _ := s.releaseKeyRevoked(key); revoked != want {
			t.Fatalf("releaseKeyRevoked(%s) = %v, want %v", key, revoked, want)
		}
	}

	// A tampered artifact must be refused, not silently trusted.
	var stored map[string]any
	state, _ := m.pg.GetRevocationState()
	_ = json.Unmarshal(state.Body, &stored)
	stored["version"] = float64(9999)
	tampered, _ := json.Marshal(stored)
	if err := m.pg.SaveRevocationState(state.Version, tampered, state.Signature); err != nil {
		t.Fatal(err)
	}
	text, isErr, _ := s.mcpRevocationCheckTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"node_id":%d}`, nodeID)))
	if !isErr || !strings.Contains(text, "not trustworthy") {
		t.Fatalf("tampered artifact accepted: %s", text)
	}
}
