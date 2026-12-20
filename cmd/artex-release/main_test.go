package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/release"
	"github.com/Autumn-27/artex/security/revocation"
)

func TestLoadRevocationKeys(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	art := &revocation.Artifact{
		Version: 1, IssuedAt: time.Now().UTC().Format(time.RFC3339),
		SignatureAlgorithm: release.SigEd25519, HashAlgorithm: release.HashSHA256,
		Nodes: []revocation.Node{{ID: 1, Name: "edge", PublicKey: "aa"}},
		Keys:  []string{"bb"},
	}
	sig, err := revocation.Sign(key, art)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := art.Canonical()
	doc, _ := json.Marshal(map[string]any{"body": json.RawMessage(body), "signature": sig, "public_key": pubHex})
	path := filepath.Join(t.TempDir(), "revocation.json")
	if err := os.WriteFile(path, doc, 0o600); err != nil {
		t.Fatal(err)
	}

	keys, err := loadRevocationKeys(path, []string{pubHex})
	if err != nil {
		t.Fatal(err)
	}
	if !keys["aa"] || !keys["bb"] {
		t.Fatalf("keys = %v", keys)
	}

	// An artifact signed by a key the node does not trust is refused.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := loadRevocationKeys(path, []string{hex.EncodeToString(otherPub)}); err == nil {
		t.Fatal("untrusted artifact signer accepted")
	}

	// A tampered body is refused.
	var docMap map[string]any
	_ = json.Unmarshal(doc, &docMap)
	docMap["body"] = map[string]any{"version": 99}
	tampered, _ := json.Marshal(docMap)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRevocationKeys(path, []string{pubHex}); err == nil {
		t.Fatal("tampered artifact accepted")
	}
}
