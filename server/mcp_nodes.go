package server

// Node identity and revocation over MCP: register a node's public key, revoke
// it, and publish one signed, versioned revocation artifact that any node can
// verify offline. The artifact is signed with the release key, so trust in it
// reduces to trust in a key the node already pins.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/security/release"
	"github.com/Autumn-27/artex/security/revocation"
)

// verifyRevocationArtifact checks the stored signature against a pinned key.
func verifyRevocationArtifact(body json.RawMessage, signature, pubHex string) (*revocation.Artifact, error) {
	return revocation.Verify(body, signature, pubHex)
}

func (s *Server) mcpNodeTools() []mcpserver.Tool {
	return []mcpserver.Tool{
		s.mcpNodeRegisterTool(), s.mcpNodeListTool(), s.mcpNodeRevokeTool(),
		s.mcpRevokeKeyTool(), s.mcpRevocationListTool(), s.mcpRevocationCheckTool(),
	}
}

func (s *Server) mcpNodeRegisterTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "node_register",
		Description: "Register a node identity: a name and its Ed25519 public key (hex). Nodes are what a signed bundle or a fleet operation can be addressed to.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":       map[string]any{"type": "string", "description": "Unique node name."},
				"public_key": map[string]any{"type": "string", "description": "Ed25519 public key, hex."},
			},
			"required": []any{"name", "public_key"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Name      string `json:"name"`
				PublicKey string `json:"public_key"`
			}
			_ = json.Unmarshal(raw, &a)
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return "name is required", true, nil
			}
			key := strings.ToLower(strings.TrimSpace(a.PublicKey))
			decoded, err := hex.DecodeString(key)
			if err != nil || len(decoded) != ed25519.PublicKeySize {
				return "public_key must be a hex Ed25519 public key", true, nil
			}
			node, err := s.m.pg.RegisterFleetNode(name, key)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(node)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpNodeListTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "node_list",
		Description: "List registered node identities and whether they are revoked.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			nodes, err := s.m.pg.ListFleetNodes()
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"count": len(nodes), "nodes": nodes})
			return string(b), false, nil
		},
	}
}

// rebuildRevocations regenerates and signs the artifact for a version.
func (s *Server) rebuildRevocations(version int64) (*revocation.Artifact, string, error) {
	key, _ := s.m.releaseSigningKeys()
	if key == nil {
		return nil, "", errors.New("release signing key is unavailable")
	}
	nodes, err := s.m.pg.ListFleetNodes()
	if err != nil {
		return nil, "", err
	}
	art := &revocation.Artifact{
		Version: version, IssuedAt: time.Now().UTC().Format(time.RFC3339),
		SignatureAlgorithm: release.SigEd25519, HashAlgorithm: release.HashSHA256,
		Nodes: []revocation.Node{}, Keys: []string{},
	}
	if keys, err := s.m.pg.ListRevokedKeys(); err == nil {
		for _, key := range keys {
			art.Keys = append(art.Keys, key.PublicKey)
		}
	}
	for _, node := range nodes {
		if node.RevokedAt == nil {
			continue
		}
		art.Nodes = append(art.Nodes, revocation.Node{
			ID: node.ID, Name: node.Name, PublicKey: node.PublicKey,
			Reason: node.RevokeReason, RevokedAt: node.RevokedAt.UTC().Format(time.RFC3339),
		})
	}
	signature, err := revocation.Sign(key, art)
	if err != nil {
		return nil, "", err
	}
	return art, signature, nil
}

func (s *Server) mcpNodeRevokeTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "node_revoke",
		Description: "Revoke a node and republish the signed revocation artifact (version + 1). Every verifier that trusts the release key rejects it from then on.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"node_id": map[string]any{"type": "integer", "description": "Node id from node_list."},
				"reason":  map[string]any{"type": "string", "description": "Why it is revoked."},
			},
			"required": []any{"node_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				NodeID int64  `json:"node_id"`
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.NodeID <= 0 {
				return "node_id is required", true, nil
			}
			node, err := s.m.pg.GetFleetNode(a.NodeID)
			if err != nil || node == nil {
				return fmt.Sprintf("node %d not found", a.NodeID), true, nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				reason = "revoked by operator"
			}
			if err := s.m.pg.MarkFleetNodeRevoked(a.NodeID, reason); err != nil {
				return err.Error(), true, nil
			}
			state, err := s.m.pg.GetRevocationState()
			if err != nil {
				return err.Error(), true, nil
			}
			version := state.Version + 1
			art, signature, err := s.rebuildRevocations(version)
			if err != nil {
				return err.Error(), true, nil
			}
			body, _ := json.Marshal(art)
			if err := s.m.pg.SaveRevocationState(version, body, signature); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"version": version, "revoked_nodes": len(art.Nodes)})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpRevokeKeyTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "revoke_key",
		Description: "Withdraw a signing/operator key from trust and republish the signed revocation artifact (version + 1).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"public_key": map[string]any{"type": "string", "description": "Ed25519 public key, hex."},
				"reason":     map[string]any{"type": "string", "description": "Why it is revoked."},
			},
			"required": []any{"public_key"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				PublicKey string `json:"public_key"`
				Reason    string `json:"reason"`
			}
			_ = json.Unmarshal(raw, &a)
			key := strings.ToLower(strings.TrimSpace(a.PublicKey))
			decoded, err := hex.DecodeString(key)
			if err != nil || len(decoded) != ed25519.PublicKeySize {
				return "public_key must be a hex Ed25519 public key", true, nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				reason = "revoked by operator"
			}
			if err := s.m.pg.RevokeKey(key, reason); err != nil {
				return err.Error(), true, nil
			}
			state, err := s.m.pg.GetRevocationState()
			if err != nil {
				return err.Error(), true, nil
			}
			version := state.Version + 1
			art, signature, err := s.rebuildRevocations(version)
			if err != nil {
				return err.Error(), true, nil
			}
			body, _ := json.Marshal(art)
			if err := s.m.pg.SaveRevocationState(version, body, signature); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"version": version, "revoked_keys": len(art.Keys)})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpRevocationListTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "revocation_list",
		Description: "Return the current signed revocation artifact and whether its signature verifies against this server's release key.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			state, err := s.m.pg.GetRevocationState()
			if err != nil {
				return err.Error(), true, nil
			}
			key, _ := s.m.releaseSigningKeys()
			pub := ""
			if key != nil {
				pub = release.PublicKeyHex(key)
			}
			verified := false
			var art *revocation.Artifact
			if pub != "" {
				if parsed, err := verifyRevocationArtifact(state.Body, state.Signature, pub); err == nil {
					art, verified = parsed, true
				}
			}
			report := map[string]any{
				"version": state.Version, "signature": state.Signature,
				"public_key": pub, "verified": verified, "body": json.RawMessage(state.Body),
			}
			if art != nil {
				report["artifact"] = art
			}
			b, _ := json.Marshal(report)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpRevocationCheckTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "revocation_check",
		Description: "Verify the revocation artifact and check whether a node id or public key is revoked.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"node_id":    map[string]any{"type": "integer", "description": "Node id to check."},
				"public_key": map[string]any{"type": "string", "description": "Or a public key (hex) to check."},
			},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				NodeID    int64  `json:"node_id"`
				PublicKey string `json:"public_key"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.NodeID <= 0 && strings.TrimSpace(a.PublicKey) == "" {
				return "node_id or public_key is required", true, nil
			}
			state, err := s.m.pg.GetRevocationState()
			if err != nil {
				return err.Error(), true, nil
			}
			key, _ := s.m.releaseSigningKeys()
			if key == nil {
				return "release signing key is unavailable", true, nil
			}
			art, err := verifyRevocationArtifact(state.Body, state.Signature, release.PublicKeyHex(key))
			if err != nil {
				return "revocation artifact is not trustworthy: " + err.Error(), true, nil
			}
			wantKey := strings.ToLower(strings.TrimSpace(a.PublicKey))
			revoked, kind := false, ""
			var entry *revocation.Node
			for i := range art.Nodes {
				node := art.Nodes[i]
				if (a.NodeID > 0 && node.ID == a.NodeID) || (wantKey != "" && strings.EqualFold(node.PublicKey, wantKey)) {
					revoked, kind, entry = true, "node", &art.Nodes[i]
					break
				}
			}
			if !revoked && wantKey != "" {
				for _, key := range art.Keys {
					if strings.EqualFold(key, wantKey) {
						revoked, kind = true, "key"
						break
					}
				}
			}
			b, _ := json.Marshal(map[string]any{
				"version": state.Version, "verified": true, "revoked": revoked, "kind": kind, "entry": entry,
			})
			return string(b), false, nil
		},
	}
}
