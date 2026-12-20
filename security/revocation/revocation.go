// Package revocation defines the signed, versioned revocation artifact shared
// by the server that publishes it and the nodes that enforce it.
//
// The artifact is signed with the release key a node already pins, so trusting
// it reduces to trusting that key. Its canonical bytes are the JSON encoding of
// Artifact - the same bytes are re-derived on verification, because the stored
// body may have been round-tripped through JSONB.
package revocation

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/security/release"
)

// Node is one revoked node identity.
type Node struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Reason    string `json:"reason"`
	RevokedAt string `json:"revoked_at"`
}

// Artifact is the signed body.
type Artifact struct {
	Version            int64    `json:"version"`
	IssuedAt           string   `json:"issued_at"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	HashAlgorithm      string   `json:"hash_algorithm"`
	Nodes              []Node   `json:"nodes"`
	Keys               []string `json:"keys"`
}

// Canonical returns the deterministic bytes that are signed.
func (a *Artifact) Canonical() ([]byte, error) {
	if a.Nodes == nil {
		a.Nodes = []Node{}
	}
	if a.Keys == nil {
		a.Keys = []string{}
	}
	return json.Marshal(a)
}

// Sign signs the artifact with the release key.
func Sign(key ed25519.PrivateKey, a *Artifact) (string, error) {
	canonical, err := a.Canonical()
	if err != nil {
		return "", err
	}
	return release.SignBytes(key, canonical), nil
}

// Verify checks the artifact's signature against a pinned key and returns it.
func Verify(body []byte, signature, pubHex string) (*Artifact, error) {
	art := &Artifact{}
	if err := json.Unmarshal(body, art); err != nil {
		return nil, fmt.Errorf("revocation artifact: %w", err)
	}
	canonical, err := art.Canonical()
	if err != nil {
		return nil, err
	}
	if err := release.VerifyBytes(pubHex, signature, canonical); err != nil {
		return nil, err
	}
	return art, nil
}

// IsRevoked reports whether a public key is withdrawn, and as what.
func (a *Artifact) IsRevoked(publicKey string) (bool, string) {
	for _, node := range a.Nodes {
		if strings.EqualFold(node.PublicKey, publicKey) {
			return true, "node"
		}
	}
	for _, key := range a.Keys {
		if strings.EqualFold(key, publicKey) {
			return true, "key"
		}
	}
	return false, ""
}
