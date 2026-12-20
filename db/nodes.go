package db

// Node identities and the signed revocation artifact. A node is any ARTEX
// instance that may receive signed bundles or act in a fleet; its revocation
// is published as one signed, versioned list that offline nodes can verify.

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Node is one registered node identity.
type FleetNode struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	PublicKey    string     `json:"public_key"`
	EnrolledAt   time.Time  `json:"enrolled_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
}

// RegisterNode enrolls a node public key.
func (d *DB) RegisterFleetNode(name, publicKey string) (*FleetNode, error) {
	n := &FleetNode{}
	err := d.QueryRow(`
INSERT INTO nodes(name, public_key) VALUES ($1,$2)
RETURNING id, name, public_key, enrolled_at, revoked_at, revoke_reason`, name, publicKey).
		Scan(&n.ID, &n.Name, &n.PublicKey, &n.EnrolledAt, &n.RevokedAt, &n.RevokeReason)
	if err != nil {
		return nil, err
	}
	return n, nil
}

// ListNode returns every registered node, oldest first.
func (d *DB) ListFleetNodes() ([]*FleetNode, error) {
	rows, err := d.Query(`SELECT id, name, public_key, enrolled_at, revoked_at, revoke_reason FROM nodes ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FleetNode{}
	for rows.Next() {
		n := &FleetNode{}
		if err := rows.Scan(&n.ID, &n.Name, &n.PublicKey, &n.EnrolledAt, &n.RevokedAt, &n.RevokeReason); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetNode returns one node (nil when missing).
func (d *DB) GetFleetNode(id int64) (*FleetNode, error) {
	n := &FleetNode{}
	err := d.QueryRow(`SELECT id, name, public_key, enrolled_at, revoked_at, revoke_reason FROM nodes WHERE id=$1`, id).
		Scan(&n.ID, &n.Name, &n.PublicKey, &n.EnrolledAt, &n.RevokedAt, &n.RevokeReason)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return n, nil
}

// MarkNodeRevoked flags a node as revoked. The signed artifact is rebuilt and
// signed by the caller (it holds the release key).
func (d *DB) MarkFleetNodeRevoked(id int64, reason string) error {
	_, err := d.Exec(`UPDATE nodes SET revoked_at=now(), revoke_reason=$1 WHERE id=$2 AND revoked_at IS NULL`, reason, id)
	return err
}

// RevocationState is the signed artifact as stored.
type RevocationState struct {
	Version   int64           `json:"version"`
	Body      json.RawMessage `json:"body"`
	Signature string          `json:"signature"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// GetRevocationState reads the singleton artifact.
func (d *DB) GetRevocationState() (*RevocationState, error) {
	st := &RevocationState{}
	var body []byte
	err := d.QueryRow(`SELECT version, body, signature, updated_at FROM revocation_state WHERE id=1`).
		Scan(&st.Version, &body, &st.Signature, &st.UpdatedAt)
	if err != nil {
		return nil, err
	}
	st.Body = body
	return st, nil
}

// SaveRevocationState replaces the artifact (version must be the new version).
func (d *DB) SaveRevocationState(version int64, body json.RawMessage, signature string) error {
	_, err := d.Exec(`UPDATE revocation_state SET version=$1, body=$2, signature=$3, updated_at=now() WHERE id=1`,
		version, string(body), signature)
	return err
}

// RevokedKey is one withdrawn key.
type RevokedKey struct {
	PublicKey string    `json:"public_key"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

// RevokeKey withdraws a key from trust (idempotent).
func (d *DB) RevokeKey(publicKey, reason string) error {
	_, err := d.Exec(`INSERT INTO revoked_keys(public_key, reason) VALUES ($1,$2)
ON CONFLICT (public_key) DO UPDATE SET reason=EXCLUDED.reason`, publicKey, reason)
	return err
}

// ListRevokedKeys returns every withdrawn key.
func (d *DB) ListRevokedKeys() ([]*RevokedKey, error) {
	rows, err := d.Query(`SELECT public_key, reason, revoked_at FROM revoked_keys ORDER BY public_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RevokedKey{}
	for rows.Next() {
		k := &RevokedKey{}
		if err := rows.Scan(&k.PublicKey, &k.Reason, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
