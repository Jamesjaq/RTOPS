package db

// MCP audit baselines: the catalog fingerprint of an MCP server at the last
// audit, so a later connection can detect a rug pull (a tool whose description
// or schema changed after it was trusted).

import (
	"database/sql"
	"encoding/json"
	"time"
)

// MCPAuditBaseline is the last accepted catalog of one MCP server.
type MCPAuditBaseline struct {
	ServerURL   string          `json:"server_url"`
	Fingerprint string          `json:"fingerprint"`
	Catalog     json.RawMessage `json:"catalog"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// GetMCPAuditBaseline returns the stored baseline, or nil when none exists.
func (d *DB) GetMCPAuditBaseline(serverURL string) (*MCPAuditBaseline, error) {
	row := d.QueryRow(`SELECT server_url, fingerprint, catalog, updated_at
FROM mcp_audit_baselines WHERE server_url=$1`, serverURL)
	b := &MCPAuditBaseline{}
	var catalog []byte
	if err := row.Scan(&b.ServerURL, &b.Fingerprint, &catalog, &b.UpdatedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	b.Catalog = catalog
	return b, nil
}

// SaveMCPAuditBaseline upserts the catalog fingerprint for a server.
func (d *DB) SaveMCPAuditBaseline(serverURL, fingerprint string, catalog json.RawMessage) error {
	_, err := d.Exec(`
INSERT INTO mcp_audit_baselines(server_url, fingerprint, catalog, updated_at)
VALUES ($1,$2,$3,now())
ON CONFLICT (server_url) DO UPDATE SET fingerprint=EXCLUDED.fingerprint, catalog=EXCLUDED.catalog, updated_at=now()`,
		serverURL, fingerprint, string(catalog))
	return err
}
