package db

// Tenants and the request-scoped tenant context.
//
// Decision: engagement data is tenant-scoped, platform data (tenants, users,
// skills, built-in lab content) is global. A user has one home tenant; the
// platform admin may act for any tenant by selecting it at login.
//
// This file is the identity/registry foundation. Data-plane scoping is applied
// query by query; TenantFrom(ctx) is how a query learns its tenant, and
// DefaultTenant keeps single-tenant installs working unchanged.

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

// ErrInvalidTenantID is returned by CreateTenant for a malformed id.
var ErrInvalidTenantID = errors.New("invalid tenant id (lowercase letters, digits, '-' or '_', max 64)")

// Tenant is one isolation boundary.
type Tenant struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
}

var tenantIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidTenantID reports whether id is a legal tenant identifier.
func ValidTenantID(id string) bool { return tenantIDRe.MatchString(id) }

// ListTenants returns every tenant, default first.
func (d *DB) ListTenants() ([]*Tenant, error) {
	rows, err := d.Query(`SELECT id, name, created_at, disabled_at FROM tenants ORDER BY (id='default') DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Tenant{}
	for rows.Next() {
		t := &Tenant{}
		if err := rows.Scan(&t.ID, &t.Name, &t.CreatedAt, &t.DisabledAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTenant returns one tenant (nil when missing).
func (d *DB) GetTenant(id string) (*Tenant, error) {
	t := &Tenant{}
	err := d.QueryRow(`SELECT id, name, created_at, disabled_at FROM tenants WHERE id=$1`, id).
		Scan(&t.ID, &t.Name, &t.CreatedAt, &t.DisabledAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// CreateTenant registers a new tenant.
func (d *DB) CreateTenant(id, name string) (*Tenant, error) {
	if !ValidTenantID(id) {
		return nil, ErrInvalidTenantID
	}
	t := &Tenant{ID: id, Name: name}
	err := d.QueryRow(`INSERT INTO tenants(id, name) VALUES ($1,$2) RETURNING id, name, created_at, disabled_at`, id, name).
		Scan(&t.ID, &t.Name, &t.CreatedAt, &t.DisabledAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

type tenantContextKey struct{}

// WithTenant puts the active tenant on the context.
func WithTenant(ctx context.Context, tenant string) context.Context {
	if tenant == "" {
		tenant = DefaultTenant
	}
	return context.WithValue(ctx, tenantContextKey{}, tenant)
}

// TenantFrom returns the context's tenant, or the default one.
func TenantFrom(ctx context.Context) string {
	if ctx != nil {
		if tenant, ok := ctx.Value(tenantContextKey{}).(string); ok && tenant != "" {
			return tenant
		}
	}
	return DefaultTenant
}
