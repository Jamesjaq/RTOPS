package server

// Tenant registry over MCP. Tenants are the isolation boundary for engagement
// data; this exposes the registry so an operator (or the agent) can create and
// inspect them without the web UI. Data-plane scoping consumes the same ids
// through db.TenantFrom(ctx).

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
)

func (s *Server) mcpTenantTools() []mcpserver.Tool {
	return []mcpserver.Tool{s.mcpTenantListTool(), s.mcpTenantCreateTool()}
}

func (s *Server) mcpTenantListTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "tenant_list",
		Description: "List tenants (the isolation boundary for engagement data).",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			tenants, err := s.m.pg.ListTenants()
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"count": len(tenants), "tenants": tenants})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpTenantCreateTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "tenant_create",
		Description: "Create a tenant. Ids are lowercase letters, digits, '-' or '_' (max 64).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":   map[string]any{"type": "string", "description": "Tenant id, e.g. acme-corp."},
				"name": map[string]any{"type": "string", "description": "Display name."},
			},
			"required": []any{"id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &a)
			id := strings.TrimSpace(a.ID)
			if id == "" {
				return "id is required", true, nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				name = id
			}
			tenant, err := s.m.pg.CreateTenant(id, name)
			if err != nil {
				if err == db.ErrInvalidTenantID {
					return err.Error(), true, nil
				}
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(tenant)
			return string(b), false, nil
		},
	}
}
