package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestTenantFromClaims(t *testing.T) {
	if got := tenantFromClaims(jwt.MapClaims{"tenant": "acme"}); got != "acme" {
		t.Fatalf("tenant = %q", got)
	}
	if got := tenantFromClaims(jwt.MapClaims{}); got != "default" {
		t.Fatalf("missing tenant = %q, want default", got)
	}
	if got := tenantFromClaims(jwt.MapClaims{"tenant": ""}); got != "default" {
		t.Fatalf("empty tenant = %q, want default", got)
	}
}

func TestTenantRegistry(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping tenant test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping tenant test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	ctx := context.Background()

	id := fmt.Sprintf("acme-%d", time.Now().UnixNano()%1_000_000_000)
	text, isErr, err := s.mcpTenantCreateTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Acme Corp"}`, id)))
	if err != nil || isErr {
		t.Fatalf("tenant_create: %s %v", text, err)
	}
	var created struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	_ = json.Unmarshal([]byte(text), &created)
	if created.ID != id || created.Name != "Acme Corp" {
		t.Fatalf("tenant_create = %s", text)
	}

	listText, isErr, _ := s.mcpTenantListTool().Call(ctx, nil)
	if isErr || !strings.Contains(listText, id) || !strings.Contains(listText, `"default"`) {
		t.Fatalf("tenant_list = %s", listText)
	}

	// Invalid and duplicate ids are refused.
	if text, isErr, _ := s.mcpTenantCreateTool().Call(ctx, json.RawMessage(`{"id":"Bad ID!"}`)); !isErr {
		t.Fatalf("invalid id accepted: %s", text)
	}
	if text, isErr, _ := s.mcpTenantCreateTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"id":%q}`, id))); !isErr {
		t.Fatalf("duplicate id accepted: %s", text)
	}
}
