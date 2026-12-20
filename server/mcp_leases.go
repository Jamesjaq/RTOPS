package server

// Lease tools over MCP: the coordination primitive for several ARTEX nodes on
// one database. A node claims a key (for example "task:12") before doing work,
// renews it while running, and releases it when done; an expired lease can be
// taken over, so a crashed node cannot block the fleet.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/mcpserver"
)

// nodeHolder identifies this process in the fleet.
func nodeHolder() string {
	if id := strings.TrimSpace(os.Getenv("ARTEX_NODE_ID")); id != "" {
		return id
	}
	host, _ := os.Hostname()
	return fmt.Sprintf("%s-%d", host, os.Getpid())
}

func (s *Server) mcpLeaseTools() []mcpserver.Tool {
	return []mcpserver.Tool{s.mcpLeaseAcquireTool(), s.mcpLeaseReleaseTool(), s.mcpLeaseListTool()}
}

func (s *Server) mcpLeaseAcquireTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "lease_acquire",
		Description: "Claim a coordination lease (or renew your own). Fails when another live holder owns it; an expired lease can be taken over.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"key":         map[string]any{"type": "string", "description": "Lease key, e.g. task:12."},
				"holder":      map[string]any{"type": "string", "description": "Holder id (default: this node)."},
				"ttl_seconds": map[string]any{"type": "integer", "description": "Lease lifetime (default 60)."},
			},
			"required": []any{"key"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Key        string `json:"key"`
				Holder     string `json:"holder"`
				TTLSeconds int    `json:"ttl_seconds"`
			}
			_ = json.Unmarshal(raw, &a)
			key := strings.TrimSpace(a.Key)
			if key == "" {
				return "key is required", true, nil
			}
			holder := strings.TrimSpace(a.Holder)
			if holder == "" {
				holder = nodeHolder()
			}
			ttl := time.Duration(a.TTLSeconds) * time.Second
			if ttl <= 0 {
				ttl = time.Minute
			}
			ok, err := s.m.pg.AcquireLease(key, holder, ttl)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"key": key, "holder": holder, "acquired": ok, "ttl_seconds": int(ttl.Seconds())})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpLeaseReleaseTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "lease_release",
		Description: "Release a lease you hold.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"key":    map[string]any{"type": "string", "description": "Lease key."},
				"holder": map[string]any{"type": "string", "description": "Holder id (default: this node)."},
			},
			"required": []any{"key"},
		},
		Call: func(_ context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Key    string `json:"key"`
				Holder string `json:"holder"`
			}
			_ = json.Unmarshal(raw, &a)
			holder := strings.TrimSpace(a.Holder)
			if holder == "" {
				holder = nodeHolder()
			}
			released, err := s.m.pg.ReleaseLease(strings.TrimSpace(a.Key), holder)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"key": a.Key, "holder": holder, "released": released})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpLeaseListTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "lease_list",
		Description: "List fleet leases with their holders and expiry.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(_ context.Context, _ json.RawMessage) (string, bool, error) {
			leases, err := s.m.pg.ListLeases()
			if err != nil {
				return err.Error(), true, nil
			}
			now := time.Now()
			out := make([]map[string]any, 0, len(leases))
			for _, l := range leases {
				out = append(out, map[string]any{
					"key": l.Key, "holder": l.Holder,
					"expires_at": l.ExpiresAt, "expired": l.ExpiresAt.Before(now),
				})
			}
			b, _ := json.Marshal(map[string]any{"count": len(out), "leases": out})
			return string(b), false, nil
		},
	}
}
