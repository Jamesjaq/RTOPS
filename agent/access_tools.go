package agent

// Access-graph tools: what the operator holds (loot) and what it can reach
// (access), plus pathfinding between them. They are built on the exploration
// graph - loot and access are node kinds, "enables" edges express reachability -
// so lineage, anchoring and the per-task isolation all come for free.
//
// Secrets are deliberately NOT stored here. Loot records what it is and where
// the value lives (secret_ref: an asset auth entry, a session, a file); the
// agent keeps the value in its own context or in the platform's credential
// store.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The access graph uses db.KindLoot / db.KindAccess nodes and db.RelEnables
// edges (see db/constants.go).

// accessPathMaxDepth bounds path search so a dense graph cannot explode.
const accessPathMaxDepth = 12

type lootItem struct {
	Type      string            `json:"type"` // password|hash|ticket|token|key|session|secret
	Label     string            `json:"label"`
	Username  string            `json:"username"`
	Host      string            `json:"host"`
	SecretRef string            `json:"secret_ref"`
	SourceID  json.RawMessage   `json:"source_id"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
}

func (t *ToolSet) addLoot() actool.CoreTool {
	return t.writeExpTool("add_loot",
		"Register a credential or material you hold (password/hash/ticket/token/key/session) as a loot node. NEVER paste the plaintext secret: put what it is in label and WHERE the value lives in secret_ref (asset auth entry, session name, file). source_id links it to the finding/intent that produced it; asset_ids anchor it to assets.",
		obj(map[string]any{
			"type":       str("password|hash|ticket|token|key|session|secret"),
			"label":      str("what it is, e.g. 'admin: local admin NTLM' or 'svc_backup kerberoast TGS'"),
			"username":   str("principal the material belongs to (optional)"),
			"host":       str("host it is valid on, when known (optional)"),
			"secret_ref": str("where the value lives, e.g. asset auth id / session name / loot file (never the value itself)"),
			"source_id":  idp("finding/intent/fact node id that produced it (optional)"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "assets it relates to (optional)"},
		}, "type", "label"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a lootItem
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Type) == "" || strings.TrimSpace(a.Label) == "" {
				return actool.Errorf("type and label are required"), nil
			}
			payload := map[string]any{"type": a.Type, "label": a.Label}
			for k, v := range map[string]string{"username": a.Username, "host": a.Host, "secret_ref": a.SecretRef} {
				if v != "" {
					payload[k] = v
				}
			}
			anchors := pidList(a.AssetIDs)
			id, err := t.ts.AddNode(db.KindLoot, payload, 5, "active", workerOrigin(t), anchors)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if src := pid(a.SourceID); src > 0 {
				_ = t.ts.Link(src, db.RelYields, id)
			}
			return actool.Text(fmt.Sprintf("loot registered: %d", id)), nil
		})
}

func (t *ToolSet) listLoot() actool.CoreTool {
	return t.readExpTool("list_loot",
		"List the loot you hold in this task (id, type, label, username, host, secret_ref, state).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			ns, _ := t.ts.ListByKind(db.KindLoot, 200)
			return jsonResult(compactAccessNodes(ns))
		})
}

type accessItem struct {
	Host      string            `json:"host"`
	Principal string            `json:"principal"`
	Privilege string            `json:"privilege"`
	Note      string            `json:"note"`
	FromIDs   []json.RawMessage `json:"from_ids"`
	FindingID json.RawMessage   `json:"finding_id"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
}

func (t *ToolSet) grantAccess() actool.CoreTool {
	return t.writeExpTool("grant_access",
		"Record an access level you achieved on a host (user/admin/root/system/domain_admin/cloud_role...). from_ids are the loot or access nodes that enabled it (they get an enables edge into this node); finding_id is the finding that proved it.",
		obj(map[string]any{
			"host":       str("hostname/IP"),
			"principal":  str("user/account you are"),
			"privilege":  str("user|admin|root|system|domain_admin|cloud_role|other"),
			"note":       str("how you got it (one line)"),
			"from_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "loot/access node ids that enabled this"},
			"finding_id": idp("finding node id that proves it (optional)"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "assets for anchoring (optional)"},
		}, "host", "privilege"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a accessItem
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Host) == "" || strings.TrimSpace(a.Privilege) == "" {
				return actool.Errorf("host and privilege are required"), nil
			}
			payload := map[string]any{"host": a.Host, "privilege": a.Privilege}
			if a.Principal != "" {
				payload["principal"] = a.Principal
			}
			if a.Note != "" {
				payload["note"] = a.Note
			}
			id, err := t.ts.AddNode(db.KindAccess, payload, 5, "granted", workerOrigin(t), pidList(a.AssetIDs))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			linked := 0
			for _, raw := range a.FromIDs {
				if from := pid(raw); from > 0 {
					if err := t.ts.Link(from, db.RelEnables, id); err == nil {
						linked++
					}
				}
			}
			if f := pid(a.FindingID); f > 0 {
				_ = t.ts.Link(f, db.RelDerivedFrom, id)
			}
			return actool.Text(fmt.Sprintf("access recorded: %d (linked from %d)", id, linked)), nil
		})
}

func (t *ToolSet) listAccess() actool.CoreTool {
	return t.readExpTool("list_access",
		"List the access levels achieved in this task (id, host, principal, privilege, state).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			ns, _ := t.ts.ListByKind(db.KindAccess, 200)
			return jsonResult(compactAccessNodes(ns))
		})
}

func (t *ToolSet) attackPaths() actool.CoreTool {
	return t.readExpTool("attack_paths",
		"Find paths through the access graph (loot/access nodes connected by enables edges). With no from_id every root is a start; with no to_host/to_privilege every reachable access node is a target. Use it to answer 'what is my shortest path to domain admin / the internal network?'.",
		obj(map[string]any{
			"from_id":      idp("start node id (optional; default: every root)"),
			"to_host":      str("target host filter (optional, substring)"),
			"to_privilege": str("target privilege filter (optional, exact)"),
			"max_paths":    intp("maximum paths to return (default 10, cap 50)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FromID      json.RawMessage `json:"from_id"`
				ToHost      string          `json:"to_host"`
				ToPrivilege string          `json:"to_privilege"`
				MaxPaths    int             `json:"max_paths"`
			}
			_ = json.Unmarshal(in, &a)
			if a.MaxPaths <= 0 {
				a.MaxPaths = 10
			}
			if a.MaxPaths > 50 {
				a.MaxPaths = 50
			}
			nodes := map[int64]map[string]any{}
			var kinds []int64
			for _, kind := range []string{db.KindLoot, db.KindAccess} {
				ns, _ := t.ts.ListByKind(kind, 1000)
				for _, n := range ns {
					var p map[string]any
					_ = json.Unmarshal(n.Payload, &p)
					item := map[string]any{"id": n.ID, "kind": n.Kind, "state": n.State}
					for _, k := range []string{"type", "label", "host", "principal", "privilege", "username"} {
						if v, ok := p[k]; ok {
							item[k] = v
						}
					}
					nodes[n.ID] = item
					kinds = append(kinds, n.ID)
				}
			}
			edges, _ := t.ts.Edges(10000)
			adj := map[int64][]int64{}
			hasParent := map[int64]bool{}
			for _, e := range edges {
				if e.Rel != db.RelEnables {
					continue
				}
				if _, ok := nodes[e.From]; !ok {
					continue
				}
				if _, ok := nodes[e.To]; !ok {
					continue
				}
				adj[e.From] = append(adj[e.From], e.To)
				hasParent[e.To] = true
			}
			start := pid(a.FromID)
			var starts []int64
			if start > 0 {
				starts = []int64{start}
			} else {
				for _, id := range kinds {
					if !hasParent[id] {
						starts = append(starts, id)
					}
				}
			}
			isTarget := func(id int64) bool {
				n := nodes[id]
				if a.ToHost != "" {
					if !strings.Contains(strings.ToLower(fmt.Sprint(n["host"])), strings.ToLower(a.ToHost)) {
						return false
					}
				}
				if a.ToPrivilege != "" && fmt.Sprint(n["privilege"]) != a.ToPrivilege {
					return false
				}
				return true
			}
			var paths [][]map[string]any
			var walk func(id int64, path []int64, seen map[int64]bool)
			walk = func(id int64, path []int64, seen map[int64]bool) {
				if len(paths) >= a.MaxPaths || len(path) > accessPathMaxDepth {
					return
				}
				path = append(path, id)
				seen[id] = true
				defer delete(seen, id)
				if len(path) > 1 && isTarget(id) {
					rendered := make([]map[string]any, 0, len(path))
					for _, step := range path {
						rendered = append(rendered, nodes[step])
					}
					paths = append(paths, rendered)
				}
				for _, next := range adj[id] {
					if !seen[next] {
						walk(next, path, seen)
					}
				}
			}
			for _, st := range starts {
				walk(st, nil, map[int64]bool{})
			}
			return jsonResult(map[string]any{"roots": len(starts), "paths": paths, "path_count": len(paths)})
		})
}

// workerOrigin is the node origin for externally-driven writes.
func workerOrigin(t *ToolSet) string {
	if t.worker == "" {
		return "opencode"
	}
	return t.worker
}

// compactAccessNodes renders loot/access nodes for listing.
func compactAccessNodes(ns []*db.Node) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "kind": n.Kind, "state": n.State}
		for k, v := range p {
			m[k] = v
		}
		out = append(out, m)
	}
	return out
}
