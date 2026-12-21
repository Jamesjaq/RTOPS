package server

// MCP endpoint: exposes ARTEX's domain tools to an external agent (OpenCode),
// so the platform can run with no LLM of its own. The external agent is the
// brain; ARTEX stays the state, asset/exploration graph, finding and evidence
// store. See docs/opencode.md.
//
// Design notes:
//   - Every task-scoped tool takes an explicit task_id argument. The MCP
//     transport is stateless, so a per-call ToolSet is built from the task
//     instead of keeping session state that could leak between OpenCode
//     sessions.
//   - Calls go through the task's Guard hooks when a task is involved, so the
//     intercept rules / risk engine keep seeing the calls. Approvals that need a
//     human land in the usual ARTEX pending queue; the evaluation is bounded by
//     a timeout so a tool call cannot hang forever.
//   - Tool implementations are reused as-is (agent.ToolSet): nothing is
//     re-implemented here, only adapted to MCP.

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/security/policy"
	actool "github.com/Autumn-27/norma/tool"
)

const mcpInstructions = `ARTEX is an authorized penetration-testing knowledge graph and evidence store.
You are the agent driving it; ARTEX does not run its own LLM in this mode.

Every task-scoped tool takes task_id. Typical flow:
1. list_tasks, or create_task with a description and goal (this seeds the target asset).
2. Read the situation with graph_overview / node_detail / list_assets.
3. Do the actual testing with your own tools, then persist results:
   insert_assets for discovered assets, record_fact for conclusions (positive or
   negative), report_finding for confirmed vulnerabilities.
4. Manage objectives with set_goals / list_goals and close them with prove_goal.

Only test systems you own or are explicitly authorized to test.`

// mcpDomainToolSpec is one agent.ToolSet tool exposed over MCP. taskRequired
// marks tools that dereference the task's exploration store (they refuse
// without one anyway, but a required task_id gives a clearer error earlier).
type mcpDomainToolSpec struct {
	name         string
	taskRequired bool
}

var mcpDomainToolSpecs = []mcpDomainToolSpec{
	{name: "graph_overview", taskRequired: true},
	{name: "node_detail", taskRequired: true},
	{name: "list_facts", taskRequired: true},
	{name: "add_intent", taskRequired: true},
	{name: "record_fact", taskRequired: true},
	{name: "report_finding", taskRequired: true},
	{name: "list_findings", taskRequired: true},
	{name: "list_goals", taskRequired: true},
	{name: "set_goals", taskRequired: true},
	{name: "prove_goal", taskRequired: true},
	{name: "set_constraints", taskRequired: true},
	{name: "add_hint", taskRequired: true},
	{name: "expand_digest", taskRequired: true},
	{name: "list_worker_traces", taskRequired: true},
	{name: "search_all_worker_traces", taskRequired: true},
	{name: "get_worker_trace", taskRequired: true},
	{name: "add_task_scope", taskRequired: true},
	{name: "list_untested_assets", taskRequired: true},
	// Access graph: loot, achieved access and pathfinding between them.
	{name: "add_loot", taskRequired: true},
	{name: "list_loot", taskRequired: true},
	{name: "grant_access", taskRequired: true},
	{name: "list_access", taskRequired: true},
	{name: "attack_paths", taskRequired: true},
	{name: "insert_assets"},
	{name: "list_assets"},
	{name: "list_companies"},
	{name: "add_company_scope"},
}

// mcpTenant is the caller's tenant: the session token's tenant when there is
// one, otherwise the default boundary (loopback access).
func (s *Server) mcpTenant(r *http.Request) string {
	if tok := bearerToken(r); tok != "" {
		if id, ok := s.identityForToken(tok); ok && id.Tenant != "" {
			return id.Tenant
		}
	}
	return db.DefaultTenant
}

// tenantOf returns the request's active tenant (the MCP handler puts it on
// the context from the session token; loopback without a token is "default").
func tenantOf(ctx context.Context) string { return db.TenantFrom(ctx) }

// taskFor resolves a task only when it belongs to the request's tenant. It is
// the single access check for tenant-scoped engagement data.
func (s *Server) taskFor(ctx context.Context, taskID int64) (*Task, bool) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t.TenantID != tenantOf(ctx) {
		return nil, false
	}
	return t, true
}

// mcpHandler builds the /mcp endpoint, including its own authentication.
func (s *Server) mcpHandler() http.Handler {
	srv := &mcpserver.Server{
		Name:         "artex",
		Version:      BuildVersion,
		Instructions: mcpInstructions,
		Tools:        s.mcpTools,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.mcpAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Bind the session's tenant to the request context: every task
		// resolution reads it from there (tenantOf / taskFor).
		srv.ServeHTTP(w, r.WithContext(db.WithTenant(r.Context(), s.mcpTenant(r))))
	})
}

// mcpAuthorized decides who may speak to /mcp:
//   - a configured ARTEX_MCP_TOKEN must match (constant time);
//   - otherwise a valid ARTEX JWT is accepted;
//   - otherwise only loopback callers are allowed (the server binds 127.0.0.1
//     by default; the embedded UI is same-origin and does not use /mcp).
func (s *Server) mcpAuthorized(r *http.Request) bool {
	want := policy.LookupNonEmpty("ARTEX_MCP_TOKEN")
	tok := bearerToken(r)
	if want != "" {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1
	}
	if tok != "" {
		_, ok := s.identityForToken(tok)
		return ok
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// mcpTools is the full catalog offered over MCP: task management, the domain
// tool subset, and traffic tools when capture is enabled.
func (s *Server) mcpTools(context.Context) []mcpserver.Tool {
	out := []mcpserver.Tool{
		s.mcpListTasksTool(),
		s.mcpCreateTaskTool(),
		s.mcpGetTaskTool(),
		s.mcpSetTrafficCaptureTool(),
		s.mcpTaskActivityTool(),
		s.mcpSetNodeTrustTool(),
	}
	// Probe with a task-less ToolSet: construction never dereferences the
	// stores, so this yields every description/schema without a task.
	probe := agent.NewToolSet(nil, "opencode")
	byName := map[string]actool.CoreTool{}
	for _, t := range probe.MCPDomainTools() {
		byName[t.Name()] = t
	}
	for _, spec := range mcpDomainToolSpecs {
		if pt, ok := byName[spec.name]; ok {
			out = append(out, s.mcpDomainTool(spec, pt))
		}
	}
	// Traffic lookup tools are always advertised when the proxy exists (not
	// only while capture is on): they query what has already been recorded, and
	// keeping them stable means toggling capture does not change the catalog.
	if tr := s.m.Traffic(); tr != nil {
		for _, t := range tr.Tools() {
			out = append(out, s.mcpPlainTool(t))
		}
	}
	// Finding workflow host tools: the external agent must be able to read
	// evidence, bind it and write the detailed report, not just create findings.
	host := map[string]actool.CoreTool{}
	for _, t := range s.orchestrationTools() {
		host[t.Name()] = t
	}
	for _, spec := range mcpHostToolSpecs {
		if ht, ok := host[spec.name]; ok {
			out = append(out, s.mcpHostTool(spec, ht))
		}
	}
	out = append(out, s.mcpSetAgentTrafficBindingTool(), s.mcpSetFindingStatusTool(),
		s.mcpEngagementDigestTool(), s.mcpRetrospectiveTool(), s.mcpProposeImprovementsTool())
	// Proof-carrying findings: attach and replay the evidence of a claim.
	out = append(out, s.mcpProofTools()...)
	// Persistent interactive sessions (tmux-backed; nil when tmux is absent).
	out = append(out, s.mcpSessionTools()...)
	// Sliver C2 consoles (nil until a Sliver binary is installed).
	out = append(out, s.mcpC2Tools()...)
	// Structured Sliver C2 over gRPC (nil until an operator config exists).
	out = append(out, s.mcpStructuredC2Tools()...)
	// Purple loop: detection import lifecycle + the safety lab.
	out = append(out, s.mcpPurpleTools()...)
	// OPSEC optimizer: rank equivalent realizations by detectability.
	out = append(out, s.mcpOpsecRankTool())
	// World-state projection and attack planning.
	out = append(out, s.mcpPlannerTools()...)
	// Adversary emulation plans and ATT&CK coverage.
	out = append(out, s.mcpEmulationTools()...)
	// Learned path ranking (data-gated).
	out = append(out, s.mcpPathRankTools()...)
	// Cross-engagement experience.
	out = append(out, s.mcpExperienceTools()...)
	// Node identity and the signed revocation artifact.
	out = append(out, s.mcpNodeTools()...)
	// Tenant registry (the isolation boundary).
	out = append(out, s.mcpTenantTools()...)
	// Fleet coordination leases.
	out = append(out, s.mcpLeaseTools()...)
	// MCP ecosystem security: audit any MCP server's catalog.
	out = append(out, s.mcpAuditTool())
	return out
}

// mcpHostToolSpec is a server-level (host) tool exposed over MCP. taskContext
// injects a required task_id so the tool's provenance checks and the guard see
// the task the call belongs to.
type mcpHostToolSpec struct {
	name        string
	taskContext bool
}

var mcpHostToolSpecs = []mcpHostToolSpec{
	{name: "get_finding_traffic", taskContext: true},
	{name: "bind_finding_traffic", taskContext: true},
	{name: "update_finding_report"},
	{name: "list_task_findings"},
	{name: "get_task_node_detail"},
}

// mcpHostTool adapts one host tool. With taskContext it injects task_id, strips
// it before the call and puts the task on the context (RunInfo for provenance,
// task context for the guard).
func (s *Server) mcpHostTool(spec mcpHostToolSpec, probe actool.CoreTool) mcpserver.Tool {
	schema := probe.InputSchema()
	if spec.taskContext {
		schema = withMCPTaskParam(schema, true)
	}
	return mcpserver.Tool{
		Name:        spec.name,
		Description: probe.Description(),
		InputSchema: schema,
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			if !spec.taskContext {
				return s.mcpCall(ctx, nil, probe, raw)
			}
			args, taskID, err := splitMCPTaskID(raw)
			if err != nil {
				return err.Error(), true, nil
			}
			task, ok := s.taskFor(ctx, taskID)
			if !ok {
				return fmt.Sprintf("task %d not found", taskID), true, nil
			}
			ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID})
			return s.mcpCall(ctx, task, probe, args)
		},
	}
}

// mcpSetFindingStatusTool exposes finding triage (confirmed, fixed, false
// positive, ...) so the external agent can close the retest loop.
func (s *Server) mcpSetFindingStatusTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "set_finding_status",
		Description: "Set the triage status of a standalone finding record (finding_id from list_findings / report_finding). Valid: pending, in_progress, confirmed, resolved, fixed, false_positive, ignored, duplicate, risk_accepted.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"finding_id": map[string]any{"type": "integer", "description": "Standalone finding record id."},
				"status":     map[string]any{"type": "string", "description": "New triage status."},
			},
			"required": []any{"finding_id", "status"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
				Status    string          `json:"status"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.FindingID)
			if id <= 0 {
				return "finding_id is required", true, nil
			}
			status := strings.TrimSpace(a.Status)
			if !db.ValidFindingStatus(status) {
				return "invalid status: " + status, true, nil
			}
			from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(ctx, id, status)
			if err != nil {
				return err.Error(), true, nil
			}
			if !found {
				return fmt.Sprintf("finding %d not found", id), true, nil
			}
			b, _ := json.Marshal(map[string]any{"finding_id": id, "from": from, "status": status, "notified": notified})
			return string(b), false, nil
		},
	}
}

// mcpSetNodeTrustTool lets the operator mark a node's provenance trust: verified
// after corroboration, or untrusted when content tried to steer the agent.
func (s *Server) mcpSetNodeTrustTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "set_node_trust",
		Description: "Set a graph node's provenance trust: observed (default), verified (corroborated) or untrusted (content tried to instruct the agent).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
				"node_id": map[string]any{"type": "integer", "description": "Exploration node id."},
				"trust":   map[string]any{"type": "string", "enum": []string{"observed", "verified", "untrusted"}},
				"reason":  map[string]any{"type": "string", "description": "Why the trust changes (recorded as a fact detail)."},
			},
			"required": []any{"task_id", "node_id", "trust"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				NodeID int64           `json:"node_id"`
				Trust  string          `json:"trust"`
				Reason string          `json:"reason"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			t, ok := s.taskFor(ctx, id)
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			switch a.Trust {
			case db.TrustObserved, db.TrustVerified, db.TrustUntrusted:
			default:
				return "trust must be observed, verified or untrusted", true, nil
			}
			if a.NodeID <= 0 {
				return "node_id is required", true, nil
			}
			if err := t.Store.SetNodeTrust(a.NodeID, a.Trust); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"node_id": a.NodeID, "trust": a.Trust, "reason": a.Reason})
			return string(b), false, nil
		},
	}
}

// mcpTaskActivityTool exposes a task's activity stream (including the mirrored
// OpenCode actions) so the benchmark and the agent can judge how work was done.
func (s *Server) mcpTaskActivityTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "task_activity",
		Description: "Recent activity rows of a task: worker, kind, tool, summary, is_error, timestamp (newest first).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
				"limit":   map[string]any{"type": "integer", "description": "Rows to return (default 200, max 1000)."},
			},
			"required": []any{"task_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				Limit  int             `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			t, ok := s.taskFor(ctx, id)
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			if a.Limit <= 0 {
				a.Limit = 200
			}
			if a.Limit > 1000 {
				a.Limit = 1000
			}
			rows, _, err := t.Store.ActivityList(nil, 0, a.Limit)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"count": len(rows), "activity": rows})
			return string(b), false, nil
		},
	}
}

// mcpSetAgentTrafficBindingTool exposes the traffic auto-binding toggle, so the
// external agent can enable bind_finding_traffic without the web UI.
func (s *Server) mcpSetAgentTrafficBindingTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "set_agent_traffic_binding",
		Description: "Enable or disable agent traffic auto-binding. When enabled, bind_finding_traffic can attach verified traffic evidence to a finding.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"enabled": map[string]any{"type": "boolean", "description": "true allows binding traffic to findings."},
			},
			"required": []any{"enabled"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.Unmarshal(raw, &a); err != nil || a.Enabled == nil {
				return "enabled (boolean) is required", true, nil
			}
			if err := s.m.pg.SetBool(settingAgentTrafficBinding, *a.Enabled); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"agent_traffic_binding": *a.Enabled})
			return string(b), false, nil
		},
	}
}

// mcpToolSet builds the per-call ToolSet. taskID=0 (or an unknown id) yields the
// task-less set used by the asset/company tools.
func (s *Server) mcpToolSet(ctx context.Context, taskID int64) (*agent.ToolSet, *Task) {
	var task *Task
	if taskID > 0 {
		task, _ = s.taskFor(ctx, taskID)
	}
	ts := agent.NewToolSet(nil, "opencode")
	if task != nil {
		ts = agent.NewToolSet(task.Store, "opencode")
		ts.SetTaskID(taskID)
		ts.SetCoverageEnabled(task.CoverageEnabled)
		// Same evidence store the in-app agents use: report_finding can then
		// bind verified traffic references instead of refusing them.
		ts.SetFindingRecorder(s.evidenceStore())
		if origin, _ := task.Store.OriginFactID(); origin > 0 {
			ts.SetOwnerNode(origin)
		}
	}
	if as := s.m.Assets(); as != nil {
		ts.SetAssetStore(as, as.Companies())
	}
	// Same async DNS/HTTP auto-completion the in-app workers get.
	ts.SetEnrich(s.m.Enrich())
	return ts, task
}

// mcpDomainTool adapts one ToolSet tool, injecting the task_id parameter.
func (s *Server) mcpDomainTool(spec mcpDomainToolSpec, probe actool.CoreTool) mcpserver.Tool {
	return mcpserver.Tool{
		Name:        spec.name,
		Description: probe.Description(),
		InputSchema: withMCPTaskParam(probe.InputSchema(), spec.taskRequired),
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			args, taskID, err := splitMCPTaskID(raw)
			if err != nil {
				return err.Error(), true, nil
			}
			if spec.taskRequired && taskID <= 0 {
				return "task_id is required for " + spec.name + " (see list_tasks / create_task)", true, nil
			}
			if taskID > 0 {
				if _, ok := s.taskFor(ctx, taskID); !ok {
					return fmt.Sprintf("task %d not found (use list_tasks or create_task)", taskID), true, nil
				}
			}
			ts, task := s.mcpToolSet(ctx, taskID)
			var tool actool.CoreTool
			for _, cand := range ts.MCPDomainTools() {
				if cand.Name() == spec.name {
					tool = cand
					break
				}
			}
			if tool == nil {
				return "tool " + spec.name + " is not available", true, nil
			}
			return s.mcpCall(ctx, task, tool, args)
		},
	}
}

// mcpPlainTool adapts a host tool (traffic lookup) with no task parameter.
func (s *Server) mcpPlainTool(t actool.CoreTool) mcpserver.Tool {
	return mcpserver.Tool{
		Name:        t.Name(),
		Description: t.Description(),
		InputSchema: t.InputSchema(),
		Call: func(ctx context.Context, args json.RawMessage) (string, bool, error) {
			return s.mcpCall(ctx, nil, t, args)
		},
	}
}

// mcpCall runs one tool call through the task guard (when there is a task) and
// flattens the result into MCP text content.
func (s *Server) mcpCall(ctx context.Context, task *Task, tool actool.CoreTool, args json.RawMessage) (string, bool, error) {
	name := tool.Name()
	guarded := task != nil && task.Guard != nil && mcpGuardEnabled()
	if guarded {
		gctx := intercept.WithTaskContext(ctx, task.ID, "opencode", func(db.Activity) {})
		gctx, cancel := context.WithTimeout(gctx, mcpGuardTimeout())
		// PreToolUse reports whether the call is BLOCKED (true = stop), not
		// whether it is allowed.
		blocked, reason, modified := task.Guard.Hooks().PreToolUse(gctx, name, args)
		cancel()
		if blocked {
			if strings.TrimSpace(reason) == "" {
				reason = "blocked by the ARTEX guard"
			}
			return reason, true, nil
		}
		if len(modified) > 0 {
			args = modified
		}
	}
	res, err := tool.Call(ctx, args, nil)
	text, isErr := mcpResultText(res)
	if err != nil {
		return err.Error(), true, nil
	}
	if guarded {
		task.Guard.Hooks().PostToolUse(ctx, name, args, []byte(text), isErr)
	}
	return text, isErr, nil
}

// mcpResultText concatenates the text blocks of a tool result.
func mcpResultText(res actool.Result) (string, bool) {
	var b strings.Builder
	for _, block := range res.Content {
		if block.Text != "" {
			b.WriteString(block.Text)
		}
	}
	return b.String(), res.IsError
}

// mcpGuardEnabled: the guard is on by default; ARTEX_MCP_GUARD=off/0/false
// disables it for troubleshooting.
func mcpGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_MCP_GUARD"))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// mcpGuardTimeout bounds one guard evaluation, including a human approval wait.
func mcpGuardTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_MCP_GUARD_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return 5 * time.Minute
}

// withMCPTaskParam returns a copy of schema with the task_id property added.
// required appends it to the schema's required list.
func withMCPTaskParam(schema map[string]any, required bool) map[string]any {
	out := map[string]any{}
	for k, v := range schema {
		out[k] = v
	}
	props := map[string]any{}
	if src, ok := schema["properties"].(map[string]any); ok {
		for k, v := range src {
			props[k] = v
		}
	}
	props["task_id"] = map[string]any{
		"type":        "integer",
		"description": "ARTEX task id that scopes this call (from list_tasks or create_task).",
	}
	out["properties"] = props
	if required {
		req := []any{}
		switch src := schema["required"].(type) {
		case []any:
			req = append(req, src...)
		case []string:
			for _, v := range src {
				req = append(req, v)
			}
		}
		out["required"] = append(req, "task_id")
	}
	return out
}

// splitMCPTaskID removes task_id from the arguments and returns it parsed.
func splitMCPTaskID(raw json.RawMessage) (json.RawMessage, int64, error) {
	if len(raw) == 0 {
		return json.RawMessage(`{}`), 0, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, 0, fmt.Errorf("arguments must be a JSON object: %w", err)
	}
	id := parseMCPID(m["task_id"])
	delete(m, "task_id")
	clean, err := json.Marshal(m)
	if err != nil {
		return nil, 0, err
	}
	return clean, id, nil
}

// parseMCPID accepts a JSON number or a numeric string.
func parseMCPID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

// --- task management tools ---

func (s *Server) mcpListTasksTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "list_tasks",
		Description: "List ARTEX tasks (id, name, description, goal, status, created_at). Task ids scope every task tool.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			type row struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				Description string `json:"description"`
				Goal        string `json:"goal"`
				Status      string `json:"status"`
				CreatedAt   int64  `json:"created_at"`
			}
			tasks := s.m.List()
			tenant := tenantOf(ctx)
			out := make([]row, 0, len(tasks))
			for _, t := range tasks {
				if t.TenantID != tenant {
					continue // another tenant's engagement
				}
				out = append(out, row{ID: t.ID, Name: t.Name, Description: t.Description, Goal: t.Goal,
					Status: s.resolvedTaskStatus(t), CreatedAt: t.CreatedAt})
			}
			b, _ := json.Marshal(map[string]any{"count": len(out), "tasks": out})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpCreateTaskTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "create_task",
		Description: "Create an ARTEX task without starting ARTEX's own LLM engine. The task owns an exploration graph and can be driven entirely by you. The description/goal target is seeded into the asset graph.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"description":      map[string]any{"type": "string", "description": "Short task description, e.g. 'Pentest example.com'."},
				"goal":             map[string]any{"type": "string", "description": "What a successful engagement delivers, e.g. 'Find and prove exploitable vulnerabilities on example.com'."},
				"name":             map[string]any{"type": "string", "description": "Optional display name."},
				"coverage_enabled": map[string]any{"type": "boolean", "description": "Track asset coverage (default true)."},
			},
			"required": []any{"description", "goal"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Description     string `json:"description"`
				Goal            string `json:"goal"`
				Name            string `json:"name"`
				CoverageEnabled *bool  `json:"coverage_enabled"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			if strings.TrimSpace(a.Description) == "" {
				return "description is required", true, nil
			}
			if strings.TrimSpace(a.Goal) == "" {
				return "goal is required", true, nil
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				Name: a.Name, CoverageEnabled: a.CoverageEnabled, TenantID: tenantOf(ctx),
			})
			if err != nil {
				return "create task: " + err.Error(), true, nil
			}
			// Seed the target asset, but deliberately do NOT launch the engine:
			// in this mode the external agent does the reasoning. The task is
			// persisted as paused so a server restart cannot start ARTEX's
			// planner/workers on a task that belongs to OpenCode.
			s.seed(t, a.Description+" "+a.Goal)
			if err := s.m.SetTaskPaused(t.ID, true); err != nil {
				return "task created but could not pause the ARTEX engine: " + err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{
				"id": t.ID, "name": t.Name, "description": t.Description, "goal": t.Goal,
				"status": s.resolvedTaskStatus(t), "engine_paused": true,
				"coverage_enabled": t.CoverageEnabled,
			})
			return string(b), false, nil
		},
	}
}

// mcpSetTrafficCaptureTool toggles the recording proxy's capture flag from the
// external agent, so the traffic evidence path is usable without the web UI.
func (s *Server) mcpSetTrafficCaptureTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "set_traffic_capture",
		Description: "Enable or disable ARTEX's traffic recording. While enabled, HTTP traffic through the ARTEX proxy is stored as evidence and can be queried with traffic_search / traffic_get / traffic_blob.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"enabled": map[string]any{"type": "boolean", "description": "true records traffic, false stops recording."},
			},
			"required": []any{"enabled"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.Unmarshal(raw, &a); err != nil || a.Enabled == nil {
				return "enabled (boolean) is required", true, nil
			}
			if s.m.Traffic() == nil {
				return "traffic proxy is disabled (start artex with -proxy)", true, nil
			}
			if err := s.m.SetTrafficEnabled(*a.Enabled); err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"traffic_capture": s.m.TrafficEnabled()})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpGetTaskTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "get_task",
		Description: "Get one ARTEX task's full record.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."}},
			"required":   []any{"task_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseMCPID(a.TaskID)
			t, ok := s.taskFor(ctx, id)
			if !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			b, _ := json.Marshal(taskDTO(t, s.resolvedTaskStatus(t)))
			return string(b), false, nil
		},
	}
}
