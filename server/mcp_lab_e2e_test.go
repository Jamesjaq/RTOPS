package server

// End-to-end lab test for the OpenCode-driven mode: a deliberately vulnerable
// in-process target is tested over HTTP, and the whole engagement is recorded
// through the /mcp endpoint (task, assets, scope, goals, facts, findings, goal
// closure, traffic evidence) on a real PostgreSQL instance.
//
// Skips when no database is configured, like the rest of the server suite.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newLabTarget serves two deliberately vulnerable endpoints:
//   - /search?q= reflects the parameter unescaped (XSS)
//   - /user?id= concatenates the parameter into a "query" (SQLi shape)
//
// It is harmless by construction: the "query" is a string comparison, nothing
// is executed.
func newLabTarget(t *testing.T) *httptest.Server {
	t.Helper()
	users := map[string]string{"1": "alice", "2": "bob", "3": "root"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			// Reflected XSS: unescaped echo.
			fmt.Fprintf(w, "<h1>Results for %s</h1>", r.URL.Query().Get("q"))
		case "/user":
			id := r.URL.Query().Get("id")
			if strings.Contains(id, "OR") {
				// The concatenated "query" matches every row.
				fmt.Fprint(w, "alice bob root")
				return
			}
			fmt.Fprint(w, users[id])
		default:
			fmt.Fprint(w, "<h1>lab target</h1>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMCPLabEndToEnd(t *testing.T) {
	// The recording proxy needs a free, concrete port (ProxyAddr reports the
	// configured address, so :0 would not be dialable).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no free port for the recording proxy: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	m, err := NewManager(t.TempDir(), proxyAddr)
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping lab e2e", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping lab e2e")
	}
	lab := newLabTarget(t)
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()

	var nextID int
	rpc := func(method string, params any) map[string]any {
		t.Helper()
		nextID++
		body := map[string]any{"jsonrpc": "2.0", "id": nextID, "method": method}
		if params != nil {
			body["params"] = params
		}
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(b)))
		req.RemoteAddr = "127.0.0.1:4242"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d body %s", method, rec.Code, rec.Body.String())
		}
		var resp struct {
			Result map[string]any `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: decode %q: %v", method, rec.Body.String(), err)
		}
		if resp.Error != nil {
			t.Fatalf("%s: rpc error %d %s", method, resp.Error.Code, resp.Error.Message)
		}
		return resp.Result
	}
	callTool := func(name string, args map[string]any) (string, bool) {
		t.Helper()
		res := rpc("tools/call", map[string]any{"name": name, "arguments": args})
		content, _ := res["content"].([]any)
		var text string
		if len(content) > 0 {
			if block, ok := content[0].(map[string]any); ok {
				text, _ = block["text"].(string)
			}
		}
		isErr, _ := res["isError"].(bool)
		return text, isErr
	}
	mustTool := func(name string, args map[string]any) string {
		t.Helper()
		text, isErr := callTool(name, args)
		if isErr {
			t.Fatalf("%s failed: %s", name, text)
		}
		return text
	}

	rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}})

	// 1. The engagement exists as an ARTEX task that belongs to the external
	// agent: the ARTEX engine must not be started on it.
	created := mustTool("create_task", map[string]any{
		"description": "Lab e2e against " + lab.URL,
		"goal":        "Confirm XSS and SQLi on the lab target and prove the goals",
		"name":        "mcp-lab-e2e",
	})
	var task struct {
		ID           string `json:"id"`
		EnginePaused bool   `json:"engine_paused"`
	}
	if err := json.Unmarshal([]byte(created), &task); err != nil || task.ID == "" {
		t.Fatalf("create_task = %q (%v)", created, err)
	}
	if !task.EnginePaused || s.engine.Started(task.ID) {
		t.Fatalf("external task %s must be paused with no engine: %s", task.ID, created)
	}

	// 2. The discovered surface is registered. Inserting a service at an
	// IP-literal host must auto-scope the task, so the scoped query finds it.
	assets := mustTool("insert_assets", map[string]any{
		"task_id": task.ID,
		"assets": []any{
			map[string]any{"type": "service", "url": lab.URL, "status_code": 200, "page_title": "lab target"},
			map[string]any{"type": "endpoint", "url": lab.URL + "/search", "method": "GET"},
			map[string]any{"type": "endpoint", "url": lab.URL + "/user", "method": "GET"},
		},
	})
	if strings.Contains(assets, `"errors":[`) {
		t.Fatalf("insert_assets reported errors: %s", assets)
	}
	listed := mustTool("list_assets", map[string]any{"task_id": task.ID, "dsl": "127.0.0.1", "limit": 20})
	var assetPage struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal([]byte(listed), &assetPage)
	if assetPage.Count < 3 {
		t.Fatalf("task-scoped list_assets = %d assets, want >= 3 (auto-scope regression): %s", assetPage.Count, listed)
	}

	// 3. Objectives.
	mustTool("set_goals", map[string]any{
		"task_id": task.ID,
		"goals": []any{
			map[string]any{"text": "Confirm reflected XSS on /search", "vulnclass": "XSS"},
			map[string]any{"text": "Confirm SQL injection on /user", "vulnclass": "SQLi"},
		},
	})
	rawGoals := mustTool("list_goals", map[string]any{"task_id": task.ID})

	// 4. Actually test the target.
	xssResp, err := http.Get(lab.URL + "/search?q=<script>alert(1)</script>")
	if err != nil {
		t.Fatal(err)
	}
	xssBody, _ := io.ReadAll(xssResp.Body)
	xssResp.Body.Close()
	if !strings.Contains(string(xssBody), "<script>alert(1)</script>") {
		t.Fatalf("lab target did not reflect the payload: %s", xssBody)
	}
	sqliResp, err := http.Get(lab.URL + "/user?id=1%20OR%201=1")
	if err != nil {
		t.Fatal(err)
	}
	sqliBody, _ := io.ReadAll(sqliResp.Body)
	sqliResp.Body.Close()
	if !strings.Contains(string(sqliBody), "alice bob root") {
		t.Fatalf("lab target did not exhibit the injection: %s", sqliBody)
	}

	// 5. Record the conclusions and findings.
	mustTool("record_fact", map[string]any{
		"task_id":    task.ID,
		"summary":    "Lab target exposes /search and /user",
		"detail":     "Two GET endpoints; /search reflects input, /user concatenates id",
		"evidence":   "curl " + lab.URL + "/",
		"confidence": "observed",
	})
	findingIDs := map[string]int64{}
	for _, f := range []struct {
		class, name, summary, evidence string
	}{
		{"XSS", "Reflected XSS in /search", "q is reflected unescaped", "GET /search?q=<script>alert(1)</script> -> " + string(xssBody)},
		{"SQLi", "SQL injection in /user", "id is concatenated into a query", "GET /user?id=1 OR 1=1 -> " + string(sqliBody)},
	} {
		out := mustTool("report_finding", map[string]any{
			"task_id": task.ID, "vulnclass": f.class, "name": f.name,
			"severity": "high", "summary": f.summary, "evidence": f.evidence,
		})
		var recorded struct {
			NodeID int64 `json:"finding_node_id"`
		}
		if i := strings.IndexByte(out, '\n'); i >= 0 {
			_ = json.Unmarshal([]byte(out[i+1:]), &recorded)
		}
		if recorded.NodeID == 0 {
			t.Fatalf("report_finding %s returned no node id: %s", f.class, out)
		}
		findingIDs[f.class] = recorded.NodeID
	}

	// 6. Close the goals with the findings as evidence, then read the state back.
	var goalPage struct {
		Count int `json:"count"`
		Goals []struct {
			ID      int64  `json:"id"`
			State   string `json:"state"`
			Payload struct {
				VulnClass string `json:"vulnclass"`
			} `json:"payload"`
		} `json:"goals"`
	}
	if err := json.Unmarshal([]byte(rawGoals), &goalPage); err != nil {
		t.Fatalf("list_goals %q: %v", rawGoals, err)
	}
	if goalPage.Count != 2 || len(goalPage.Goals) != 2 {
		t.Fatalf("goals = %+v, want 2", goalPage)
	}
	for _, g := range goalPage.Goals {
		ev := findingIDs[g.Payload.VulnClass]
		mustTool("prove_goal", map[string]any{
			"task_id": task.ID, "goal_id": g.ID, "evidence_id": ev,
			"reason": "confirmed " + g.Payload.VulnClass,
		})
	}
	var overview struct {
		FindingsTotal int `json:"findings_total"`
		Facts         int `json:"facts"`
		Goals         []struct {
			State string `json:"state"`
		} `json:"goals"`
	}
	_ = json.Unmarshal([]byte(mustTool("graph_overview", map[string]any{"task_id": task.ID})), &overview)
	if overview.FindingsTotal != 2 || overview.Facts < 1 {
		t.Fatalf("overview findings=%d facts=%d, want 2 and >=1", overview.FindingsTotal, overview.Facts)
	}
	for _, g := range overview.Goals {
		if g.State != "met" {
			t.Fatalf("goal not met after prove_goal: %+v", overview.Goals)
		}
	}

	// 7. Traffic evidence: capture on, one request through the recording proxy,
	// then look it up through the same MCP catalog.
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatalf("enable traffic: %v", err)
	}
	t.Cleanup(func() { _ = s.m.SetTrafficEnabled(false) })
	proxyURL, err := url.Parse(s.m.ProxyAddr())
	if err != nil {
		t.Fatalf("proxy addr %q: %v", s.m.ProxyAddr(), err)
	}
	proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	proxied, err := proxyClient.Get(lab.URL + "/search?q=e2e-traffic-marker")
	if err != nil {
		t.Fatalf("request through the recording proxy: %v", err)
	}
	proxied.Body.Close()
	host := strings.TrimPrefix(lab.URL, "http://")
	found := mustTool("traffic_search", map[string]any{"host": host, "contains": "e2e-traffic-marker", "limit": 5})
	if !strings.Contains(found, "e2e-traffic-marker") {
		t.Fatalf("traffic_search did not find the captured request: %s", found)
	}
}
