package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExtractTargets(t *testing.T) {
	cases := []struct {
		text string
		want []string
		not  []string
	}{
		{"curl http://127.0.0.1:8899/x", []string{"127.0.0.1"}, nil},
		{"nmap -sV 10.0.0.5", []string{"10.0.0.5"}, nil},
		{"cat app.py notes.md", nil, []string{"app.py", "notes.md"}},
		{"curl https://api.example.com/v1", []string{"api.example.com"}, nil},
		{"wget example.org/path", []string{"example.org"}, nil},
		{"ls -la", nil, nil},
		// Shell expressions are not literal targets.
		{"curl https://$h/ && curl http://${TARGET}/", nil, []string{"$h", "${target}"}},
	}
	for _, tc := range cases {
		got := extractTargets(tc.text)
		for _, want := range tc.want {
			found := false
			for _, host := range got {
				if host == want {
					found = true
				}
			}
			if !found {
				t.Errorf("%q: missing %q in %v", tc.text, want, got)
			}
		}
		for _, avoid := range tc.not {
			for _, host := range got {
				if host == avoid {
					t.Errorf("%q: unexpected %q in %v", tc.text, avoid, got)
				}
			}
		}
	}
}

func TestScopeAllows(t *testing.T) {
	entries := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "subdomain", Domain: "api.other.com"},
		{Kind: "ip", Net: "10.0.0.0/24"},
		{Kind: "cidr", Net: "2001:db8::/32"},
	}
	for _, host := range []string{"example.com", "a.example.com", "api.other.com", "10.0.0.7", "2001:db8::5"} {
		if !scopeAllows(entries, host) {
			t.Errorf("%s should be in scope", host)
		}
	}
	for _, host := range []string{"evil.com", "example.com.evil.com", "api2.other.com", "10.0.1.7", "198.51.100.1"} {
		if scopeAllows(entries, host) {
			t.Errorf("%s should be out of scope", host)
		}
	}
}

// TestProxySpecsAreNotTargets: the recording proxy's own address must not count
// as an out-of-scope target.
func TestProxySpecsAreNotTargets(t *testing.T) {
	in := json.RawMessage(`{"command":"curl -k -x http://127.0.0.1:8788 https://portal.mksu.ac.ke/ && HTTPS_PROXY=http://127.0.0.1:8788 curl https://lms.mksu.ac.ke/","url":"https://portal.mksu.ac.ke/"}`)
	text := scopeText("Bash", in)
	for _, host := range extractTargets(text) {
		if host == "127.0.0.1" {
			t.Fatalf("proxy address counted as a target: %v", extractTargets(text))
		}
	}
	if got := outOfScopeTargets([]db.TaskScope{{Kind: "subdomain", Domain: "portal.mksu.ac.ke"}}, text); len(got) != 1 || got[0] != "lms.mksu.ac.ke" {
		t.Fatalf("out of scope = %v, want [lms.mksu.ac.ke]", got)
	}
}

func TestOutOfScopeTargets(t *testing.T) {
	entries := []db.TaskScope{{Kind: "ip", Net: "127.0.0.1/32"}}
	got := outOfScopeTargets(entries, "curl http://10.0.0.5/ && curl http://127.0.0.1:8899/")
	if len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("out of scope = %v, want [10.0.0.5]", got)
	}
	if got := outOfScopeTargets(nil, "curl http://10.0.0.5/"); got != nil {
		t.Fatalf("an undeclared scope must not be enforced, got %v", got)
	}
}

// TestGuardCheckScopeEnforcement drives the endpoint: an out-of-scope host is
// denied even with the risk engine disabled.
func TestGuardCheckScopeEnforcement(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping scope endpoint test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping scope endpoint test")
	}
	t.Setenv("ARTEX_MCP_GUARD", "off")
	td := t.TempDir()
	s := New(t.Context(), m, td, td, td)
	task, err := m.CreateTask("scope endpoint test", "stay in scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.Assets().AddAgentScope(taskNum, "ip", "127.0.0.1", "lab target", "manual"); err != nil {
		t.Fatal(err)
	}
	check := func(command string) guardCheckResp {
		t.Helper()
		body := fmt.Sprintf(`{"task_id":%q,"tool":"Bash","input":{"command":%q}}`, task.ID, command)
		req := httptest.NewRequest(http.MethodPost, "/guard/check", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out guardCheckResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return out
	}
	if got := check("curl http://10.0.0.5/admin"); got.Decision != "deny" || !strings.Contains(got.Reason, "outside the task scope") {
		t.Fatalf("out-of-scope target = %+v", got)
	}
	if got := check("curl http://127.0.0.1:8899/"); got.Decision != "allow" {
		t.Fatalf("in-scope target = %+v", got)
	}
}
