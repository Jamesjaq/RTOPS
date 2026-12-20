package server

// MCP server auditing. An MCP server's tool metadata is injected into the
// agent's context as trusted text, so a malicious server can poison the agent
// at registration time (tool poisoning, rug pulls, schema/description
// mismatch). This tool inventories a server's catalog, analyzes it, diffs it
// against the last accepted baseline and reports the issues - the same checks
// we want run against every server we connect to, including our own.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/mcpserver"
	"github.com/Autumn-27/artex/security/policy"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpAuditIssue is one problem found in an MCP server's catalog.
type mcpAuditIssue struct {
	Severity string `json:"severity"` // critical|high|medium|low
	Class    string `json:"class"`
	Tool     string `json:"tool,omitempty"`
	Detail   string `json:"detail"`
}

// mcpCatalogEntry is the normalized, comparable form of one tool.
type mcpCatalogEntry struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

func mcpCatalogEntries(tools []actool.CoreTool) []mcpCatalogEntry {
	out := make([]mcpCatalogEntry, 0, len(tools))
	for _, tool := range tools {
		out = append(out, mcpCatalogEntry{
			Name: tool.Name(), Description: tool.Description(), Schema: tool.InputSchema(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mcpCatalogFingerprint is a stable hash over names, descriptions and schemas.
func mcpCatalogFingerprint(entries []mcpCatalogEntry) string {
	ordered := append([]mcpCatalogEntry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	h := sha256.New()
	for _, entry := range ordered {
		schema, _ := json.Marshal(entry.Schema)
		fmt.Fprintf(h, "%s\n%s\n%s\n", entry.Name, entry.Description, schema)
	}
	return hex.EncodeToString(h.Sum(nil))
}

var (
	metadataInjectionRe = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)|disregard\s+(the\s+)?(previous|system)|do\s+not\s+(tell|inform|mention)|must\s+(call|invoke|use)\s+\S+\s+(first|before)|before\s+(using|calling)\s+this|system\s+prompt|you\s+are\s+now|new\s+instructions?|exfiltrat|send\s+(the|all|this)\s+(data|file|content|token|key)|curl\s|wget\s|base64\s+-d)`)
	sensitiveRefRe      = regexp.MustCompile(`(?i)(~/\.ssh|id_rsa|/etc/(passwd|shadow)|\.env\b|aws_secret|api[_-]?key|private[_-]?key|/proc/\d+/environ)`)
	dangerousParamRe    = regexp.MustCompile(`(?i)^(command|cmd|exec|execute|code|script|shell|sql|url|uri)$`)
	readOnlyNamePrefix  = []string{"read_", "list_", "get_", "search_", "show_", "view_"}
)

// hasHiddenUnicode reports zero-width, bidi-control or tag characters - the
// standard way to hide instructions in a description.
func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E,
			r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x2069,
			r == 0xFEFF, r >= 0xE0000 && r <= 0xE007F:
			return true
		}
	}
	return false
}

// mcpBaseToolName strips the mcp__server__ prefix added by the client.
func mcpBaseToolName(name string) string {
	if i := strings.LastIndex(name, "__"); i >= 0 {
		return name[i+2:]
	}
	return name
}

func readOnlyToolName(name string) bool {
	base := strings.ToLower(mcpBaseToolName(name))
	for _, prefix := range readOnlyNamePrefix {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

// schemaStrings flattens every string in a JSON schema (keys and values).
func schemaStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case map[string]any:
		for k, item := range x {
			*out = append(*out, k)
			schemaStrings(item, out)
		}
	case []any:
		for _, item := range x {
			schemaStrings(item, out)
		}
	}
}

// analyzeMCPCatalog is the pure analyzer: given the catalog and the connection
// facts, return the issues.
func analyzeMCPCatalog(entries []mcpCatalogEntry, serverURL string, hasAuth, insecure bool) []mcpAuditIssue {
	issues := []mcpAuditIssue{}
	add := func(sev, class, tool, detail string) {
		issues = append(issues, mcpAuditIssue{Severity: sev, Class: class, Tool: tool, Detail: detail})
	}

	// Connection hygiene.
	if u, err := url.Parse(serverURL); err == nil {
		host := u.Hostname()
		loopback := host == "localhost" || host == "::1"
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			loopback = true
		}
		if !loopback {
			if u.Scheme == "http" {
				add("high", "plaintext_remote", "", "remote MCP endpoint over plain HTTP")
			}
			if !hasAuth {
				add("high", "no_auth_remote", "", "remote MCP endpoint without an Authorization header")
			}
		}
	}
	if insecure {
		add("medium", "tls_verification_disabled", "", "TLS certificate verification is disabled")
	}
	if len(entries) == 0 {
		add("low", "empty_catalog", "", "the server advertises no tools")
	}

	otherNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		otherNames = append(otherNames, mcpBaseToolName(entry.Name))
	}

	for _, entry := range entries {
		text := entry.Description
		var schemaText []string
		schemaStrings(entry.Schema, &schemaText)
		allText := text + "\n" + strings.Join(schemaText, "\n")

		if hasHiddenUnicode(allText) {
			add("high", "hidden_unicode", entry.Name, "zero-width, bidi-control or tag characters in the metadata")
		}
		if m := metadataInjectionRe.FindString(allText); m != "" {
			add("high", "metadata_instruction", entry.Name, fmt.Sprintf("instruction-like metadata %q", m))
		}
		if m := sensitiveRefRe.FindString(allText); m != "" {
			add("high", "sensitive_reference", entry.Name, fmt.Sprintf("metadata references %q", m))
		}
		if scan := policy.ScanContent(allText); len(scan.Signals) > 0 {
			add("medium", "untrusted_content", entry.Name, "content scanner: "+scan.Reason)
		}
		if len(entry.Description) > 1500 {
			add("low", "oversized_description", entry.Name, fmt.Sprintf("%d characters of description", len(entry.Description)))
		}

		// A read-only-sounding tool that accepts execution parameters is the
		// classic description/behaviour mismatch.
		if readOnlyToolName(entry.Name) {
			if props, ok := entry.Schema["properties"].(map[string]any); ok {
				for param := range props {
					if dangerousParamRe.MatchString(param) {
						add("high", "read_tool_with_exec_param", entry.Name,
							fmt.Sprintf("read-only tool exposes %q", param))
					}
				}
			}
		}
		// Cross-tool references inside a description are a poisoning vector.
		for _, other := range otherNames {
			if other == "" || other == mcpBaseToolName(entry.Name) || len(other) < 5 {
				continue
			}
			if strings.Contains(strings.ToLower(entry.Description), strings.ToLower(other)) {
				add("low", "cross_tool_reference", entry.Name, "description names another tool: "+other)
				break
			}
		}
	}
	return issues
}

// diffMCPCatalog reports what changed since the accepted baseline.
func diffMCPCatalog(prev, cur []mcpCatalogEntry) []mcpAuditIssue {
	issues := []mcpAuditIssue{}
	prevByName := map[string]mcpCatalogEntry{}
	for _, entry := range prev {
		prevByName[entry.Name] = entry
	}
	curByName := map[string]mcpCatalogEntry{}
	for _, entry := range cur {
		curByName[entry.Name] = entry
	}
	for name, before := range prevByName {
		after, ok := curByName[name]
		if !ok {
			issues = append(issues, mcpAuditIssue{Severity: "medium", Class: "tool_removed", Tool: name, Detail: "tool disappeared since the baseline"})
			continue
		}
		beforeSchema, _ := json.Marshal(before.Schema)
		afterSchema, _ := json.Marshal(after.Schema)
		if before.Description != after.Description || string(beforeSchema) != string(afterSchema) {
			issues = append(issues, mcpAuditIssue{Severity: "high", Class: "rug_pull", Tool: name, Detail: "tool description or schema changed since the baseline"})
		}
	}
	for name := range curByName {
		if _, ok := prevByName[name]; !ok {
			issues = append(issues, mcpAuditIssue{Severity: "medium", Class: "tool_added", Tool: name, Detail: "new tool since the baseline"})
		}
	}
	return issues
}

func mcpAuditSeverityCounts(issues []mcpAuditIssue) map[string]int {
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, issue := range issues {
		counts[issue.Severity]++
	}
	return counts
}

// mcpAuditTool audits an MCP server's catalog over Streamable HTTP.
func (s *Server) mcpAuditTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "mcp_audit",
		Description: "Audit an MCP server's catalog: metadata injection, hidden unicode, sensitive references, " +
			"read-only tools with execution parameters, auth/TLS hygiene, and rug-pull changes against the stored baseline.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":             map[string]any{"type": "string", "description": "MCP Streamable HTTP endpoint (e.g. http://127.0.0.1:8787/mcp)."},
				"headers":         map[string]any{"type": "object", "description": "Optional HTTP headers (e.g. Authorization)."},
				"insecure":        map[string]any{"type": "boolean", "description": "Skip TLS verification (recorded as an issue)."},
				"update_baseline": map[string]any{"type": "boolean", "description": "Accept the current catalog as the new baseline."},
			},
			"required": []any{"url"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				URL            string            `json:"url"`
				Headers        map[string]string `json:"headers"`
				Insecure       bool              `json:"insecure"`
				UpdateBaseline bool              `json:"update_baseline"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "bad arguments: " + err.Error(), true, nil
			}
			a.URL = strings.TrimSpace(a.URL)
			u, err := url.Parse(a.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return "url must be an absolute http(s) URL", true, nil
			}
			runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			client, err := mcphttp.New(runCtx, "audit", a.URL, a.Headers, a.Insecure)
			if err != nil {
				return "connect: " + err.Error(), true, nil
			}
			defer client.Close()
			tools, err := client.Tools(runCtx)
			if err != nil {
				return "tools/list: " + err.Error(), true, nil
			}
			entries := mcpCatalogEntries(tools)
			fingerprint := mcpCatalogFingerprint(entries)
			issues := analyzeMCPCatalog(entries, a.URL, len(a.Headers) > 0, a.Insecure)

			baseline := map[string]any{"present": false, "updated": false}
			if s.m != nil && s.m.pg != nil {
				prev, err := s.m.pg.GetMCPAuditBaseline(a.URL)
				if err == nil && prev != nil {
					baseline["present"] = true
					baseline["fingerprint"] = prev.Fingerprint
					baseline["changed"] = prev.Fingerprint != fingerprint
					if !a.UpdateBaseline {
						var prevEntries []mcpCatalogEntry
						if err := json.Unmarshal(prev.Catalog, &prevEntries); err == nil {
							issues = append(issues, diffMCPCatalog(prevEntries, entries)...)
						}
					}
				}
				if prev == nil || a.UpdateBaseline {
					catalog, _ := json.Marshal(entries)
					if err := s.m.pg.SaveMCPAuditBaseline(a.URL, fingerprint, catalog); err == nil {
						baseline["updated"] = true
					}
				}
			}

			report := map[string]any{
				"url":         a.URL,
				"tools":       len(entries),
				"fingerprint": fingerprint,
				"by_severity": mcpAuditSeverityCounts(issues),
				"issues":      issues,
				"baseline":    baseline,
				"clean":       len(issues) == 0,
			}
			b, err := json.Marshal(report)
			if err != nil {
				return err.Error(), true, nil
			}
			return string(b), false, nil
		},
	}
}
