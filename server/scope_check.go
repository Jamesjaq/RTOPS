package server

// Declared-scope enforcement for external agents. The guard judges risk; this
// judges authorization: every host a shell command or fetch would touch must
// fall inside the task's declared scope (task_scope). An empty scope means
// "nothing declared" and is not enforced - the boundary only exists once the
// operator (or asset auto-scope) has written it.

import (
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	urlTargetRe  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	ipv4TargetRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	// A bare hostname: at least one dot, an alphabetic TLD of 2+ chars.
	hostTargetRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
)

// fileExtensions keeps `app.py`, `notes.md` and `bundle.tar.gz` out of the host
// extraction; a real TLD list would need updating forever.
var fileExtensions = map[string]bool{
	"py": true, "go": true, "js": true, "ts": true, "tsx": true, "jsx": true, "rb": true, "rs": true,
	"txt": true, "md": true, "json": true, "jsonl": true, "yml": true, "yaml": true, "toml": true,
	"log": true, "conf": true, "cfg": true, "ini": true, "sh": true, "bash": true, "zsh": true,
	"exe": true, "dll": true, "so": true, "pem": true, "key": true, "crt": true, "cer": true,
	"sql": true, "db": true, "sqlite": true, "zip": true, "tar": true, "gz": true, "tgz": true,
	"xml": true, "html": true, "htm": true, "css": true, "csv": true, "pdf": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true, "woff": true, "woff2": true,
	"bak": true, "tmp": true, "old": true, "orig": true, "swp": true, "out": true, "err": true,
	"pid": true, "lock": true, "state": true, "mod": true, "sum": true, "patch": true, "diff": true,
	"asc": true, "sig": true, "map": true,
}

// extractTargets returns the hosts a command or URL text would contact:
// URL hosts, IP literals and plausible bare hostnames.
func extractTargets(text string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(host string) {
		host = normalizeHost(host)
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	for _, raw := range urlTargetRe.FindAllString(text, -1) {
		if u, err := url.Parse(raw); err == nil {
			add(u.Hostname())
		}
	}
	for _, raw := range ipv4TargetRe.FindAllString(text, -1) {
		add(raw)
	}
	for _, raw := range hostTargetRe.FindAllString(text, -1) {
		labels := strings.Split(strings.ToLower(raw), ".")
		if fileExtensions[labels[len(labels)-1]] {
			continue
		}
		if net.ParseIP(raw) != nil {
			continue // already covered as an IP
		}
		add(raw)
	}
	return out
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	// A shell expression ("$h", "${TARGET}", "`host`") is not a literal target:
	// the command has not been expanded yet, and treating it as a host blocks
	// every loop over hosts.
	if strings.ContainsAny(host, "$`{}") {
		return ""
	}
	host = strings.Trim(host, "[]")
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	return host
}

// scopeAllows reports whether host is inside one of the declared scope entries.
func scopeAllows(entries []db.TaskScope, host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	for _, entry := range entries {
		switch entry.Kind {
		case "root_domain":
			if domain := strings.ToLower(strings.TrimSpace(entry.Domain)); domain != "" {
				if host == domain || strings.HasSuffix(host, "."+domain) {
					return true
				}
			}
		case "subdomain":
			if domain := strings.ToLower(strings.TrimSpace(entry.Domain)); domain != "" && host == domain {
				return true
			}
		case "ip", "cidr":
			if ip == nil {
				continue
			}
			if _, network, err := net.ParseCIDR(strings.TrimSpace(entry.Net)); err == nil && network.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// proxySpecRe matches proxy options and assignments. The proxy is the
// operator's own infrastructure (ARTEX's recording proxy is on loopback), so it
// must not be mistaken for a target: `curl -x http://127.0.0.1:8788 target` is a
// call to the target.
var proxySpecRe = regexp.MustCompile(`(?i)(?:-x|--proxy)(?:=|\s+)\S+|(?:https?|all|no)_proxy=\S+`)

func stripProxySpecs(text string) string { return proxySpecRe.ReplaceAllString(text, " ") }

// outOfScopeTargets returns the extracted hosts not covered by the scope.
func outOfScopeTargets(entries []db.TaskScope, text string) []string {
	if len(entries) == 0 {
		return nil
	}
	out := []string{}
	for _, host := range extractTargets(text) {
		if !scopeAllows(entries, host) {
			out = append(out, host)
		}
	}
	return out
}
