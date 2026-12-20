// Package mcpserver is a small Model Context Protocol server over the
// "Streamable HTTP" transport. It is the counterpart of mcphttp (the client):
// JSON-RPC 2.0 over HTTP POST, answering either as application/json (what this
// server does) or as a text/event-stream.
//
// It deliberately implements only what an MCP client needs to drive a tool
// catalog: initialize, ping, tools/list, tools/call, and empty prompts/resources
// lists. There is no server-initiated stream (GET answers 405) and no session
// management (no Mcp-Session-Id), which the spec permits.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
)

// maxRequestBody bounds one JSON-RPC message. Tool arguments (large asset
// payloads, evidence text) are the biggest thing a client sends, so this is
// generous but still finite.
const maxRequestBody = 32 << 20

// Tool is one callable MCP tool. Call returns the text content of the result;
// isError marks a tool-level failure (reported to the model, not a protocol
// error).
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Call        func(ctx context.Context, args json.RawMessage) (text string, isError bool, err error)
}

// Server is an MCP tool server. Tools is read per request so a catalog can
// depend on live state (for example, traffic tools that only exist while
// capture is enabled).
type Server struct {
	Name         string
	Version      string
	Instructions string
	Tools        func(ctx context.Context) []Tool
}

// protocolVersion is the MCP revision this server answers with. We speak the
// classic initialize handshake; newer clients fall back to it by design.
const protocolVersion = "2025-06-18"

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// JSON-RPC error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// ServeHTTP implements the Streamable HTTP transport.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r)
	case http.MethodDelete:
		// Session termination: this server is stateless, so there is nothing
		// to tear down; a 200 tells the client the session is over.
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		// No server-initiated SSE stream. The spec allows answering 405.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "this MCP server does not offer a server-initiated stream", http.StatusMethodNotAllowed)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		writeRPCError(w, nil, codeParseError, "read request: "+err.Error())
		return
	}
	if len(body) > maxRequestBody {
		writeRPCError(w, nil, codeInvalidRequest, "request body too large")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeRPCError(w, nil, codeInvalidRequest, "empty request body")
		return
	}

	// A JSON-RPC batch is an array of requests. MCP 2025-06-18 removed
	// batching, but accepting it costs little and keeps older clients working.
	if trimmed[0] == '[' {
		var reqs []request
		if err := json.Unmarshal(trimmed, &reqs); err != nil {
			writeRPCError(w, nil, codeParseError, err.Error())
			return
		}
		out := make([]response, 0, len(reqs))
		for _, req := range reqs {
			if resp, ok := s.dispatch(r.Context(), req); ok {
				out = append(out, resp)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, out)
		return
	}

	var req request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeRPCError(w, nil, codeParseError, err.Error())
		return
	}
	resp, ok := s.dispatch(r.Context(), req)
	if !ok {
		// Notification: no response by definition.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, resp)
}

// dispatch handles one message. ok=false means it was a notification and no
// response must be written.
func (s *Server) dispatch(ctx context.Context, req request) (response, bool) {
	notification := len(req.ID) == 0
	switch req.Method {
	case "initialize":
		info := map[string]any{"name": s.Name, "version": s.Version}
		if info["name"] == "" {
			info["name"] = "artex"
		}
		if info["version"] == "" {
			info["version"] = "dev"
		}
		res := map[string]any{
			"protocolVersion": negotiateVersion(req.Params),
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      info,
		}
		if s.Instructions != "" {
			res["instructions"] = s.Instructions
		}
		return result(req.ID, res), true
	case "notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed":
		return response{}, false
	case "ping":
		return result(req.ID, map[string]any{}), true
	case "tools/list":
		return result(req.ID, map[string]any{"tools": s.toolDefs(ctx)}), true
	case "tools/call":
		return s.callTool(ctx, req), true
	case "prompts/list":
		return result(req.ID, map[string]any{"prompts": []any{}}), true
	case "resources/list":
		return result(req.ID, map[string]any{"resources": []any{}}), true
	case "resources/templates/list":
		return result(req.ID, map[string]any{"resourceTemplates": []any{}}), true
	case "logging/setLevel":
		return result(req.ID, map[string]any{}), true
	default:
		if notification {
			return response{}, false
		}
		// Includes "server/discover": answering method-not-found is what makes
		// a newer client fall back to the classic initialize handshake.
		return rpcErr(req.ID, codeMethodNotFound, "method not found: "+req.Method), true
	}
}

// negotiateVersion echoes a requested legacy MCP revision when it is one this
// server's feature set is compatible with, so a client is not downgraded
// unnecessarily. Unknown or newer versions get the server's own revision.
func negotiateVersion(params json.RawMessage) string {
	known := map[string]bool{
		"2024-11-05": true,
		"2025-03-26": true,
		"2025-06-18": true,
		"2025-11-25": true,
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) == nil && known[p.ProtocolVersion] {
		return p.ProtocolVersion
	}
	return protocolVersion
}

func (s *Server) tools(ctx context.Context) []Tool {
	if s.Tools == nil {
		return nil
	}
	return s.Tools(ctx)
}

func (s *Server) toolDefs(ctx context.Context) []map[string]any {
	tools := s.tools(ctx)
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		out = append(out, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": schema,
		})
	}
	return out
}

func (s *Server) callTool(ctx context.Context, req request) response {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcErr(req.ID, codeInvalidParams, "invalid tools/call params: "+err.Error())
		}
	}
	if p.Name == "" {
		return rpcErr(req.ID, codeInvalidParams, "tools/call requires a tool name")
	}
	args := p.Arguments
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	for _, t := range s.tools(ctx) {
		if t.Name != p.Name {
			continue
		}
		text, isError, err := invoke(ctx, t, args)
		if err != nil {
			return result(req.ID, toolResult(err.Error(), true))
		}
		return result(req.ID, toolResult(text, isError))
	}
	return rpcErr(req.ID, codeInvalidParams, "unknown tool: "+p.Name)
}

// invoke runs a tool with panic isolation: tool handlers are user-facing code
// paths and one bad call must not take down the whole ARTEX process.
func invoke(ctx context.Context, t Tool, args json.RawMessage) (text string, isError bool, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[mcp] tool %s panicked: %v", t.Name, rec)
			text, isError, err = fmt.Sprintf("tool %s panicked: %v", t.Name, rec), true, nil
		}
	}()
	if t.Call == nil {
		return "tool has no handler", true, nil
	}
	return t.Call(ctx, args)
}

func toolResult(text string, isError bool) map[string]any {
	content := []map[string]any{{"type": "text", "text": text}}
	out := map[string]any{"content": content}
	if isError {
		out["isError"] = true
	}
	return out
}

func result(id json.RawMessage, v any) response {
	return response{JSONRPC: "2.0", ID: id, Result: v}
}

func rpcErr(id json.RawMessage, code int, msg string) response {
	return response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, rpcErr(id, code, msg))
}
