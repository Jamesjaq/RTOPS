package server

// Sliver C2 console tools for the external agent. Sliver's server and client
// are interactive consoles, so they run in the same persistent tmux sessions
// the shell tooling uses; these tools just make the C2 workflow explicit
// (named sessions, binary discovery, guarded command injection) instead of
// asking the agent to remember tmux incantations.
//
// The tools are only advertised when a Sliver binary is installed, and they
// never install or download anything themselves.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/mcpserver"
	actool "github.com/Autumn-27/norma/tool"
)

// c2Roles are the console types a session can host.
var c2Roles = map[string]string{
	"server": "sliver-server",
	"client": "sliver-client",
}

// c2Binary resolves a Sliver binary from PATH or ~/.local/bin.
func c2Binary(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".local", "bin", name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// c2Available reports whether any Sliver console can be started.
func (s *Server) c2Available() bool {
	return c2Binary("sliver-server") != "" || c2Binary("sliver-client") != ""
}

// c2Role validates a role and returns its tmux session name.
func c2Role(raw string) (string, string, error) {
	role := strings.TrimSpace(strings.ToLower(raw))
	if role == "" {
		role = "client"
	}
	if _, ok := c2Roles[role]; !ok {
		return "", "", fmt.Errorf("role must be %q or %q", "server", "client")
	}
	return role, mcpSessionPrefix + "c2-" + role, nil
}

func (s *Server) mcpC2Tools() []mcpserver.Tool {
	if !s.c2Available() {
		return nil
	}
	return []mcpserver.Tool{
		s.mcpC2StatusTool(),
		s.mcpC2OpenTool(),
		s.mcpC2SendTool(),
		s.mcpC2ReadTool(),
		s.mcpC2KillTool(),
	}
}

func (s *Server) mcpC2StatusTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "c2_status",
		Description: "Show the Sliver C2 setup: installed binaries, open consoles and the server port.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			sessions, _ := listArtexSessions(ctx)
			var c2 []map[string]any
			for _, row := range sessions {
				if strings.HasPrefix(fmt.Sprint(row["name"]), "c2-") {
					c2 = append(c2, row)
				}
			}
			out := map[string]any{
				"server_binary": c2Binary("sliver-server"),
				"client_binary": c2Binary("sliver-client"),
				"consoles":      c2,
			}
			if home, err := os.UserHomeDir(); err == nil {
				out["server_data_dir"] = filepath.Join(home, ".sliver")
				if configs, err := filepath.Glob(filepath.Join(home, ".sliver-client", "configs", "*.cfg")); err == nil {
					out["client_configs"] = configs
				}
			}
			b, _ := json.Marshal(out)
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpC2OpenTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "c2_open",
		Description: "Open a Sliver console (server or client) in a persistent session. Use c2_send / c2_read to work it.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role":     map[string]any{"type": "string", "enum": []string{"server", "client"}, "description": "Console to open (default client)."},
				"config":   map[string]any{"type": "string", "description": "Optional sliver-client config path (default: its own discovery)."},
				"task_id":  map[string]any{"type": "integer", "description": "Optional ARTEX task id for guard scoping."},
				"headless": map[string]any{"type": "boolean", "description": "For role=server: run the daemon only (sliver-server daemon)."},
			},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			args, taskID, err := splitMCPTaskID(raw)
			if err != nil {
				return err.Error(), true, nil
			}
			task, err := s.mcpSessionTask(ctx, taskID)
			if err != nil {
				return err.Error(), true, nil
			}
			var a struct {
				Role     string `json:"role"`
				Config   string `json:"config"`
				Headless bool   `json:"headless"`
			}
			_ = json.Unmarshal(args, &a)
			role, target, err := c2Role(a.Role)
			if err != nil {
				return err.Error(), true, nil
			}
			bin := c2Binary(c2Roles[role])
			if bin == "" {
				return c2Roles[role] + " is not installed (PATH or ~/.local/bin)", true, nil
			}
			if _, err := runTmux(ctx, "has-session", "-t", target); err == nil {
				return fmt.Sprintf("the %s console is already open (session %q)", role, strings.TrimPrefix(target, mcpSessionPrefix)), true, nil
			}
			argv := []string{bin}
			if role == "server" && a.Headless {
				argv = append(argv, "daemon")
			}
			if role == "client" && strings.TrimSpace(a.Config) != "" {
				argv = append(argv, "--config", strings.TrimSpace(a.Config))
			}
			createArgs := []string{"new-session", "-d", "-s", target}
			if _, err := runTmux(ctx, createArgs...); err != nil {
				return err.Error(), true, nil
			}
			// Create the session with a shell, then run the console in it, so the
			// session survives a clean console exit and output stays readable.
			cmdline := shellJoin(argv)
			tool := s.sessionShellTool("shell_open", map[string]any{"type": "object"}, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if _, err := runTmux(ctx, "send-keys", "-t", target, "-l", "--", cmdline); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := runTmux(ctx, "send-keys", "-t", target, "Enter"); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(fmt.Sprintf("%s console started in session %q", role, strings.TrimPrefix(target, mcpSessionPrefix))), nil
			})
			return s.mcpCall(ctx, task, tool, args)
		},
	}
}

// shellJoin quotes argv for a POSIX shell.
func shellJoin(argv []string) string {
	quoted := make([]string, 0, len(argv))
	for _, a := range argv {
		if a != "" && !strings.ContainsAny(a, " \t\n'\"\\$`;&|<>()*?[]#~") {
			quoted = append(quoted, a)
			continue
		}
		quoted = append(quoted, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	return strings.Join(quoted, " ")
}

func (s *Server) mcpC2SendTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "c2_send",
		Description: "Send a line to a Sliver console (e.g. 'sessions', 'use <id>', 'mtls --lhost 127.0.0.1 --lport 8888').",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"text":    map[string]any{"type": "string", "description": "Console input."},
				"role":    map[string]any{"type": "string", "enum": []string{"server", "client"}, "description": "Console to talk to (default client)."},
				"enter":   map[string]any{"type": "boolean", "description": "Press Enter (default true)."},
				"task_id": map[string]any{"type": "integer", "description": "Optional ARTEX task id for guard scoping."},
			},
			"required": []any{"text"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			args, taskID, err := splitMCPTaskID(raw)
			if err != nil {
				return err.Error(), true, nil
			}
			task, err := s.mcpSessionTask(ctx, taskID)
			if err != nil {
				return err.Error(), true, nil
			}
			var a struct {
				Text  string `json:"text"`
				Role  string `json:"role"`
				Enter *bool  `json:"enter"`
			}
			_ = json.Unmarshal(args, &a)
			_, target, err := c2Role(a.Role)
			if err != nil {
				return err.Error(), true, nil
			}
			if _, err := runTmux(ctx, "has-session", "-t", target); err != nil {
				return fmt.Sprintf("no %s console open (c2_open first)", strings.TrimPrefix(target, mcpSessionPrefix+"c2-")), true, nil
			}
			enter := a.Enter == nil || *a.Enter
			tool := s.sessionShellTool("shell_send", map[string]any{"type": "object"}, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var c struct {
					Text string `json:"text"`
				}
				_ = json.Unmarshal(in, &c)
				if _, err := runTmux(ctx, "send-keys", "-t", target, "-l", "--", c.Text); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if enter {
					if _, err := runTmux(ctx, "send-keys", "-t", target, "Enter"); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
				return actool.Text("sent to " + strings.TrimPrefix(target, mcpSessionPrefix)), nil
			})
			return s.mcpCall(ctx, task, tool, args)
		},
	}
}

func (s *Server) mcpC2ReadTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "c2_read",
		Description: "Read the recent output of a Sliver console.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role":  map[string]any{"type": "string", "enum": []string{"server", "client"}, "description": "Console to read (default client)."},
				"lines": map[string]any{"type": "integer", "description": "Scrollback lines (default 200)."},
			},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Role  string `json:"role"`
				Lines int    `json:"lines"`
			}
			_ = json.Unmarshal(raw, &a)
			_, target, err := c2Role(a.Role)
			if err != nil {
				return err.Error(), true, nil
			}
			if a.Lines <= 0 {
				a.Lines = 200
			}
			out, err := runTmux(ctx, "capture-pane", "-p", "-t", target, "-S", fmt.Sprintf("-%d", a.Lines))
			if err != nil {
				return err.Error(), true, nil
			}
			return out, false, nil
		},
	}
}

func (s *Server) mcpC2KillTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "c2_kill",
		Description: "Close a Sliver console session.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role": map[string]any{"type": "string", "enum": []string{"server", "client"}, "description": "Console to close (default client)."},
			},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Role string `json:"role"`
			}
			_ = json.Unmarshal(raw, &a)
			role, target, err := c2Role(a.Role)
			if err != nil {
				return err.Error(), true, nil
			}
			if _, err := runTmux(ctx, "kill-session", "-t", target); err != nil {
				return err.Error(), true, nil
			}
			return role + " console closed", false, nil
		},
	}
}
