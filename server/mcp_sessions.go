package server

// Persistent interactive sessions for the external agent. OpenCode's shell
// tool runs one command at a time; real engagements need a shell that stays
// alive between steps (reverse shells, ssh hops, exploit consoles). When tmux
// is available these tools back a session with a detached tmux session, so it
// survives across tool calls and even an ARTEX restart.
//
// Sessions are namespaced with the "artex-" prefix: session_kill can never
// touch a tmux session the operator started for something else.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/mcpserver"
	actool "github.com/Autumn-27/norma/tool"
)

const mcpSessionPrefix = "artex-"

var mcpSessionNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// mcpSessionTools returns the session tool set, or nil when tmux is absent.
func (s *Server) mcpSessionTools() []mcpserver.Tool {
	if _, err := exec.LookPath("tmux"); err != nil {
		return nil
	}
	return []mcpserver.Tool{
		s.mcpSessionListTool(),
		s.mcpSessionOpenTool(),
		s.mcpSessionSendTool(),
		s.mcpSessionReadTool(),
		s.mcpSessionKillTool(),
	}
}

// sessionTarget validates the external name and returns the tmux session name.
func sessionTarget(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !mcpSessionNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid session name %q: 1-40 chars, lowercase letters, digits, '-' or '_'", name)
	}
	return mcpSessionPrefix + name, nil
}

func runTmux(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "tmux", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errors.New(msg)
	}
	return out.String(), nil
}

// mcpSessionTask resolves the optional task_id used for guard scoping.
func (s *Server) mcpSessionTask(ctx context.Context, taskID int64) (*Task, error) {
	if taskID <= 0 {
		return nil, nil
	}
	t, ok := s.taskFor(ctx, taskID)
	if !ok {
		return nil, fmt.Errorf("task %d not found", taskID)
	}
	return t, nil
}

// sessionShellTool wraps a tmux action as an ARTEX shell tool so the guard sees
// it exactly like the in-app Bash/shell tools (shell_open / shell_send).
func (s *Server) sessionShellTool(name string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:   name,
		Schema: schema,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// listArtexSessions returns the tmux sessions owned by ARTEX. An absent tmux
// server or no matching session is an empty list, not an error.
func listArtexSessions(ctx context.Context) ([]map[string]any, error) {
	if _, err := exec.LookPath("tmux"); err != nil {
		return nil, nil
	}
	out, err := runTmux(ctx, "list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_created}")
	if err != nil {
		if strings.Contains(err.Error(), "no server running") {
			return nil, nil
		}
		return nil, err
	}
	rows := []map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, mcpSessionPrefix) {
			continue
		}
		parts := strings.Split(line, "\t")
		rows = append(rows, map[string]any{
			"name":    strings.TrimPrefix(parts[0], mcpSessionPrefix),
			"windows": parts[1], "created": parts[2],
		})
	}
	return rows, nil
}

func (s *Server) mcpSessionListTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "session_list",
		Description: "List the persistent interactive sessions (tmux) owned by ARTEX.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Call: func(ctx context.Context, _ json.RawMessage) (string, bool, error) {
			rows, err := listArtexSessions(ctx)
			if err != nil {
				return err.Error(), true, nil
			}
			if len(rows) == 0 {
				return "no sessions", false, nil
			}
			b, _ := json.Marshal(map[string]any{"count": len(rows), "sessions": rows})
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpSessionOpenTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "session_open",
		Description: "Open a persistent interactive shell session (tmux) that survives between calls. " +
			"Send commands with session_send and read output with session_read.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":    map[string]any{"type": "string", "description": "Session name: lowercase letters, digits, '-' or '_' (max 40)."},
				"command": map[string]any{"type": "string", "description": "Optional command to run once the shell is ready."},
				"cwd":     map[string]any{"type": "string", "description": "Optional working directory."},
				"task_id": map[string]any{"type": "integer", "description": "Optional ARTEX task id for guard scoping."},
			},
			"required": []any{"name"},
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
				Name    string `json:"name"`
				Command string `json:"command"`
				Cwd     string `json:"cwd"`
			}
			_ = json.Unmarshal(args, &a)
			target, err := sessionTarget(a.Name)
			if err != nil {
				return err.Error(), true, nil
			}
			if _, err := runTmux(ctx, "has-session", "-t", target); err == nil {
				return fmt.Sprintf("session %q already exists", a.Name), true, nil
			}
			createArgs := []string{"new-session", "-d", "-s", target}
			if a.Cwd != "" {
				createArgs = append(createArgs, "-c", a.Cwd)
			}
			if _, err := runTmux(ctx, createArgs...); err != nil {
				return err.Error(), true, nil
			}
			if strings.TrimSpace(a.Command) == "" {
				return fmt.Sprintf("session %q opened", a.Name), false, nil
			}
			tool := s.sessionShellTool("shell_open", map[string]any{"type": "object"}, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var c struct {
					Command string `json:"command"`
				}
				_ = json.Unmarshal(in, &c)
				if _, err := runTmux(ctx, "send-keys", "-t", target, "-l", "--", c.Command); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := runTmux(ctx, "send-keys", "-t", target, "Enter"); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(fmt.Sprintf("session %q opened and command sent", a.Name)), nil
			})
			return s.mcpCall(ctx, task, tool, args)
		},
	}
}

func (s *Server) mcpSessionSendTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "session_send",
		Description: "Send text (and optionally Enter) to a persistent session.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":    map[string]any{"type": "string", "description": "Session name."},
				"text":    map[string]any{"type": "string", "description": "Text to send."},
				"enter":   map[string]any{"type": "boolean", "description": "Press Enter after the text (default true)."},
				"task_id": map[string]any{"type": "integer", "description": "Optional ARTEX task id for guard scoping."},
			},
			"required": []any{"name", "text"},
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
				Name  string `json:"name"`
				Text  string `json:"text"`
				Enter *bool  `json:"enter"`
			}
			_ = json.Unmarshal(args, &a)
			target, err := sessionTarget(a.Name)
			if err != nil {
				return err.Error(), true, nil
			}
			if _, err := runTmux(ctx, "has-session", "-t", target); err != nil {
				return fmt.Sprintf("session %q does not exist (session_open first)", a.Name), true, nil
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
				return actool.Text(fmt.Sprintf("sent %d bytes to session %q", len(c.Text), a.Name)), nil
			})
			return s.mcpCall(ctx, task, tool, args)
		},
	}
}

func (s *Server) mcpSessionReadTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "session_read",
		Description: "Read the recent output (scrollback) of a persistent session.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":  map[string]any{"type": "string", "description": "Session name."},
				"lines": map[string]any{"type": "integer", "description": "Scrollback lines to return (default 200)."},
			},
			"required": []any{"name"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Name  string `json:"name"`
				Lines int    `json:"lines"`
			}
			_ = json.Unmarshal(raw, &a)
			target, err := sessionTarget(a.Name)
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

func (s *Server) mcpSessionKillTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "session_kill",
		Description: "Kill an ARTEX persistent session.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"name": map[string]any{"type": "string", "description": "Session name."}},
			"required":   []any{"name"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &a)
			target, err := sessionTarget(a.Name)
			if err != nil {
				return err.Error(), true, nil
			}
			if _, err := runTmux(ctx, "kill-session", "-t", target); err != nil {
				return err.Error(), true, nil
			}
			return fmt.Sprintf("session %q killed", a.Name), false, nil
		},
	}
}
