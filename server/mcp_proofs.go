package server

// Proof-carrying findings. A finding is only as good as its evidence: these
// tools attach a replayable proof (the exact HTTP request or the recorded
// command) to a finding node and re-execute it later, so a claim can be
// audited instead of trusted. The replay runs through the task guard like any
// other agent tool.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
	actool "github.com/Autumn-27/norma/tool"
)

// proofRequest is the replayable part of an HTTP proof.
type proofRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// proofExpected is what the replay must observe for the proof to hold.
type proofExpected struct {
	Status   int    `json:"status,omitempty"`
	Contains string `json:"contains,omitempty"`
}

// proofObserved is the replay result.
type proofObserved struct {
	Status   int    `json:"status,omitempty"`
	Bytes    int    `json:"bytes,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Head     string `json:"head,omitempty"`
	Contains bool   `json:"contains,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) mcpProofTools() []mcpserver.Tool {
	return []mcpserver.Tool{
		s.mcpAddProofTool(), s.mcpListProofsTool(), s.mcpReplayProofTool(), s.mcpVerifyFindingsTool(),
	}
}

func (s *Server) mcpAddProofTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "add_proof",
		Description: "Attach a replayable proof to a finding: an HTTP request (or a recorded command) plus what the result must show. " +
			"Replay it later with replay_proof / verify_findings.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id":         map[string]any{"type": "integer", "description": "ARTEX task id."},
				"finding_node_id": map[string]any{"type": "integer", "description": "Exploration node id of the finding (report_finding's first line)."},
				"kind":            map[string]any{"type": "string", "enum": []string{"http", "command"}, "description": "Default http."},
				"request": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"method":  map[string]any{"type": "string"},
						"url":     map[string]any{"type": "string"},
						"headers": map[string]any{"type": "object"},
						"body":    map[string]any{"type": "string"},
					},
				},
				"expected": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"status":   map[string]any{"type": "integer"},
						"contains": map[string]any{"type": "string"},
					},
				},
				"command": map[string]any{"type": "string", "description": "For kind=command: the exact command."},
				"output":  map[string]any{"type": "string", "description": "For kind=command: the observed output."},
			},
			"required": []any{"task_id", "finding_node_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			args, taskID, err := splitMCPTaskID(raw)
			if err != nil {
				return err.Error(), true, nil
			}
			task, ok := s.taskFor(ctx, taskID)
			if !ok {
				return fmt.Sprintf("task %d not found", taskID), true, nil
			}
			var a struct {
				FindingNodeID int64           `json:"finding_node_id"`
				Kind          string          `json:"kind"`
				Request       json.RawMessage `json:"request"`
				Expected      json.RawMessage `json:"expected"`
				Command       string          `json:"command"`
				Output        string          `json:"output"`
			}
			if err := json.Unmarshal(args, &a); err != nil {
				return err.Error(), true, nil
			}
			node, err := task.Store.GetNode(a.FindingNodeID)
			if err != nil || node == nil || node.Kind != db.KindFinding {
				return "finding_node_id must be an exploration finding node of this task", true, nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				kind = "http"
			}
			request, expected := a.Request, a.Expected
			switch kind {
			case "http":
				var req proofRequest
				if len(request) == 0 || json.Unmarshal(request, &req) != nil || strings.TrimSpace(req.URL) == "" {
					return "kind=http requires request.url", true, nil
				}
				if !strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://") {
					return "request.url must be http(s)", true, nil
				}
				request, _ = json.Marshal(req)
				if len(expected) == 0 {
					expected = json.RawMessage(`{}`)
				}
			case "command":
				if strings.TrimSpace(a.Command) == "" {
					return "kind=command requires command", true, nil
				}
				request, _ = json.Marshal(map[string]string{"command": a.Command, "output": a.Output})
				expected = json.RawMessage(`{}`)
			default:
				return "kind must be http or command", true, nil
			}
			id, err := s.m.pg.AddFindingProof(&db.FindingProof{
				TaskID: taskID, FindingNodeID: a.FindingNodeID, Kind: kind,
				Request: request, Expected: expected, Verdict: db.ProofUnproven,
			})
			if err != nil {
				return err.Error(), true, nil
			}
			return fmt.Sprintf("proof added: %d", id), false, nil
		},
	}
}

func (s *Server) mcpListProofsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "list_proofs",
		Description: "List a task's finding proofs with their last replay verdict.",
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
			if _, ok := s.taskFor(ctx, id); !ok {
				return fmt.Sprintf("task %d not found", id), true, nil
			}
			proofs, err := s.m.pg.ListFindingProofs(id)
			if err != nil {
				return err.Error(), true, nil
			}
			b, _ := json.Marshal(map[string]any{"count": len(proofs), "proofs": proofs})
			return string(b), false, nil
		},
	}
}

// replayHTTP re-issues a proof request and observes the result.
func replayHTTP(ctx context.Context, req proofRequest, exp proofExpected) proofObserved {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return proofObserved{Error: err.Error()}
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return proofObserved{Error: err.Error()}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	sum := sha256.Sum256(data)
	return proofObserved{
		// Algorithm-tagged so a future hash can be added without ambiguity.
		Status: resp.StatusCode, Bytes: len(data), Hash: "sha256:" + hex.EncodeToString(sum[:]),
		Head:     clipString(string(data), 500),
		Contains: exp.Contains == "" || strings.Contains(string(data), exp.Contains),
	}
}

// replayHTTPGuarded routes the replay through the task guard (when there is a
// task) as a WebFetch action.
func (s *Server) replayHTTPGuarded(ctx context.Context, task *Task, req proofRequest, exp proofExpected) proofObserved {
	tool := actool.Build(actool.Spec{
		Name: "WebFetch", Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			obs := replayHTTP(ctx, req, exp)
			b, _ := json.Marshal(obs)
			return actool.Text(string(b)), nil
		},
	})
	guardInput, _ := json.Marshal(map[string]any{"url": req.URL, "method": req.Method})
	text, isErr, err := s.mcpCall(ctx, task, tool, guardInput)
	if err != nil || isErr {
		return proofObserved{Error: text}
	}
	var obs proofObserved
	if err := json.Unmarshal([]byte(text), &obs); err != nil {
		return proofObserved{Error: "bad replay result: " + err.Error()}
	}
	return obs
}

// classifyProof turns an observation into a verdict.
func classifyProof(exp proofExpected, obs proofObserved) string {
	if obs.Error != "" {
		return db.ProofUnproven
	}
	if exp.Status > 0 && obs.Status != exp.Status {
		return db.ProofDrifted
	}
	if !obs.Contains {
		return db.ProofDrifted
	}
	return db.ProofReproduced
}

// replayOneProof replays an HTTP proof, persists the verdict and returns it.
func (s *Server) replayOneProof(ctx context.Context, proof *db.FindingProof) map[string]any {
	out := map[string]any{"proof_id": proof.ID, "finding_node_id": proof.FindingNodeID}
	if proof.Kind != "http" {
		out["verdict"] = db.ProofUnproven
		out["note"] = "command proofs are recorded evidence; replay them manually"
		return out
	}
	var req proofRequest
	var exp proofExpected
	if err := json.Unmarshal(proof.Request, &req); err != nil {
		out["verdict"], out["error"] = db.ProofUnproven, "stored request is invalid"
		return out
	}
	_ = json.Unmarshal(proof.Expected, &exp)
	task, _ := s.m.Task(strconv.FormatInt(proof.TaskID, 10))
	obs := s.replayHTTPGuarded(ctx, task, req, exp)
	verdict := classifyProof(exp, obs)
	if observed, err := json.Marshal(obs); err == nil {
		_ = s.m.pg.UpdateFindingProof(proof.ID, verdict, observed)
	}
	out["verdict"] = verdict
	out["observed"] = obs
	return out
}

func (s *Server) mcpReplayProofTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name:        "replay_proof",
		Description: "Replay one proof and store the verdict (reproduced / drifted / unproven). HTTP proofs are re-issued through the task guard; command proofs are recorded evidence only.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"proof_id": map[string]any{"type": "integer", "description": "Proof id from add_proof / list_proofs."}},
			"required":   []any{"proof_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				ProofID int64 `json:"proof_id"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.ProofID <= 0 {
				return "proof_id is required", true, nil
			}
			proof, err := s.m.pg.GetFindingProof(a.ProofID)
			if err != nil {
				return err.Error(), true, nil
			}
			if proof == nil {
				return fmt.Sprintf("proof %d not found", a.ProofID), true, nil
			}
			b, _ := json.Marshal(s.replayOneProof(ctx, proof))
			return string(b), false, nil
		},
	}
}

func (s *Server) mcpVerifyFindingsTool() mcpserver.Tool {
	return mcpserver.Tool{
		Name: "verify_findings",
		Description: "Replay every HTTP proof of a task and summarize: how many findings still reproduce, drifted, or could not be verified. " +
			"This is the skeptic's check - run it before trusting a report.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "ARTEX task id."},
				"limit":   map[string]any{"type": "integer", "description": "Maximum proofs to replay (default 50)."},
			},
			"required": []any{"task_id"},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, bool, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
				Limit  int             `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			taskID := parseMCPID(a.TaskID)
			if taskID <= 0 {
				return "task_id is required", true, nil
			}
			if _, ok := s.taskFor(ctx, taskID); !ok {
				return fmt.Sprintf("task %d not found", taskID), true, nil
			}
			if a.Limit <= 0 || a.Limit > 200 {
				a.Limit = 50
			}
			proofs, err := s.m.pg.ListFindingProofs(taskID)
			if err != nil {
				return err.Error(), true, nil
			}
			results := []map[string]any{}
			counts := map[string]int{db.ProofReproduced: 0, db.ProofDrifted: 0, db.ProofUnproven: 0}
			replayed := 0
			for _, proof := range proofs {
				if replayed >= a.Limit {
					break
				}
				res := s.replayOneProof(ctx, proof)
				replayed++
				counts[fmt.Sprint(res["verdict"])]++
				results = append(results, res)
			}
			b, _ := json.Marshal(map[string]any{
				"task_id": taskID, "proofs": len(proofs), "replayed": replayed,
				"reproduced": counts[db.ProofReproduced], "drifted": counts[db.ProofDrifted], "unproven": counts[db.ProofUnproven],
				"results": results,
			})
			return string(b), false, nil
		},
	}
}
