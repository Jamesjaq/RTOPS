package db

// Finding proofs: a deterministic, replayable justification for one finding.
// The row keeps the exact request (or the recorded command) and what the result
// must show; replaying it updates observed/verdict so a claim can be audited
// long after the engagement.

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Proof verdicts.
const (
	ProofUnproven   = "unproven"   // never replayed, or replay failed to run
	ProofReproduced = "reproduced" // the expected observation still holds
	ProofDrifted    = "drifted"    // the target answered differently
)

// FindingProof is one proof object.
type FindingProof struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	FindingNodeID int64           `json:"finding_node_id"`
	Kind          string          `json:"kind"` // http | command
	Request       json.RawMessage `json:"request"`
	Expected      json.RawMessage `json:"expected"`
	Observed      json.RawMessage `json:"observed,omitempty"`
	Verdict       string          `json:"verdict"`
	VerifiedAt    *time.Time      `json:"verified_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

const findingProofCols = `id, task_id, finding_node_id, kind, request, expected, observed, verdict, verified_at, created_at`

func scanFindingProof(row interface{ Scan(...any) error }) (*FindingProof, error) {
	p := &FindingProof{}
	var request, expected, observed []byte
	var verified sql.NullTime
	if err := row.Scan(&p.ID, &p.TaskID, &p.FindingNodeID, &p.Kind, &request, &expected, &observed, &p.Verdict, &verified, &p.CreatedAt); err != nil {
		return nil, err
	}
	p.Request, p.Expected, p.Observed = request, expected, observed
	if verified.Valid {
		p.VerifiedAt = &verified.Time
	}
	return p, nil
}

// AddFindingProof inserts one proof and returns its id.
func (d *DB) AddFindingProof(p *FindingProof) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO finding_proofs(task_id, finding_node_id, kind, request, expected, observed, verdict)
VALUES ($1,$2,$3,$4,$5,COALESCE($6,'{}'::jsonb),$7) RETURNING id`,
		p.TaskID, p.FindingNodeID, p.Kind, string(p.Request), string(p.Expected), nullableJSON(p.Observed), p.Verdict).Scan(&id)
	return id, err
}

func nullableJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

// GetFindingProof returns one proof by id (nil when missing).
func (d *DB) GetFindingProof(id int64) (*FindingProof, error) {
	row := d.QueryRow(`SELECT `+findingProofCols+` FROM finding_proofs WHERE id=$1`, id)
	p, err := scanFindingProof(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// ListFindingProofs returns a task's proofs, oldest first.
func (d *DB) ListFindingProofs(taskID int64) ([]*FindingProof, error) {
	rows, err := d.Query(`SELECT `+findingProofCols+` FROM finding_proofs WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingProof{}
	for rows.Next() {
		p, err := scanFindingProof(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateFindingProof records a replay result.
func (d *DB) UpdateFindingProof(id int64, verdict string, observed json.RawMessage) error {
	_, err := d.Exec(`UPDATE finding_proofs SET verdict=$1, observed=$2, verified_at=now(), updated_at=now() WHERE id=$3`,
		verdict, string(observed), id)
	return err
}
