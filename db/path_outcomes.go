package db

// Training data and the trained model for the learned path ranker. The model
// only exists once enough labelled outcomes have accumulated (see
// planner.TrainModelGated), so these are plain stores with no policy.

import (
	"database/sql"
	"encoding/json"
	"time"
)

// PathOutcome is one labelled plan result.
type PathOutcome struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Features  json.RawMessage `json:"features"`
	Success   bool            `json:"success"`
	Note      string          `json:"note"`
	CreatedAt time.Time       `json:"created_at"`
}

// AddPathOutcome records one outcome and returns its id.
func (d *DB) AddPathOutcome(taskID int64, features json.RawMessage, success bool, note string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO path_outcomes(task_id, features, success, note) VALUES ($1,$2,$3,$4) RETURNING id`,
		taskID, string(features), success, note).Scan(&id)
	return id, err
}

// ListPathOutcomes returns the newest outcomes (training reads them all up to
// the limit).
func (d *DB) ListPathOutcomes(limit int) ([]*PathOutcome, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows, err := d.Query(`SELECT id, task_id, features, success, note, created_at FROM path_outcomes ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PathOutcome{}
	for rows.Next() {
		o := &PathOutcome{}
		var features []byte
		if err := rows.Scan(&o.ID, &o.TaskID, &features, &o.Success, &o.Note, &o.CreatedAt); err != nil {
			return nil, err
		}
		o.Features = features
		out = append(out, o)
	}
	return out, rows.Err()
}

// SavePathRankModel upserts the single trained model.
func (d *DB) SavePathRankModel(model json.RawMessage, samples int) error {
	_, err := d.Exec(`INSERT INTO path_rank_model(id, weights, samples, trained_at) VALUES (1,$1,$2,now())
ON CONFLICT (id) DO UPDATE SET weights=EXCLUDED.weights, samples=EXCLUDED.samples, trained_at=now()`,
		string(model), samples)
	return err
}

// GetPathRankModel returns the trained model (nil when none exists).
func (d *DB) GetPathRankModel() (json.RawMessage, int, error) {
	var weights []byte
	var samples int
	err := d.QueryRow(`SELECT weights, samples FROM path_rank_model WHERE id=1`).Scan(&weights, &samples)
	if err == sql.ErrNoRows {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return weights, samples, nil
}
