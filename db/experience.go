package db

// Cross-engagement experience: how often a technique worked, per tech stack.
// Written from emulation outcomes and benchmark runs, read by the planner to
// adjust action costs. It deliberately outlives its tasks (no foreign keys),
// like skill_usage and llm_usage.

import "time"

// TechniqueExperience is one aggregate row.
type TechniqueExperience struct {
	Technique   string    `json:"technique"`
	TechStack   string    `json:"tech_stack"`
	Attempts    int       `json:"attempts"`
	Successes   int       `json:"successes"`
	TotalSteps  int       `json:"total_steps"`
	LastOutcome string    `json:"last_outcome"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// BumpTechniqueExperience records one attempt (success or failure) of a
// technique against a tech stack.
func (d *DB) BumpTechniqueExperience(technique, stack string, success bool, steps int, lastOutcome string) error {
	attempts := 1
	successes := 0
	if success {
		successes = 1
	}
	_, err := d.Exec(`
INSERT INTO technique_experience(technique, tech_stack, attempts, successes, total_steps, last_outcome)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (technique, tech_stack) DO UPDATE SET
  attempts    = technique_experience.attempts + EXCLUDED.attempts,
  successes   = technique_experience.successes + EXCLUDED.successes,
  total_steps = technique_experience.total_steps + EXCLUDED.total_steps,
  last_outcome = EXCLUDED.last_outcome,
  updated_at  = now()`,
		technique, stack, attempts+0, successes, steps, lastOutcome)
	return err
}

// ListTechniqueExperience returns the aggregates, most-attempted first.
func (d *DB) ListTechniqueExperience(limit int) ([]*TechniqueExperience, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT technique, tech_stack, attempts, successes, total_steps, last_outcome, updated_at
FROM technique_experience
ORDER BY attempts DESC, technique, tech_stack
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TechniqueExperience{}
	for rows.Next() {
		e := &TechniqueExperience{}
		if err := rows.Scan(&e.Technique, &e.TechStack, &e.Attempts, &e.Successes, &e.TotalSteps, &e.LastOutcome, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// TechniqueSuccessRates returns successes/attempts per technique (pooled over
// tech stacks). Missing techniques have no entry.
func (d *DB) TechniqueSuccessRates() (map[string]float64, error) {
	rows, err := d.Query(`
SELECT technique, SUM(successes)::float8 / GREATEST(SUM(attempts),1)
FROM technique_experience GROUP BY technique`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]float64{}
	for rows.Next() {
		var technique string
		var rate float64
		if err := rows.Scan(&technique, &rate); err != nil {
			return nil, err
		}
		out[technique] = rate
	}
	return out, rows.Err()
}
