package db

// Leases coordinate several ARTEX nodes over one PostgreSQL: a lease has one
// holder until it expires, and an expired lease can be taken over. They are the
// primitive active-active task ownership is built on (the engine claims
// "task:<id>" before running it), so a crashed node cannot block the fleet.

import "time"

// NodeLease is one held lease.
type NodeLease struct {
	Key       string    `json:"key"`
	Holder    string    `json:"holder"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AcquireLease takes key for holder for ttl when it is free, expired, or
// already held by the same holder. It is a single atomic statement, so two
// nodes racing for one key cannot both win.
func (d *DB) AcquireLease(key, holder string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = time.Minute
	}
	res, err := d.Exec(`
INSERT INTO node_leases(lease_key, holder, expires_at)
VALUES ($1,$2, now() + make_interval(secs => $3))
ON CONFLICT (lease_key) DO UPDATE
SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at, updated_at = now()
WHERE node_leases.expires_at < now() OR node_leases.holder = EXCLUDED.holder`,
		key, holder, ttl.Seconds())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ReleaseLease drops a lease the holder owns.
func (d *DB) ReleaseLease(key, holder string) (bool, error) {
	res, err := d.Exec(`DELETE FROM node_leases WHERE lease_key=$1 AND holder=$2`, key, holder)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListLeases returns every lease, including the expired ones (callers can tell
// by ExpiresAt).
func (d *DB) ListLeases() ([]*NodeLease, error) {
	rows, err := d.Query(`SELECT lease_key, holder, expires_at, updated_at FROM node_leases ORDER BY lease_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NodeLease{}
	for rows.Next() {
		l := &NodeLease{}
		if err := rows.Scan(&l.Key, &l.Holder, &l.ExpiresAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
