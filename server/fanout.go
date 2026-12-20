package server

// Cross-node activity fan-out. The in-process Broadcaster only reaches SSE
// clients connected to this node; with several nodes on one PostgreSQL, an
// activity appended on node A must also reach node B's clients. The emitter
// sends a small NOTIFY (task id + activity id + origin node) and every node
// LISTENs, loads the row and republishes it locally. The payload stays tiny,
// so large activity details never hit the 8 KB NOTIFY limit.
//
// Enabled with ARTEX_FLEET_FANOUT=1 (a single-node deployment has nothing to
// fan out).

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
)

const activityNotifyChannel = "artex_activity"

// activityNotice is the NOTIFY payload.
type activityNotice struct {
	TaskID     string `json:"task"`
	ActivityID int64  `json:"activity"`
	Node       string `json:"node"`
}

// fleetFanoutEnabled reads the runtime switch.
func fleetFanoutEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_FLEET_FANOUT"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// notifyActivity publishes one appended activity to the other nodes. Best
// effort: a lost notification only delays a live view, and clients catch up
// from the database with their seq cursor.
func notifyActivity(ctx context.Context, pg *db.DB, taskID string, activityID int64, node string) {
	if pg == nil || !fleetFanoutEnabled() {
		return
	}
	payload, err := json.Marshal(activityNotice{TaskID: taskID, ActivityID: activityID, Node: node})
	if err != nil {
		return
	}
	if _, err := pg.ExecContext(ctx, `SELECT pg_notify($1,$2)`, activityNotifyChannel, string(payload)); err != nil {
		log.Printf("[fleet] activity notify failed: %v", err)
	}
}

// fanout listens on the shared channel and republishes foreign activity into
// the local broadcaster. self is the node id whose notifications are skipped
// (they were already published locally).
type fanout struct {
	conn    *pgx.Conn
	self    string
	publish func(task string, a db.Activity)
	resolve func(taskID string, activityID int64) (db.Activity, bool)
}

// listen runs until the context ends or the connection fails.
func (f *fanout) listen(ctx context.Context) {
	defer f.conn.Close(context.Background())
	for {
		notice, err := f.conn.WaitForNotification(ctx)
		if err != nil {
			return
		}
		var payload activityNotice
		if json.Unmarshal([]byte(notice.Payload), &payload) != nil {
			continue
		}
		if payload.Node == f.self {
			continue // already published here
		}
		if activity, ok := f.resolve(payload.TaskID, payload.ActivityID); ok {
			f.publish(payload.TaskID, activity)
		}
	}
}

// startCrossNodeFanout wires the listener for this server. It is a no-op unless
// fan-out is enabled and a database is available.
func (s *Server) startCrossNodeFanout(ctx context.Context) {
	if !fleetFanoutEnabled() || s.m == nil || s.m.pg == nil || s.engine == nil || s.engine.bc == nil {
		return
	}
	dsn, _, err := db.DSN()
	if err != nil {
		log.Printf("[fleet] fan-out disabled: %v", err)
		return
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		log.Printf("[fleet] fan-out listener failed: %v", err)
		return
	}
	if _, err := conn.Exec(ctx, "LISTEN "+activityNotifyChannel); err != nil {
		_ = conn.Close(ctx)
		log.Printf("[fleet] fan-out LISTEN failed: %v", err)
		return
	}
	f := &fanout{
		conn: conn, self: nodeHolder(),
		publish: func(task string, a db.Activity) { s.engine.bc.Publish(task, a) },
		resolve: func(taskID string, activityID int64) (db.Activity, bool) {
			task, ok := s.m.Task(taskID)
			if !ok {
				return db.Activity{}, false
			}
			a, err := task.Store.GetActivity(activityID)
			if err != nil || a == nil {
				return db.Activity{}, false
			}
			return *a, true
		},
	}
	go f.listen(ctx)
	log.Printf("[fleet] cross-node activity fan-out listening (node %s)", f.self)
}
