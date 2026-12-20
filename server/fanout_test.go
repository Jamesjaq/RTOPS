package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
)

// TestCrossNodeActivityFanout: an activity appended by node A reaches node B's
// local broadcaster, and a node never republishes its own notification.
func TestCrossNodeActivityFanout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping fanout test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping fanout test")
	}
	td := t.TempDir()
	_ = New(context.Background(), m, td, td, td)
	task, err := m.CreateTask("fanout test", "cross-node activity", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "w", Kind: "text", Summary: "hello-from-node-a"})
	if err != nil {
		t.Fatal(err)
	}

	b := NewBroadcaster()
	ch, unsubscribe := b.Subscribe(task.ID)
	defer unsubscribe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("listener connect: %v", err)
	}
	if _, err := conn.Exec(ctx, "LISTEN "+activityNotifyChannel); err != nil {
		t.Fatal(err)
	}
	f := &fanout{
		conn: conn, self: "node-b",
		publish: b.Publish,
		resolve: func(taskID string, id int64) (db.Activity, bool) {
			task, ok := m.Task(taskID)
			if !ok {
				return db.Activity{}, false
			}
			a, err := task.Store.GetActivity(id)
			if err != nil || a == nil {
				return db.Activity{}, false
			}
			return *a, true
		},
	}
	go f.listen(ctx)

	emit := func(node string) {
		t.Helper()
		notice, _ := json.Marshal(activityNotice{TaskID: task.ID, ActivityID: activityID, Node: node})
		if _, err := m.pg.Exec(`SELECT pg_notify($1,$2)`, activityNotifyChannel, string(notice)); err != nil {
			t.Fatal(err)
		}
	}

	emit("node-a")
	select {
	case got := <-ch:
		if got.Summary != "hello-from-node-a" || got.ID != activityID {
			t.Fatalf("received %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cross-node activity was not delivered")
	}

	// A node's own notification is skipped: it was published locally already.
	emit("node-b")
	select {
	case got := <-ch:
		t.Fatalf("own notification was republished: %+v", got)
	case <-time.After(500 * time.Millisecond):
	}
}
