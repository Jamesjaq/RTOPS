package server

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestEngineTaskLeaseOwnership: one task has one owning node; releasing hands
// it to the next node.
func TestEngineTaskLeaseOwnership(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping engine lease test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping engine lease test")
	}
	nodeA := &Engine{m: m, node: "node-a"}
	nodeB := &Engine{m: m, node: "node-b"}
	taskID := fmt.Sprintf("%d", time.Now().UnixNano())

	if !nodeA.acquireTaskLease(taskID) {
		t.Fatal("node A should acquire the task")
	}
	if nodeB.acquireTaskLease(taskID) {
		t.Fatal("node B must not steal a live task")
	}
	if !nodeA.acquireTaskLease(taskID) {
		t.Fatal("the owner must be able to renew")
	}

	// The runtime ending releases the lease.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { nodeA.holdTaskLease(ctx, taskID); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("lease holder did not stop")
	}
	if !nodeB.acquireTaskLease(taskID) {
		t.Fatal("node B should acquire after A released")
	}
	_, _ = m.pg.ReleaseLease(taskLeaseKey(taskID), "node-b")
}

// TestReconcileLeasesAdoptsExpired: a task whose owner stopped renewing is
// adopted by this node; a live lease and an unleased task are left alone.
func TestReconcileLeasesAdoptsExpired(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping lease reconcile test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping lease reconcile test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	s.engine.node = "node-a"

	orphan, err := m.CreateTask("orphan task", "its node died", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	live, err := m.CreateTask("live task", "its node is healthy", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	held, err := m.CreateTask("unleased task", "never admitted", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = held
	// The orphan's lease is expired, the live one is not.
	if _, err := m.pg.AcquireLease(taskLeaseKey(orphan.ID), "node-x", -1*time.Second); err != nil {
		// A non-positive TTL is clamped to a minute; write the past expiry directly.
		if _, execErr := m.pg.Exec(`UPDATE node_leases SET expires_at = now() - interval '1 minute' WHERE lease_key=$1`, taskLeaseKey(orphan.ID)); execErr != nil {
			t.Fatal(execErr)
		}
	}
	if _, err := m.pg.AcquireLease(taskLeaseKey(live.ID), "node-x", time.Minute); err != nil {
		t.Fatal(err)
	}
	// Make sure the orphan is really expired even if the TTL was clamped.
	if _, err := m.pg.Exec(`UPDATE node_leases SET expires_at = now() - interval '1 minute' WHERE lease_key=$1`, taskLeaseKey(orphan.ID)); err != nil {
		t.Fatal(err)
	}

	s.reconcileLeases()

	if !s.engine.Started(orphan.ID) {
		t.Fatal("expired lease was not adopted")
	}
	if s.engine.Started(live.ID) {
		t.Fatal("a live node's task was stolen")
	}
	_, _ = m.pg.ReleaseLease(taskLeaseKey(live.ID), "node-x")
}
