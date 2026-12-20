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
