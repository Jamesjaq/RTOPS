package server

// Active-active task ownership. Before a node starts a task's planner/worker
// loops it claims the lease "task:<id>"; a node that cannot claim it leaves the
// task to its owner. The lease is renewed while the runtime lives and released
// when the runtime context ends, so a crashed node's tasks are picked up after
// the TTL instead of being stuck forever.

import (
	"context"
	"log"
	"time"
)

const (
	taskLeaseTTL   = 2 * time.Minute
	taskLeaseRenew = 40 * time.Second
)

func taskLeaseKey(taskID string) string { return "task:" + taskID }

// nodeID is this engine's fleet identity (overridable in tests).
func (e *Engine) nodeID() string {
	if e.node != "" {
		return e.node
	}
	return nodeHolder()
}

// acquireTaskLease claims the task for this node. Without a database there is
// nothing to coordinate (single-node behavior).
func (e *Engine) acquireTaskLease(taskID string) bool {
	if e.m == nil || e.m.pg == nil {
		return true
	}
	ok, err := e.m.pg.AcquireLease(taskLeaseKey(taskID), e.nodeID(), taskLeaseTTL)
	if err != nil {
		// A broken database breaks the whole server; do not strand the task on
		// top of it. The error is logged and the local run proceeds.
		log.Printf("[fleet] lease acquire for task %s failed: %v", taskID, err)
		return true
	}
	return ok
}

// reconcileLeases adopts tasks whose owning node disappeared. A task is only
// adopted when its lease row exists and has expired: that is exactly the
// "the other node died" case, and it keeps this loop from starting engines for
// tasks that were never admitted. Called from the scheduler tick.
func (s *Server) reconcileLeases() {
	if s.m == nil || s.m.pg == nil || s.engine == nil {
		return
	}
	leases, err := s.m.pg.ListLeases()
	if err != nil {
		return
	}
	now := time.Now()
	expired := map[string]bool{}
	for _, lease := range leases {
		if !lease.ExpiresAt.After(now) {
			expired[lease.Key] = true // orphaned: its holder stopped renewing
		}
	}
	if len(expired) == 0 {
		return
	}
	for _, task := range s.m.List() {
		if s.engine.Started(task.ID) || !expired[taskLeaseKey(task.ID)] {
			continue
		}
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status) {
			continue
		}
		log.Printf("[fleet] adopting task %s after its owner's lease expired", task.ID)
		s.engine.Run(s.ctx, task)
	}
}

// holdTaskLease renews the lease until the runtime stops, then releases it.
func (e *Engine) holdTaskLease(ctx context.Context, taskID string) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	ticker := time.NewTicker(taskLeaseRenew)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if _, err := e.m.pg.ReleaseLease(taskLeaseKey(taskID), e.nodeID()); err != nil {
				log.Printf("[fleet] release lease for task %s: %v", taskID, err)
			}
			return
		case <-ticker.C:
			ok, err := e.m.pg.AcquireLease(taskLeaseKey(taskID), e.nodeID(), taskLeaseTTL)
			if err != nil || !ok {
				// Another node may take over after the TTL; surface it loudly.
				log.Printf("[fleet] task %s lease renewal failed (ok=%v): %v", taskID, ok, err)
			}
		}
	}
}
