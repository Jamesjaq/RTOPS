package server

import (
	"fmt"
	"testing"
	"time"
)

// TestLeases: exclusive ownership, no stealing, release, and expired takeover.
func TestLeases(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping lease test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping lease test")
	}
	key := fmt.Sprintf("task:%d", time.Now().UnixNano())
	acquire := func(holder string, ttl time.Duration) bool {
		t.Helper()
		ok, err := m.pg.AcquireLease(key, holder, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	if !acquire("node-a", time.Minute) {
		t.Fatal("first acquire should win")
	}
	if acquire("node-b", time.Minute) {
		t.Fatal("a live lease must not be stealable")
	}
	if !acquire("node-a", time.Minute) {
		t.Fatal("the holder must be able to renew")
	}
	if ok, _ := m.pg.ReleaseLease(key, "node-b"); ok {
		t.Fatal("a non-holder released the lease")
	}
	if ok, _ := m.pg.ReleaseLease(key, "node-a"); !ok {
		t.Fatal("the holder could not release")
	}
	if !acquire("node-b", time.Minute) {
		t.Fatal("after release another holder should win")
	}
	if ok, _ := m.pg.ReleaseLease(key, "node-b"); !ok {
		t.Fatal("release failed")
	}

	// An expired lease is taken over (a crashed node cannot block the fleet).
	if !acquire("node-a", 50*time.Millisecond) {
		t.Fatal("short acquire failed")
	}
	time.Sleep(120 * time.Millisecond)
	if !acquire("node-b", time.Minute) {
		t.Fatal("expired lease was not taken over")
	}
	leases, err := m.pg.ListLeases()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range leases {
		if l.Key == key && l.Holder == "node-b" {
			found = true
		}
	}
	if !found {
		t.Fatalf("lease list missing the takeover: %+v", leases)
	}
	_, _ = m.pg.ReleaseLease(key, "node-b")
}
