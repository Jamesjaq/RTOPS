package server

import (
	"strings"
	"testing"
)

func TestOpsecHeuristics(t *testing.T) {
	if opsecNoise("nmap -sV -T4 10.0.0.5") == 0 {
		t.Fatal("nmap should count as noisy")
	}
	if opsecNoise("curl -s http://10.0.0.5/") != 0 {
		t.Fatal("a single curl should be quiet")
	}
	if opsecBlast("rm -rf /tmp/x") == 0 {
		t.Fatal("recursive delete should count as destructive")
	}
	if opsecBlast("curl -s http://10.0.0.5/") != 0 {
		t.Fatal("curl should have no blast radius")
	}
}

func TestRankOpsec(t *testing.T) {
	candidates := []opsecCandidate{
		{Label: "loud", Command: "nmap -sV 10.0.0.5"},
		{Label: "quiet", Command: "curl -s http://10.0.0.5/"},
		{Label: "destructive", Command: "rm -rf /tmp/x"},
	}
	match := func(command string) []map[string]any {
		if strings.Contains(command, "nmap") {
			return []map[string]any{{"name": "Port scan", "severity": "medium"}}
		}
		return nil
	}
	ranked := rankOpsec(candidates, match)
	if ranked[0].Label != "quiet" {
		t.Fatalf("quietest = %q, want quiet: %+v", ranked[0].Label, ranked)
	}
	if ranked[len(ranked)-1].Label != "destructive" {
		t.Fatalf("last = %q, want destructive", ranked[len(ranked)-1].Label)
	}
	for i, score := range ranked {
		if score.Rank != i+1 {
			t.Fatalf("rank %d at position %d", score.Rank, i)
		}
		if score.Detections == nil {
			t.Fatal("detections must be an array, never nil")
		}
	}
}
