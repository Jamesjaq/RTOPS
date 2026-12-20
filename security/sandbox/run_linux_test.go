//go:build linux

package sandbox

import (
	"os/exec"
	"slices"
	"testing"
)

// TestBubblewrapNetworkMode: sandbox-net must share the network namespace while
// keeping everything else unshared.
func TestBubblewrapNetworkMode(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bubblewrap not installed")
	}
	root := t.TempDir()
	offline, err := bubblewrapArgs(root, Request{Shell: "true"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(offline, "--share-net") {
		t.Fatalf("offline sandbox must not share the network: %v", offline)
	}
	networked, err := bubblewrapArgs(root, Request{Shell: "true", Network: true})
	if err != nil {
		t.Fatal(err)
	}
	share, unshare := slices.Index(networked, "--share-net"), slices.Index(networked, "--unshare-all")
	if share < 0 || unshare < 0 || share < unshare {
		t.Fatalf("--share-net must follow --unshare-all: %v", networked)
	}
}

func TestSystemExecutableDoesNotNeedExtraBind(t *testing.T) {
	for _, path := range []string{"/usr/bin/python3", "/bin/bash", "/opt/tool/bin/run", "/lib64/ld-linux.so"} {
		if !hasSystemExecutablePrefix(path) {
			t.Errorf("system executable %q must use its read-only system mount", path)
		}
	}
	for _, path := range []string{"/workspace/python", "/tmp/python3", "python3"} {
		if hasSystemExecutablePrefix(path) {
			t.Errorf("external executable %q needs its explicit bind", path)
		}
	}
}
