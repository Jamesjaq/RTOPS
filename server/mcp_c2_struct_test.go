package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSliverConfig(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	path := filepath.Join(dir, "operator.cfg")
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSliverConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeSliverConfig(t, dir, map[string]any{
		"operator": "opencode", "lhost": "127.0.0.1", "lport": 31337,
		"token": "tok", "ca_certificate": "ca", "certificate": "cert", "private_key": "key",
	})
	t.Setenv("ARTEX_SLIVER_CONFIG", path)
	cfg, err := loadSliverConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LHost != "127.0.0.1" || cfg.LPort != 31337 || cfg.Operator != "opencode" {
		t.Fatalf("config = %+v", cfg)
	}

	// Incomplete config is refused.
	bad := writeSliverConfig(t, t.TempDir(), map[string]any{"lhost": "127.0.0.1", "lport": 1})
	t.Setenv("ARTEX_SLIVER_CONFIG", bad)
	if _, err := loadSliverConfig(); err == nil {
		t.Fatal("incomplete config should fail")
	}

	// No config anywhere: an empty home has no configs.
	t.Setenv("ARTEX_SLIVER_CONFIG", "")
	t.Setenv("HOME", t.TempDir())
	if _, err := sliverConfigPath(); err == nil {
		t.Fatal("no config should be an error")
	}
}

func TestStructuredC2ToolsRequireConfig(t *testing.T) {
	t.Setenv("ARTEX_SLIVER_CONFIG", "")
	t.Setenv("HOME", t.TempDir())
	s := &Server{}
	if tools := s.mcpStructuredC2Tools(); len(tools) != 0 {
		t.Fatalf("tools without a config = %d, want 0", len(tools))
	}
	path := writeSliverConfig(t, t.TempDir(), map[string]any{
		"lhost": "127.0.0.1", "lport": 31337,
		"token": "tok", "ca_certificate": "ca", "certificate": "cert", "private_key": "key",
	})
	t.Setenv("ARTEX_SLIVER_CONFIG", path)
	tools := s.mcpStructuredC2Tools()
	if len(tools) != 10 {
		t.Fatalf("tools with a config = %d, want 10", len(tools))
	}
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name] = true
	}
	for _, want := range []string{"c2_sliver_sessions", "c2_sliver_exec", "c2_sliver_mtls_listener", "c2_sliver_upload", "c2_sliver_download"} {
		if !names[want] {
			t.Fatalf("tool %s missing", want)
		}
	}
}

// makeCert builds a certificate chain for the verifier test.
func makeCert(t *testing.T, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "sliver-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if ca {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames = []string{"sliver"}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert, key
}

func TestVerifySliverCert(t *testing.T) {
	caDER, _, caKey := makeCert(t, true, nil, nil)
	serverDER, _, _ := makeCert(t, false, mustParse(t, caDER), caKey)

	pool := x509.NewCertPool()
	pool.AddCert(mustParse(t, caDER))
	if err := verifySliverCert(pool, [][]byte{serverDER}); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	otherPool := x509.NewCertPool()
	otherDER, _, _ := makeCert(t, true, nil, nil)
	otherPool.AddCert(mustParse(t, otherDER))
	if err := verifySliverCert(otherPool, [][]byte{serverDER}); err == nil {
		t.Fatal("chain signed by another CA should be rejected")
	}
	if err := verifySliverCert(pool, nil); err == nil {
		t.Fatal("no certificate should be rejected")
	}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
