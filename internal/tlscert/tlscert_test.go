package tlscert

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureSelfSignedCreatesReusableLocalhostCertificate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "localhost.crt")
	keyPath := filepath.Join(dir, "localhost.key")

	if err := EnsureSelfSigned(certPath, keyPath); err != nil {
		t.Fatalf("ensure self-signed: %v", err)
	}

	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat cert: %v", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions = %o, want 600", keyInfo.Mode().Perm())
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("expected cert PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if err := cert.VerifyHostname("localhost"); err != nil {
		t.Fatalf("verify localhost: %v", err)
	}
	if err := cert.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("verify 127.0.0.1: %v", err)
	}
	if !cert.NotAfter.After(time.Now().Add(300 * 24 * time.Hour)) {
		t.Fatalf("cert expires too soon: %s", cert.NotAfter)
	}
	if !containsIP(cert.IPAddresses, net.ParseIP("::1")) {
		t.Fatalf("missing ::1 SAN in %v", cert.IPAddresses)
	}

	if err := EnsureSelfSigned(certPath, keyPath); err != nil {
		t.Fatalf("ensure existing self-signed: %v", err)
	}
	certInfoAfter, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat cert after reuse: %v", err)
	}
	if !certInfoAfter.ModTime().Equal(certInfo.ModTime()) {
		t.Fatalf("cert was regenerated: before %s after %s", certInfo.ModTime(), certInfoAfter.ModTime())
	}
}

func containsIP(values []net.IP, expected net.IP) bool {
	for _, value := range values {
		if value.Equal(expected) {
			return true
		}
	}
	return false
}
