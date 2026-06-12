package collector

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"fingerprint-lab/internal/fingerprint"
	"fingerprint-lab/internal/storage"
	"fingerprint-lab/internal/tlscert"
)

// TestFullTLSCaptureAndStorage verifies the complete flow:
// 1. TLS server with GetCertificate callback captures ClientHello
// 2. HTTP request handler receives the request
// 3. ClientHello is stored in the database
// 4. ClientHello can be retrieved and compared
func TestFullTLSCaptureAndStorage(t *testing.T) {
	t.Parallel()

	// Create a test database
	db, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open storage: %v", err)
	}
	defer db.Close()

	// Create certificate files for testing
	dir := t.TempDir()
	certPath := filepath.Join(dir, "localhost.crt")
	keyPath := filepath.Join(dir, "localhost.key")

	if err := tlscert.EnsureSelfSigned(certPath, keyPath); err != nil {
		t.Fatalf("create cert: %v", err)
	}

	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load x509 key pair: %v", err)
	}

	// Track captured ClientHello and observation ID
	var capturedClientHello *tls.ClientHelloInfo
	var observationID string

	// Create TLS server with GetCertificate callback
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify TLS connection
		if r.TLS == nil {
			http.Error(w, "no TLS", http.StatusBadRequest)
			return
		}

		// Try to get captured ClientHello
		hello := GetClientHello(r.RemoteAddr)
		if hello == nil {
			// Debug: try to find what addresses are in capturedConnections
			var foundAddrs []string
			capturedConnections.Range(func(key, value interface{}) bool {
				foundAddrs = append(foundAddrs, key.(string))
				return true
			})
			http.Error(w, fmt.Sprintf("no clienthello for %s, available: %v", r.RemoteAddr, foundAddrs), http.StatusInternalServerError)
			return
		}

		// Store observation
		observation := &storage.Observation{
			Kind:       "test_request",
			Label:      "test",
			UserAgent:  r.UserAgent(),
			RemoteAddr: r.RemoteAddr,
			Data:       []byte(`{"test":"data"}`),
		}

		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		if err := db.CreateObservation(ctx, observation); err != nil {
			http.Error(w, fmt.Sprintf("store observation: %v", err), http.StatusInternalServerError)
			return
		}

		observationID = observation.ID

		// Store ClientHello
		clientHelloData := fingerprint.ToClientHelloData(hello.ClientHelloInfo, observation.ID)
		if err := db.CreateClientHello(ctx, clientHelloData); err != nil {
			http.Error(w, fmt.Sprintf("store clienthello: %v", err), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "ok\n")
	})

	server := &http.Server{
		Addr: "127.0.0.1:0", // Use any available port
		TLSConfig: &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			capturedClientHello = hello
			CaptureClientHello(hello)
			return &tlsCert, nil
		},
		},
		Handler: handler,
	}

	// Start server
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	server.Addr = listener.Addr().String()

	go func() {
		_ = server.ServeTLS(listener, "", "")
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	// Give server time to start
	time.Sleep(100 * time.Millisecond)

	// Create TLS client and make request
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // Accept self-signed cert
			},
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get(fmt.Sprintf("https://%s/test", server.Addr))
	if err != nil {
		t.Fatalf("client request: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", resp.StatusCode, body)
	}

	// Verify ClientHello was captured
	if capturedClientHello == nil {
		t.Fatal("clienthello not captured in GetCertificate callback")
	}

	// Verify ClientHello was stored in database
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if observationID == "" {
		t.Fatal("observation id not set")
	}

	storedHello, err := db.GetClientHelloByObservation(ctx, observationID)
	if err != nil {
		t.Fatalf("get clienthello: %v", err)
	}

	if storedHello == nil {
		t.Fatal("clienthello not stored in database")
	}

	// Verify JA3 hash is present
	if storedHello.JA3Hash == "" {
		t.Fatal("ja3_hash is empty")
	}

	// Verify JA3 string is present
	if storedHello.JA3String == "" {
		t.Fatal("ja3_string is empty")
	}

	// Verify components are stored
	if len(storedHello.OfferedCiphers) == 0 {
		t.Fatal("offered_ciphers is empty")
	}

	if len(storedHello.Extensions) == 0 {
		t.Fatal("extensions is empty")
	}

	// Verify we can compute JA3 hash from string
	expectedHash := fingerprint.JA3Hash(storedHello.JA3String)
	if expectedHash != storedHello.JA3Hash {
		t.Fatalf("ja3_hash mismatch: computed %q, stored %q", expectedHash, storedHello.JA3Hash)
	}

	t.Logf("Successfully captured and stored ClientHello:")
	t.Logf("  JA3 Hash: %s", storedHello.JA3Hash)
	t.Logf("  JA3 String: %s", storedHello.JA3String)
	t.Logf("  Ciphers: %d", len(storedHello.OfferedCiphers))
	t.Logf("  Extensions: %d", len(storedHello.Extensions))
}
