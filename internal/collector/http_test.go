package collector

import (
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestCaptureRequestIncludesHTTPAndTLSSections(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest("POST", "https://example.test/gate?a=1", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("User-Agent", "fp-test")
	req.Header.Set("Accept", "application/json")
	req.TLS = &tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		NegotiatedProtocol: "h2",
		ServerName:         "example.test",
	}

	raw, err := CaptureRequest(req)
	if err != nil {
		t.Fatalf("capture request: %v", err)
	}

	var data map[string]map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("unmarshal capture: %v", err)
	}

	if data["http"]["method"] != "POST" {
		t.Fatalf("method = %v, want POST", data["http"]["method"])
	}
	if data["http"]["path"] != "/gate" {
		t.Fatalf("path = %v, want /gate", data["http"]["path"])
	}
	if data["tls"]["present"] != true {
		t.Fatalf("tls present = %v, want true", data["tls"]["present"])
	}
	if data["tls"]["version"] != "TLS 1.3" {
		t.Fatalf("tls version = %v, want TLS 1.3", data["tls"]["version"])
	}
}

func TestCaptureRequestMarksTLSAbsent(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest("GET", "http://example.test/gate", nil)
	raw, err := CaptureRequest(req)
	if err != nil {
		t.Fatalf("capture request: %v", err)
	}

	var data map[string]map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("unmarshal capture: %v", err)
	}
	if data["tls"]["present"] != false {
		t.Fatalf("tls present = %v, want false", data["tls"]["present"])
	}
}
