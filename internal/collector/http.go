package collector

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"fingerprint-lab/internal/fingerprint"
)

type ObservationData struct {
	HTTP      map[string]any `json:"http"`
	TLS       map[string]any `json:"tls"`
	ClientHello map[string]any `json:"clienthello,omitempty"` // Optional: captured from TLS handshake
}

func CaptureRequest(r *http.Request) (json.RawMessage, error) {
	data := ObservationData{
		HTTP: captureHTTP(r),
		TLS:  captureTLS(r.TLS),
	}

	// Try to retrieve ClientHello data that was captured during TLS handshake
	if r.TLS != nil {
		if clientHello := GetClientHello(r.RemoteAddr); clientHello != nil {
			data.ClientHello = captureClientHello(clientHello.ClientHelloInfo)
		}
	}

	return json.Marshal(data)
}

// captureClientHello extracts all available data from the ClientHello.
// This data comes from the TLS handshake before the HTTP layer processes the request.
func captureClientHello(hello *tls.ClientHelloInfo) map[string]any {
	if hello == nil {
		return nil
	}

	// Generate JA3 fingerprint
	ja3Str := fingerprint.JA3String(hello)
	ja3Hash := fingerprint.JA3Hash(ja3Str)

	return map[string]any{
		"server_name":       hello.ServerName,
		"offered_ciphers":   hello.CipherSuites,
		"supported_curves":  hello.SupportedCurves,
		"supported_points":  hello.SupportedPoints,
		"signature_schemes": hello.SignatureSchemes,
		"supported_versions": hello.SupportedVersions,
		"extensions":        hello.Extensions,
		"supported_protos":  hello.SupportedProtos,
		"ja3_string":        ja3Str,
		"ja3_hash":          ja3Hash,
	}
}

func captureHTTP(r *http.Request) map[string]any {
	headers := make(map[string][]string, len(r.Header))
	headerNames := make([]string, 0, len(r.Header))

	for name, values := range r.Header {
		copied := append([]string(nil), values...)
		headers[name] = copied
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)

	return map[string]any{
		"method":         r.Method,
		"path":           r.URL.Path,
		"query":          r.URL.RawQuery,
		"protocol":       r.Proto,
		"protocol_major": r.ProtoMajor,
		"protocol_minor": r.ProtoMinor,
		"host":           r.Host,
		"headers":        headers,
		"header_names":   headerNames,
		"user_agent":     r.UserAgent(),
		"remote_addr":    r.RemoteAddr,
		"content_length": r.ContentLength,
	}
}

func captureTLS(state *tls.ConnectionState) map[string]any {
	if state == nil {
		return map[string]any{"present": false}
	}

	return map[string]any{
		"present":             true,
		"version":             tlsVersionName(state.Version),
		"version_id":          state.Version,
		"cipher_suite":        tls.CipherSuiteName(state.CipherSuite),
		"cipher_suite_id":     state.CipherSuite,
		"negotiated_protocol": state.NegotiatedProtocol,
		"server_name":         state.ServerName,
		"did_resume":          state.DidResume,
	}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return strings.TrimSpace(tls.VersionName(version))
	}
}
