package collector

import (
	"crypto/tls"
	"sync"
	"time"
)

// ConnectionCapture holds ClientHello data captured during TLS handshake.
type ConnectionCapture struct {
	RemoteAddr      string
	ClientHelloInfo *tls.ClientHelloInfo
	CapturedAt      time.Time
}

// capturedConnections stores ClientHello data indexed by remote address.
// This is a temporary in-memory cache that gets cleaned up after requests are processed.
var capturedConnections sync.Map

// DefaultTTL is the default time-to-live for cached ClientHello data.
// 10 seconds should be sufficient for the HTTP request to be processed after TLS handshake.
const DefaultTTL = 10 * time.Second

// CaptureClientHello stores ClientHello information captured during the TLS handshake.
// This is called from the GetCertificate callback before the connection is fully established.
func CaptureClientHello(hello *tls.ClientHelloInfo) {
	if hello == nil || hello.Conn == nil {
		return
	}

	remoteAddr := hello.Conn.RemoteAddr().String()
	capture := &ConnectionCapture{
		RemoteAddr:      remoteAddr,
		ClientHelloInfo: hello,
		CapturedAt:      time.Now(),
	}

	capturedConnections.Store(remoteAddr, capture)
}

// GetClientHello retrieves the captured ClientHello data for a remote address.
// Returns nil if not found or if the entry has expired.
func GetClientHello(remoteAddr string) *ConnectionCapture {
	val, ok := capturedConnections.Load(remoteAddr)
	if !ok {
		return nil
	}

	capture := val.(*ConnectionCapture)

	// Check if expired
	if time.Since(capture.CapturedAt) > DefaultTTL {
		capturedConnections.Delete(remoteAddr)
		return nil
	}

	return capture
}

// CleanupExpiredCaptures removes all entries that have exceeded the given TTL.
// This should be called periodically by a background goroutine to prevent memory growth.
func CleanupExpiredCaptures(ttl time.Duration) {
	now := time.Now()
	capturedConnections.Range(func(key, value interface{}) bool {
		capture := value.(*ConnectionCapture)
		if now.Sub(capture.CapturedAt) > ttl {
			capturedConnections.Delete(key)
		}
		return true
	})
}

// Clear removes all entries. Useful for testing.
func Clear() {
	capturedConnections.Range(func(key, value interface{}) bool {
		capturedConnections.Delete(key)
		return true
	})
}
