package fingerprint

import (
	"crypto/tls"
	"testing"
)

func TestJA3String(t *testing.T) {
	tests := []struct {
		name     string
		hello    *tls.ClientHelloInfo
		expected string
	}{
		{
			name:     "nil ClientHello",
			hello:    nil,
			expected: "",
		},
		{
			name: "empty ClientHello",
			hello: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{},
				CipherSuites:      []uint16{},
				Extensions:        []uint16{},
				SupportedCurves:   []tls.CurveID{},
				SupportedPoints:   []uint8{},
			},
			expected: "0,,,,",
		},
		{
			name: "Chrome-like ClientHello",
			hello: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{
					tls.VersionTLS13, // 0x0304 = 772
					tls.VersionTLS12, // 0x0303 = 771
				},
				CipherSuites: []uint16{
					0x1302, // TLS_AES_256_GCM_SHA384
					0x1301, // TLS_AES_128_GCM_SHA256
					0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
				},
				Extensions: []uint16{
					0x000b, // ec_point_formats
					0x000a, // supported_groups
					0x000d, // signature_algorithms
					0x0010, // application_layer_protocol_negotiation
					0x0015, // padding
					0x0017, // extended_master_secret
				},
				SupportedCurves: []tls.CurveID{
					tls.X25519,    // 29
					tls.CurveP256, // 23
					tls.CurveP384, // 24
				},
				SupportedPoints: []uint8{0, 1}, // uncompressed, ansiX962_compressed_prime
			},
			expected: "772,4865,4866,52393,10,11,13,16,21,23,23,24,29,0,1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := JA3String(tt.hello)
			if result != tt.expected {
				t.Errorf("JA3String() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestJA3Hash(t *testing.T) {
	tests := []struct {
		name      string
		ja3String string
		length    int // MD5 hex is always 32 chars
	}{
		{
			name:      "empty string",
			ja3String: "",
			length:    32,
		},
		{
			name:      "known JA3 string",
			ja3String: "772,4865,4866,52393,10,11,13,16,21,23,23,24,29,0,1",
			length:    32,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := JA3Hash(tt.ja3String)
			if len(result) != tt.length {
				t.Errorf("JA3Hash() returned %d chars, want %d", len(result), tt.length)
			}
			// Verify it's valid hex
			for _, c := range result {
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Errorf("JA3Hash() contains non-hex character: %c", c)
				}
			}
		})
	}
}

func TestJA3HashConsistency(t *testing.T) {
	// Hash of the same string should always be the same
	str := "772,4865,4866,52393,10,11,13,16,21,23,23,24,29,0,1"
	hash1 := JA3Hash(str)
	hash2 := JA3Hash(str)
	if hash1 != hash2 {
		t.Errorf("JA3Hash() not consistent: %s != %s", hash1, hash2)
	}
}

func TestJA3DifferentStringsDifferentHashes(t *testing.T) {
	hash1 := JA3Hash("772,4865,4866,52393,10,11,13,16,21,23,23,24,29,0,1")
	hash2 := JA3Hash("771,4865,4866,52393,10,11,13,16,21,23,23,24,29,0,1")
	if hash1 == hash2 {
		t.Errorf("Different JA3 strings should produce different hashes: %s == %s", hash1, hash2)
	}
}

func TestFormatUint16Array(t *testing.T) {
	tests := []struct {
		name     string
		values   []uint16
		expected string
	}{
		{
			name:     "empty",
			values:   []uint16{},
			expected: "",
		},
		{
			name:     "single value",
			values:   []uint16{4865},
			expected: "4865",
		},
		{
			name:     "multiple values unsorted",
			values:   []uint16{4866, 4865, 51849},
			expected: "4865,4866,51849",
		},
		{
			name:     "multiple values sorted",
			values:   []uint16{4865, 4866, 51849},
			expected: "4865,4866,51849",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatUint16Array(tt.values)
			if result != tt.expected {
				t.Errorf("formatUint16Array() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestFormatCurveIDArray(t *testing.T) {
	tests := []struct {
		name     string
		curves   []tls.CurveID
		expected string
	}{
		{
			name:     "empty",
			curves:   []tls.CurveID{},
			expected: "",
		},
		{
			name:     "single curve",
			curves:   []tls.CurveID{tls.X25519},
			expected: "29",
		},
		{
			name:     "multiple curves unsorted",
			curves:   []tls.CurveID{tls.CurveP384, tls.X25519, tls.CurveP256},
			expected: "23,24,29",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatCurveIDArray(tt.curves)
			if result != tt.expected {
				t.Errorf("formatCurveIDArray() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestFormatUint8Array(t *testing.T) {
	tests := []struct {
		name     string
		values   []uint8
		expected string
	}{
		{
			name:     "empty",
			values:   []uint8{},
			expected: "",
		},
		{
			name:     "single value",
			values:   []uint8{0},
			expected: "0",
		},
		{
			name:     "multiple values unsorted",
			values:   []uint8{1, 0, 2},
			expected: "0,1,2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatUint8Array(tt.values)
			if result != tt.expected {
				t.Errorf("formatUint8Array() = %q, want %q", result, tt.expected)
			}
		})
	}
}
