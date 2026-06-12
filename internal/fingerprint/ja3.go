package fingerprint

import (
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"fingerprint-lab/internal/storage"
)

// JA3String generates the JA3 fingerprint string (before hashing).
// Format: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
//
// JA3 is derived from the TLS ClientHello and provides a machine-readable fingerprint
// of the client's TLS configuration.
func JA3String(hello *tls.ClientHelloInfo) string {
	if hello == nil {
		return ""
	}

	// Extract TLS version from ClientHello (highest supported version)
	version := extractClientHelloVersion(hello.SupportedVersions)

	// Offered ciphers (comma-separated IDs)
	ciphers := formatUint16Array(hello.CipherSuites)

	// Extensions (comma-separated IDs)
	extensions := formatUint16Array(hello.Extensions)

	// Supported curves / groups (comma-separated IDs)
	curves := formatCurveIDArray(hello.SupportedCurves)

	// EC point formats (comma-separated IDs)
	points := formatUint8Array(hello.SupportedPoints)

	// Join components with commas
	return fmt.Sprintf("%s,%s,%s,%s,%s", version, ciphers, extensions, curves, points)
}

// JA3Hash calculates the MD5 hash of the JA3 string.
// Returns the hex-encoded MD5 hash.
func JA3Hash(ja3String string) string {
	hash := md5.Sum([]byte(ja3String))
	return hex.EncodeToString(hash[:])
}

// extractClientHelloVersion extracts the TLS version from SupportedVersions.
// The ClientHello version is typically the highest (most modern) version supported.
// If no versions are available, returns "0".
func extractClientHelloVersion(versions []uint16) string {
	if len(versions) == 0 {
		return "0"
	}

	// Versions are typically in order, but take the first (highest/newest)
	// TLS 1.3 uses version 0x0304, TLS 1.2 uses 0x0303, etc.
	return strconv.FormatUint(uint64(versions[0]), 10)
}

// formatUint16Array converts a slice of uint16 to comma-separated string.
// Values are sorted for consistent ordering.
func formatUint16Array(values []uint16) string {
	if len(values) == 0 {
		return ""
	}

	// Create a copy and sort for consistent ordering
	sorted := make([]uint16, len(values))
	copy(sorted, values)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i] < sorted[j]
	})

	var parts []string
	for _, v := range sorted {
		parts = append(parts, strconv.FormatUint(uint64(v), 10))
	}

	return strings.Join(parts, ",")
}

// formatCurveIDArray converts a slice of CurveID to comma-separated string.
// CurveID is a type alias for uint16.
func formatCurveIDArray(curves []tls.CurveID) string {
	if len(curves) == 0 {
		return ""
	}

	// Convert to uint16 for sorting
	values := make([]uint16, len(curves))
	for i, c := range curves {
		values[i] = uint16(c)
	}

	// Sort for consistent ordering
	sort.Slice(values, func(i, j int) bool {
		return values[i] < values[j]
	})

	var parts []string
	for _, v := range values {
		parts = append(parts, strconv.FormatUint(uint64(v), 10))
	}

	return strings.Join(parts, ",")
}

// formatUint8Array converts a slice of uint8 to comma-separated string.
// Values are sorted for consistent ordering.
func formatUint8Array(values []uint8) string {
	if len(values) == 0 {
		return ""
	}

	// Create a copy and sort for consistent ordering
	sorted := make([]uint8, len(values))
	copy(sorted, values)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i] < sorted[j]
	})

	var parts []string
	for _, v := range sorted {
		parts = append(parts, strconv.FormatUint(uint64(v), 10))
	}

	return strings.Join(parts, ",")
}

// ToClientHelloData converts a tls.ClientHelloInfo to a storage.ClientHelloData.
// This prepares the ClientHello information for storage in the database.
func ToClientHelloData(hello *tls.ClientHelloInfo, observationID string) *storage.ClientHelloData {
	if hello == nil {
		return nil
	}

	ja3str := JA3String(hello)
	ja3hash := JA3Hash(ja3str)

	// Get the version from SupportedVersions (usually first element)
	var version uint16
	if len(hello.SupportedVersions) > 0 {
		version = hello.SupportedVersions[0]
	}

	// Marshal arrays as JSON
	ciphers, _ := json.Marshal(hello.CipherSuites)
	curves, _ := json.Marshal(hello.SupportedCurves)
	points, _ := json.Marshal(hello.SupportedPoints)
	schemes, _ := json.Marshal(hello.SignatureSchemes)
	versions, _ := json.Marshal(hello.SupportedVersions)
	extensions, _ := json.Marshal(hello.Extensions)
	protos, _ := json.Marshal(hello.SupportedProtos)

	return &storage.ClientHelloData{
		ObservationID:      observationID,
		OfferedCiphers:     ciphers,
		SupportedCurves:    curves,
		SupportedPoints:    points,
		SignatureSchemes:   schemes,
		SupportedVersions:  versions,
		Extensions:         extensions,
		SupportedProtos:    protos,
		ServerName:         hello.ServerName,
		ClientHelloVersion: version,
		JA3String:          ja3str,
		JA3Hash:            ja3hash,
		CapturedAt:         time.Now(),
	}
}
