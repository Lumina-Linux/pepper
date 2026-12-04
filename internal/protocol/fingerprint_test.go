package protocol

import (
	"strings"
	"testing"
)

func TestFingerprintHelpers(t *testing.T) {
	raw := []byte("example-der-certificate-bytes")
	fp := CertFingerprintSHA256(raw)

	if strings.Count(fp, ":") != 31 {
		t.Fatalf("expected 31 colons in SHA-256 fingerprint, got %q", fp)
	}

	upper := strings.ToUpper(fp)
	plain := strings.ReplaceAll(fp, ":", "")

	if !FingerprintsMatch(fp, upper) {
		t.Fatalf("expected case-insensitive match for %q vs %q", fp, upper)
	}
	if !FingerprintsMatch(plain, fp) {
		t.Fatalf("expected colon-stripped match for %q vs %q", plain, fp)
	}
	if FingerprintsMatch("not-a-valid-fingerprint", fp) {
		t.Fatal("invalid fingerprint must never match")
	}
	if FingerprintsMatch(strings.Repeat("00", 32), fp) {
		t.Fatal("different fingerprint must not match")
	}
}
