// SPDX-License-Identifier: GPL-3.0-or-later
//
// Pepper - Lightweight mTLS 1.3 configuration management and remote execution orchestrator.
// Copyright (C) 2026 Andres Arriegui
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package protocol

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

// CertFingerprintSHA256 returns the SHA-256 fingerprint of raw DER bytes formatted
// as lowercase colon-separated hex pairs (e.g. "aa:bb:cc:...").
func CertFingerprintSHA256(derBytes []byte) string {
	sum := sha256.Sum256(derBytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// PEMCertFingerprint parses a PEM-encoded X.509 certificate and returns its SHA-256 fingerprint.
func PEMCertFingerprint(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", fmt.Errorf("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse certificate: %w", err)
	}
	return CertFingerprintSHA256(cert.Raw), nil
}

// PEMCSRFingerprint parses a PEM-encoded CSR and returns the SHA-256 fingerprint of its DER bytes.
func PEMCSRFingerprint(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse CSR: %w", err)
	}
	return CertFingerprintSHA256(csr.Raw), nil
}

// NormalizeFingerprint strips colons, hyphens, and whitespace, lowercases the hex string,
// and returns an empty string if the result is not a valid 64-character SHA-256 hex digest.
func NormalizeFingerprint(fp string) string {
	cleaned := strings.NewReplacer(":", "", "-", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(strings.ToLower(fp))
	if len(cleaned) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return ""
	}
	return cleaned
}

// FingerprintsMatch compares two SHA-256 fingerprints in constant time, accepting
// either colon-separated or plain hex notation in any letter case.
func FingerprintsMatch(expected, actual string) bool {
	normExp := NormalizeFingerprint(expected)
	normAct := NormalizeFingerprint(actual)
	if normExp == "" || normAct == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(normExp), []byte(normAct)) == 1
}
