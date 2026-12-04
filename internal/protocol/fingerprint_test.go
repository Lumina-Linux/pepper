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
