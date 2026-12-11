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

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pepper/internal/config"
	"pepper/internal/protocol"
)

func createTestCAAndSigner(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, []byte) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, caKey, caPEM
}

func TestEnsureCertificatesMasterFingerPinning(t *testing.T) {
	caCert, caKey, caPEM := createTestCAAndSigner(t)
	goodFinger := protocol.CertFingerprintSHA256(caCert.Raw)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var csrBuf [64 * 1024]byte
		n, _ := r.Body.Read(csrBuf[:])
		block, _ := pem.Decode(csrBuf[:n])
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		clientTmpl := x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		clientDER, err := x509.CreateCertificate(rand.Reader, &clientTmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, "sign error", http.StatusInternalServerError)
			return
		}
		clientPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
		_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
			CA:   string(caPEM),
			Cert: string(clientPEM),
		})
	}))
	defer srv.Close()

	// 1. Wrong master_finger MUST abort and leave ca.crt/client.crt unwritten
	badDir := t.TempDir()
	err := ensureCertificates(config.MinionConfig{
		EnrollURL:    srv.URL + "/enroll",
		MinionID:     "web-01",
		CertDir:      badDir,
		MasterFinger: "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
	})
	if err == nil {
		t.Fatal("expected enrollment to fail on master_finger mismatch")
	}
	if _, statErr := os.Stat(filepath.Join(badDir, "ca.crt")); !os.IsNotExist(statErr) {
		t.Fatal("ca.crt must not be saved when master_finger mismatches")
	}

	// 2. Matching master_finger succeeds and writes ca.crt + client.crt
	goodDir := t.TempDir()
	err = ensureCertificates(config.MinionConfig{
		EnrollURL:    srv.URL + "/enroll",
		MinionID:     "web-01",
		CertDir:      goodDir,
		MasterFinger: goodFinger,
	})
	if err != nil {
		t.Fatalf("expected enrollment to succeed with matching master_finger, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(goodDir, "client.crt")); statErr != nil {
		t.Fatalf("expected client.crt to be saved: %v", statErr)
	}
}

func TestCertNeedsRenewal(t *testing.T) {
	caCert, caKey, _ := createTestCAAndSigner(t)
	writeCertWithExpiry := func(after time.Duration) string {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := x509.Certificate{
			SerialNumber: big.NewInt(99),
			Subject:      pkix.Name{CommonName: "web-01"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(after),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "client.crt")
		_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
		return p
	}

	soonPath := writeCertWithExpiry(10 * 24 * time.Hour)
	needs, _, err := certNeedsRenewal(soonPath, 30*24*time.Hour)
	if err != nil || !needs {
		t.Fatalf("expected cert expiring in 10d to need renewal, got needs=%v err=%v", needs, err)
	}

	freshPath := writeCertWithExpiry(300 * 24 * time.Hour)
	needs, _, err = certNeedsRenewal(freshPath, 30*24*time.Hour)
	if err != nil || needs {
		t.Fatalf("expected cert expiring in 300d NOT to need renewal, got needs=%v err=%v", needs, err)
	}
}
