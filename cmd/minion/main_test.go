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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestComputeReconnectDelayBackoffAndJitter(t *testing.T) {
	// Zero jitter verifies exact exponential curve 2s -> 4s -> 8s -> 16s -> 32s -> 60s cap.
	expected := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		60 * time.Second,
		60 * time.Second,
	}
	for i, want := range expected {
		if got := computeReconnectDelay(i, 0); got != want {
			t.Fatalf("attempt %d: expected %v, got %v", i, want, got)
		}
	}

	// ±30% jitter bounds at attempt 5 (60s base -> 42s..78s).
	if got := computeReconnectDelay(5, -1.0); got != 42*time.Second {
		t.Fatalf("expected 42s at -1 jitter, got %v", got)
	}
	if got := computeReconnectDelay(5, 1.0); got != 78*time.Second {
		t.Fatalf("expected 78s at +1 jitter, got %v", got)
	}

	// Random delay helper stays within [1.4s, 2.6s] for attempt 0.
	for i := 0; i < 20; i++ {
		d := nextReconnectDelay(0)
		if d < 1400*time.Millisecond || d > 2600*time.Millisecond {
			t.Fatalf("nextReconnectDelay(0) out of ±30%% jitter bounds: %v", d)
		}
	}
}

func TestMinionUpgradeManager(t *testing.T) {
	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "pepper-minion")
	if err := os.WriteFile(fakeExe, []byte("old-binary-v1.4.0"), 0755); err != nil {
		t.Fatal(err)
	}

	restarted := make(chan string, 1)
	smokeErr := error(nil)
	um := &upgradeManager{
		sessions: make(map[string]*stagedBinaryUpgrade),
		resolveExe: func() (string, error) {
			return fakeExe, nil
		},
		restartFn: func(exePath string) {
			restarted <- exePath
		},
		smokeTest: func(tmpPath, binaryName, targetVersion string) error {
			return smokeErr
		},
	}

	// 1. Disabled by default (allow_self_upgrade=false)
	resp, _ := um.handleUpgradeRequest("web-01", false, "1.4.0", protocol.CommandRequest{Function: "__pepper.upgrade_check"})
	if resp.Error == "" || !strings.Contains(resp.Error, "disabled") {
		t.Fatalf("expected self-upgrade disabled error, got: %+v", resp)
	}

	// 2. Ready check succeeds when allow_self_upgrade=true
	resp, _ = um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{Function: "__pepper.upgrade_check"})
	if resp.Error != "" || !strings.HasPrefix(resp.Output, "READY|1.4.0|") {
		t.Fatalf("expected READY response, got: %+v", resp)
	}

	// 3. Reject SHA256 mismatch and leave original binary untouched
	payload := []byte("new-binary-v1.5.0-chunk1-chunk2")
	sum := sha256.Sum256(payload)
	validSHA := hex.EncodeToString(sum[:])

	badBegin, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_begin",
		Args:     map[string]string{"binary": "pepper-minion", "target_version": "1.5.0", "sha256": strings.Repeat("0", 64)},
	})
	if badBegin.Error != "" {
		t.Fatalf("begin failed: %+v", badBegin)
	}
	_, _ = um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_chunk",
		Args:     map[string]string{"transfer_id": badBegin.Output, "index": "0", "data": base64.StdEncoding.EncodeToString(payload)},
	})
	badCommit, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_commit",
		Args:     map[string]string{"transfer_id": badBegin.Output},
	})
	if !strings.Contains(badCommit.Error, "SHA256 mismatch") {
		t.Fatalf("expected SHA256 mismatch error, got: %+v", badCommit)
	}

	// 4. Reject smoke-test failure without replacing live binary
	smokeErr = fmt.Errorf("exec format error")
	smokeBegin, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_begin",
		Args:     map[string]string{"binary": "pepper-minion", "target_version": "1.5.0", "sha256": validSHA},
	})
	_, _ = um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_chunk",
		Args:     map[string]string{"transfer_id": smokeBegin.Output, "index": "0", "data": base64.StdEncoding.EncodeToString(payload)},
	})
	smokeCommit, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_commit",
		Args:     map[string]string{"transfer_id": smokeBegin.Output},
	})
	if !strings.Contains(smokeCommit.Error, "smoke test failed") {
		t.Fatalf("expected smoke test failure, got: %+v", smokeCommit)
	}
	curBytes, _ := os.ReadFile(fakeExe)
	if string(curBytes) != "old-binary-v1.4.0" {
		t.Fatalf("live binary was modified despite smoke test failure: %q", string(curBytes))
	}

	// 5. Successful multi-chunk upgrade with .prev backup and restart callback
	smokeErr = nil
	okBegin, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_begin",
		Args:     map[string]string{"binary": "pepper-minion", "target_version": "1.5.0", "sha256": validSHA},
	})
	mid := len(payload) / 2
	for i, part := range [][]byte{payload[:mid], payload[mid:]} {
		chResp, _ := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
			Function: "__pepper.upgrade_chunk",
			Args:     map[string]string{"transfer_id": okBegin.Output, "index": fmt.Sprintf("%d", i), "data": base64.StdEncoding.EncodeToString(part)},
		})
		if chResp.Error != "" {
			t.Fatalf("chunk %d failed: %+v", i, chResp)
		}
	}
	okCommit, postSend := um.handleUpgradeRequest("web-01", true, "1.4.0", protocol.CommandRequest{
		Function: "__pepper.upgrade_commit",
		Args:     map[string]string{"transfer_id": okBegin.Output},
	})
	if okCommit.Error != "" || okCommit.Changes["pepper-minion"] != "v1.4.0 -> v1.5.0" {
		t.Fatalf("expected clean upgrade commit, got: %+v", okCommit)
	}
	if postSend == nil {
		t.Fatal("expected postSend restart callback for pepper-minion upgrade")
	}
	postSend()

	select {
	case p := <-restarted:
		if p != fakeExe {
			t.Fatalf("expected restart for %s, got %s", fakeExe, p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for restart callback")
	}

	newBytes, _ := os.ReadFile(fakeExe)
	if string(newBytes) != string(payload) {
		t.Fatalf("upgraded binary content mismatch: got %q", string(newBytes))
	}
	prevBytes, err := os.ReadFile(fakeExe + ".prev")
	if err != nil || string(prevBytes) != "old-binary-v1.4.0" {
		t.Fatalf("expected .prev backup with old content, got err=%v data=%q", err, string(prevBytes))
	}
	if _, err := os.Stat(upgradeMarkerPath(fakeExe)); err != nil {
		t.Fatalf("expected .upgrade-pending rollback sentinel to be written: %v", err)
	}
}

func TestUpgradeRollbackWatchdog(t *testing.T) {
	// Case 1: confirm() clears sentinel and does NOT roll back.
	dir1 := t.TempDir()
	exe1 := filepath.Join(dir1, "pepper-minion")
	_ = os.WriteFile(exe1, []byte("new-v1.5.1"), 0755)
	_ = os.WriteFile(exe1+".prev", []byte("old-v1.5.0"), 0755)
	if err := writePendingUpgradeMarker(exe1, "1.5.0", "1.5.1"); err != nil {
		t.Fatal(err)
	}

	restarted1 := make(chan string, 1)
	confirm1 := startUpgradeRollbackWatchdog(exe1, 2*time.Second, func(p string) {
		restarted1 <- p
	})
	confirm1()
	if _, err := os.Stat(upgradeMarkerPath(exe1)); !os.IsNotExist(err) {
		t.Fatal("expected sentinel to be removed after confirm()")
	}
	got1, _ := os.ReadFile(exe1)
	if string(got1) != "new-v1.5.1" {
		t.Fatalf("expected upgraded binary to remain after confirm(), got %q", string(got1))
	}

	// Case 2: timeout fires without confirm() -> restores .prev and calls restartFn.
	dir2 := t.TempDir()
	exe2 := filepath.Join(dir2, "pepper-minion")
	_ = os.WriteFile(exe2, []byte("broken-v1.5.1"), 0755)
	_ = os.WriteFile(exe2+".prev", []byte("good-v1.5.0"), 0755)
	if err := writePendingUpgradeMarker(exe2, "1.5.0", "1.5.1"); err != nil {
		t.Fatal(err)
	}

	restarted2 := make(chan string, 1)
	_ = startUpgradeRollbackWatchdog(exe2, 1200*time.Millisecond, func(p string) {
		restarted2 <- p
	})

	select {
	case p := <-restarted2:
		if p != exe2 {
			t.Fatalf("expected restart for %s, got %s", exe2, p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for automatic rollback restart")
	}
	got2, _ := os.ReadFile(exe2)
	if string(got2) != "good-v1.5.0" {
		t.Fatalf("expected automatic rollback to restore good-v1.5.0, got %q", string(got2))
	}
	if _, err := os.Stat(upgradeMarkerPath(exe2)); !os.IsNotExist(err) {
		t.Fatal("expected sentinel to be removed after rollback")
	}

	// Case 3: crash-loop (attempts > upgradeMaxBootAttempts) triggers immediate rollback.
	dir3 := t.TempDir()
	exe3 := filepath.Join(dir3, "pepper-minion")
	_ = os.WriteFile(exe3, []byte("crashing-v1.5.1"), 0755)
	_ = os.WriteFile(exe3+".prev", []byte("stable-v1.5.0"), 0755)
	markerBytes, _ := json.Marshal(pendingUpgradeMarker{
		FromVersion: "1.5.0",
		ToVersion:   "1.5.1",
		BackupPath:  exe3 + ".prev",
		CreatedAt:   time.Now().UTC(),
		Attempts:    upgradeMaxBootAttempts,
	})
	_ = os.WriteFile(upgradeMarkerPath(exe3), markerBytes, 0600)

	restarted3 := false
	_ = startUpgradeRollbackWatchdog(exe3, 60*time.Second, func(string) {
		restarted3 = true
	})
	if !restarted3 {
		t.Fatal("expected immediate rollback restart when boot attempts exceeded limit")
	}
	got3, _ := os.ReadFile(exe3)
	if string(got3) != "stable-v1.5.0" {
		t.Fatalf("expected crash-loop rollback to restore stable-v1.5.0, got %q", string(got3))
	}
}

func TestLoadOrCreatePrivateKeyEd25519AndLegacyRSA(t *testing.T) {
	// 1. Fresh key generation creates Ed25519 PKCS#8 key.
	newPath := filepath.Join(t.TempDir(), "client.key")
	signer, err := loadOrCreatePrivateKey(newPath)
	if err != nil {
		t.Fatalf("loadOrCreatePrivateKey(new): %v", err)
	}
	if _, ok := signer.(ed25519.PrivateKey); !ok {
		t.Fatalf("expected new key to be ed25519.PrivateKey, got %T", signer)
	}
	// Reloading persisted Ed25519 key succeeds.
	reloaded, err := loadOrCreatePrivateKey(newPath)
	if err != nil {
		t.Fatalf("loadOrCreatePrivateKey(reload): %v", err)
	}
	if _, ok := reloaded.(ed25519.PrivateKey); !ok {
		t.Fatalf("expected reloaded key to be ed25519.PrivateKey, got %T", reloaded)
	}

	// 2. Existing legacy RSA PKCS#1 key continues to load seamlessly.
	legacyPath := filepath.Join(t.TempDir(), "legacy.key")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	if err := os.WriteFile(legacyPath, rsaPEM, 0600); err != nil {
		t.Fatal(err)
	}
	legacySigner, err := loadOrCreatePrivateKey(legacyPath)
	if err != nil {
		t.Fatalf("loadOrCreatePrivateKey(legacy RSA): %v", err)
	}
	if _, ok := legacySigner.(*rsa.PrivateKey); !ok {
		t.Fatalf("expected legacy RSA key to load as *rsa.PrivateKey, got %T", legacySigner)
	}
}
