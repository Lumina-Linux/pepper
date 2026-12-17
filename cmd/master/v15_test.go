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
	"bufio"
	"bytes"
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"pepper/internal/jobs"
	"pepper/internal/modules"
	"pepper/internal/protocol"
)

func TestFileCacheMtimeAndInvalidate(t *testing.T) {
	c := newFileCache()
	p := filepath.Join(t.TempDir(), "sample.pps")

	if err := os.WriteFile(p, []byte("v1"), 0644); err != nil {
		t.Fatal(err)
	}
	b1, err := c.ReadFile(p)
	if err != nil || string(b1) != "v1" || c.Len() != 1 {
		t.Fatalf("unexpected initial cache read: %q err=%v len=%d", string(b1), err, c.Len())
	}

	// Rewrite with different length and future mtime to ensure cache refreshes automatically.
	if err := os.WriteFile(p, []byte("version-2"), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(p, future, future)

	b2, err := c.ReadFile(p)
	if err != nil || string(b2) != "version-2" {
		t.Fatalf("expected cache refresh on mtime/size change, got %q err=%v", string(b2), err)
	}

	c.InvalidateAll()
	if c.Len() != 0 {
		t.Fatalf("expected empty cache after InvalidateAll, got %d", c.Len())
	}
}

func TestMetricsEndpoint(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handleMetricsHTTP(rec, req, cfg)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /metrics, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, metric := range []string{
		"pepper_master_info",
		"pepper_connected_minions",
		"pepper_accepted_minions",
		"pepper_pending_csrs",
		"pepper_certs_expiring_soon",
		"pepper_active_jobs",
		"pepper_commands_total",
		"pepper_file_hash_cache_hits_total",
		"pepper_minion_upgrades_total",
		"pepper_goroutines",
	} {
		if !strings.Contains(body, metric) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", metric, body)
		}
	}
}

func TestConfigurableMaxPendingCSRs(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost:     "127.0.0.1",
		CertDir:        certDir,
		MaxPendingCSRs: 2,
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}

	for i, id := range []string{"csr-a", "csr-b", "csr-c"} {
		_, csrPEM := generateTestCSR(t, id)
		req := httptest.NewRequest(http.MethodPost, "/enroll?minion_id="+id, bytes.NewReader(csrPEM))
		req.RemoteAddr = "10.0.0." + string(rune('1'+i)) + ":12345"
		rec := httptest.NewRecorder()
		handleEnrollmentHTTP(rec, req, cfg)

		if i < 2 && rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted for CSR %d (%s), got %d", i, id, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests for 3rd CSR when MaxPendingCSRs=2, got %d", rec.Code)
		}
	}
}

func TestStreamingCLIAndConcurrencyCeiling(t *testing.T) {
	// Reset global job store to isolated temp dir for this test.
	jobStoreMu.Lock()
	prevStore := jobStore
	jobStore = jobs.NewStore(t.TempDir())
	jobStoreMu.Unlock()
	defer func() {
		jobStoreMu.Lock()
		jobStore = prevStore
		jobStoreMu.Unlock()
	}()

	// Create two in-memory pipe-backed minion sessions: "alpha" (slow) and "beta" (fast).
	makePipeSession := func(id string, delay time.Duration) (*MinionSession, func()) {
		masterSide, minionSide := net.Pipe()
		sess := &MinionSession{
			ID:       id,
			Conn:     masterSide,
			Pending:  make(map[string]chan protocol.CommandResponse),
			RespChan: make(chan protocol.CommandResponse, 1),
		}
		go func() {
			r := bufio.NewReader(minionSide)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				var req protocol.CommandRequest
				if err := json.Unmarshal([]byte(line), &req); err != nil {
					continue
				}
				if delay > 0 {
					time.Sleep(delay)
				}
				b, _ := json.Marshal(protocol.CommandResponse{
					RequestID: req.RequestID,
					MinionID:  id,
					Output:    "ok:" + id,
				})
				_, _ = minionSide.Write(append(b, '\n'))
			}
		}()
		go func() {
			r := bufio.NewReader(masterSide)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					sess.closePending()
					return
				}
				var resp protocol.CommandResponse
				if err := json.Unmarshal([]byte(line), &resp); err == nil {
					sess.dispatchResponse(resp)
				}
			}
		}()
		return sess, func() {
			_ = masterSide.Close()
			_ = minionSide.Close()
		}
	}

	slowSess, closeSlow := makePipeSession("stream-alpha", 150*time.Millisecond)
	defer closeSlow()
	fastSess, closeFast := makePipeSession("stream-beta", 0)
	defer closeFast()

	minionsMutex.Lock()
	connectedMinions["stream-alpha"] = slowSess
	connectedMinions["stream-beta"] = fastSess
	minionsMutex.Unlock()
	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, "stream-alpha")
		delete(connectedMinions, "stream-beta")
		minionsMutex.Unlock()
	}()

	cliMaster, cliClient := net.Pipe()
	defer cliClient.Close()

	cfg := MasterConfig{JobsDir: t.TempDir()}
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		handleCLICommand(cliMaster, cfg)
	}()

	_ = json.NewEncoder(cliClient).Encode(protocol.CommandRequest{
		Target:   "stream-*",
		Function: "test.ping",
		Stream:   true,
	})

	dec := json.NewDecoder(cliClient)
	var first, second protocol.CommandResponse
	if err := dec.Decode(&first); err != nil {
		t.Fatalf("failed decoding first streamed response: %v", err)
	}
	if err := dec.Decode(&second); err != nil {
		t.Fatalf("failed decoding second streamed response: %v", err)
	}
	<-cliDone
	// Fast minion ("stream-beta") MUST stream back before slow minion ("stream-alpha").
	if first.MinionID != "stream-beta" || second.MinionID != "stream-alpha" {
		t.Fatalf("expected fast minion first in NDJSON stream, got first=%s second=%s", first.MinionID, second.MinionID)
	}
}

func TestDispatchFileManagedSHA256SkipAndChunkedTransfer(t *testing.T) {
	targetDir := t.TempDir()
	largeTarget := filepath.Join(targetDir, "large.bin")

	// Wire a real modules.ExecuteWithGrains minion over net.Pipe.
	masterSide, minionSide := net.Pipe()
	defer masterSide.Close()
	defer minionSide.Close()

	sess := &MinionSession{
		ID:       "file-node",
		Conn:     masterSide,
		Pending:  make(map[string]chan protocol.CommandResponse),
		RespChan: make(chan protocol.CommandResponse, 1),
	}

	var funcLogMu sync.Mutex
	var calledFuncs []string

	go func() {
		r := bufio.NewReader(minionSide)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req protocol.CommandRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				continue
			}
			funcLogMu.Lock()
			calledFuncs = append(calledFuncs, req.Function)
			funcLogMu.Unlock()

			resp := modules.Execute("file-node", "pepper-minion", "1.5.0", req)
			resp.RequestID = req.RequestID
			b, _ := json.Marshal(resp)
			_, _ = minionSide.Write(append(b, '\n'))
		}
	}()
	go func() {
		r := bufio.NewReader(masterSide)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				sess.closePending()
				return
			}
			var resp protocol.CommandResponse
			if err := json.Unmarshal([]byte(line), &resp); err == nil {
				sess.dispatchResponse(resp)
			}
		}
	}()

	// Create payload > 256 KiB (~300 KiB) so master uses chunked transfer.
	largePayload := bytes.Repeat([]byte("A1B2C3D4"), 38400) // 307,200 bytes > 256 KiB
	args := map[string]string{
		"name":     largeTarget,
		"content":  base64.StdEncoding.EncodeToString(largePayload),
		"encoding": "base64",
	}
	if runtime.GOOS != "windows" {
		args["mode"] = "0644"
	}
	stepReq := protocol.CommandRequest{
		Target:   "file-node",
		Function: "file.managed",
		Args:     args,
	}

	// First run: HASH_MISMATCH -> file.chunk_begin + 2x file.chunk_write + file.chunk_commit
	resp1, err := dispatchFileManagedStep(sess, stepReq, false)
	if err != nil || resp1.Error != "" || resp1.Changes[largeTarget] != "updated" {
		t.Fatalf("first large file.managed failed: resp=%+v err=%v", resp1, err)
	}
	onDisk, err := os.ReadFile(largeTarget)
	if err != nil || !bytes.Equal(onDisk, largePayload) {
		t.Fatalf("large file content mismatch after chunked transfer (err=%v, len=%d)", err, len(onDisk))
	}

	funcLogMu.Lock()
	firstRunFuncs := append([]string(nil), calledFuncs...)
	calledFuncs = nil
	funcLogMu.Unlock()
	if !strings.Contains(strings.Join(firstRunFuncs, ","), "file.chunk_begin") {
		t.Fatalf("expected chunked transfer for >256KiB file, calls=%v", firstRunFuncs)
	}

	// Second run: SHA256 matches -> ONLY file.check_hash should be called (zero payload transfer!)
	hitsBefore := metrics.fileHashHitsTotal.Load()
	resp2, err := dispatchFileManagedStep(sess, stepReq, false)
	if err != nil || resp2.Error != "" || len(resp2.Changes) != 0 {
		t.Fatalf("second run should be no-op hash hit, got resp=%+v err=%v", resp2, err)
	}
	if metrics.fileHashHitsTotal.Load() != hitsBefore+1 {
		t.Fatal("expected fileHashHitsTotal counter to increment on SHA256 match")
	}

	funcLogMu.Lock()
	secondRunFuncs := append([]string(nil), calledFuncs...)
	funcLogMu.Unlock()
	if len(secondRunFuncs) != 1 || secondRunFuncs[0] != "file.check_hash" {
		t.Fatalf("expected only file.check_hash on unchanged file, got calls=%v", secondRunFuncs)
	}
}

func TestMasterDrivenMinionUpgradeEndToEnd(t *testing.T) {
	releasesDir := t.TempDir()
	verDir := filepath.Join(releasesDir, Version)
	if err := os.MkdirAll(verDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Stage a 300 KiB synthetic release binary to exercise multi-chunk mTLS upgrade streaming.
	fakeBinary := bytes.Repeat([]byte("PEPPER-BINARY-1.5.0!"), 15360) // 307,200 bytes
	binPath := filepath.Join(verDir, "pepper-minion-linux-amd64")
	if err := os.WriteFile(binPath, fakeBinary, 0755); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(fakeBinary)
	wantSHA := hex.EncodeToString(wantSum[:])

	masterSide, minionSide := net.Pipe()
	defer masterSide.Close()
	defer minionSide.Close()

	sess := &MinionSession{
		ID:       "upgrade-node",
		Conn:     masterSide,
		Grains:   map[string]any{"pepper_version": "1.4.0", "kernel": "Linux", "arch": "amd64"},
		Pending:  make(map[string]chan protocol.CommandResponse),
		RespChan: make(chan protocol.CommandResponse, 1),
	}

	var receivedBuf bytes.Buffer
	var receivedChunks int
	var receivedExpectedSHA string

	go func() {
		r := bufio.NewReader(minionSide)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req protocol.CommandRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				continue
			}

			var resp protocol.CommandResponse
			resp.MinionID = "upgrade-node"
			resp.RequestID = req.RequestID

			switch req.Function {
			case "__pepper.upgrade_check":
				resp.Output = "READY|1.4.0|/usr/local/bin/pepper-minion"
			case "__pepper.upgrade_begin":
				receivedBuf.Reset()
				receivedChunks = 0
				receivedExpectedSHA = req.Args["sha256"]
				resp.Output = "tx-123"
			case "__pepper.upgrade_chunk":
				raw, err := base64.StdEncoding.DecodeString(req.Args["data"])
				if err != nil {
					resp.Error = err.Error()
				} else {
					receivedBuf.Write(raw)
					receivedChunks++
					resp.Output = "OK"
				}
			case "__pepper.upgrade_commit":
				gotSum := sha256.Sum256(receivedBuf.Bytes())
				gotSHA := hex.EncodeToString(gotSum[:])
				if gotSHA != receivedExpectedSHA {
					resp.Error = "sha256 mismatch"
				} else {
					resp.Output = "Upgraded pepper-minion from v1.4.0 to v" + Version + "; restarting daemon..."
					resp.Changes = map[string]string{"pepper-minion": "v1.4.0 -> v" + Version}
				}
			}

			b, _ := json.Marshal(resp)
			_, _ = minionSide.Write(append(b, '\n'))
		}
	}()
	go func() {
		r := bufio.NewReader(masterSide)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				sess.closePending()
				return
			}
			var resp protocol.CommandResponse
			if err := json.Unmarshal([]byte(line), &resp); err == nil {
				sess.dispatchResponse(resp)
			}
		}
	}()

	cfg := MasterConfig{ReleasesDir: releasesDir}

	// 1. Dry-run (--test) reports planned upgrade without transferring chunks.
	testResp := executeMinionUpgrade(cfg, sess, protocol.CommandRequest{Target: "upgrade-node", Function: "minion.upgrade"}, true)
	if testResp.Error != "" || !strings.Contains(testResp.Output, "[TEST] Would upgrade") {
		t.Fatalf("expected dry-run upgrade output, got: %+v", testResp)
	}
	if receivedChunks != 0 {
		t.Fatalf("dry-run should not transfer chunks, got %d", receivedChunks)
	}

	// 2. Real upgrade streams multi-chunk payload and verifies SHA256 end-to-end.
	realResp := executeMinionUpgrade(cfg, sess, protocol.CommandRequest{Target: "upgrade-node", Function: "minion.upgrade"}, false)
	if realResp.Error != "" || realResp.Changes["pepper-minion"] != "v1.4.0 -> v"+Version {
		t.Fatalf("expected successful upgrade, got: %+v", realResp)
	}
	if receivedChunks < 2 || receivedExpectedSHA != wantSHA || !bytes.Equal(receivedBuf.Bytes(), fakeBinary) {
		t.Fatalf("upgraded payload mismatch: chunks=%d len=%d", receivedChunks, receivedBuf.Len())
	}

	// 3. Up-to-date minion reports no upgrade needed.
	sess.SetGrains(map[string]any{"pepper_version": Version, "kernel": "Linux", "arch": "amd64"})
	upToDateResp := executeMinionUpgrade(cfg, sess, protocol.CommandRequest{Target: "upgrade-node", Function: "minion.upgrade"}, false)
	if upToDateResp.Error != "" || !strings.Contains(upToDateResp.Output, "already running") {
		t.Fatalf("expected already running response, got: %+v", upToDateResp)
	}
}

func TestSetupMasterPKIEd25519AndLegacyRSA(t *testing.T) {
	// 1. Fresh PKI uses Ed25519 for Root CA and server cert.
	certDir := t.TempDir()
	cfg := MasterConfig{MasterHost: "127.0.0.1", CertDir: certDir}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}
	caCert, caKey, err := loadCA(certDir)
	if err != nil {
		t.Fatalf("loadCA(ed25519): %v", err)
	}
	if _, ok := caKey.(ed25519.PrivateKey); !ok {
		t.Fatalf("expected fresh CA key to be ed25519.PrivateKey, got %T", caKey)
	}
	if _, ok := caCert.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatalf("expected fresh CA cert public key to be ed25519.PublicKey, got %T", caCert.PublicKey)
	}

	// 2. Existing legacy RSA Root CA still loads and signs new Ed25519 server certs seamlessly.
	legacyDir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Legacy RSA CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTmpl, &caTmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0644)
	_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), 0600)

	legacyCfg := MasterConfig{MasterHost: "127.0.0.1", CertDir: legacyDir}
	if err := setupMasterPKI(legacyCfg); err != nil {
		t.Fatalf("setupMasterPKI with legacy RSA CA failed: %v", err)
	}
	_, loadedRSA, err := loadCA(legacyDir)
	if err != nil {
		t.Fatalf("loadCA(legacy RSA): %v", err)
	}
	if _, ok := loadedRSA.(*rsa.PrivateKey); !ok {
		t.Fatalf("expected legacy RSA CA key to remain *rsa.PrivateKey, got %T", loadedRSA)
	}
}
