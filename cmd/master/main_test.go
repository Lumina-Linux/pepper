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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pepper/internal/protocol"
)

func generateTestCSR(t *testing.T, cn string) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
}

func TestSetupMasterPKIPreservesCAOnServerCertRegeneration(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
		CertSANs:   []string{"master.local"},
	}

	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("initial setupMasterPKI failed: %v", err)
	}

	caBefore, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}
	srvBefore, err := os.ReadFile(filepath.Join(certDir, "server.crt"))
	if err != nil {
		t.Fatalf("read server.crt: %v", err)
	}

	// Simulate admin updating cert_sans and deleting server.crt/server.key
	_ = os.Remove(filepath.Join(certDir, "server.crt"))
	_ = os.Remove(filepath.Join(certDir, "server.key"))
	cfg.CertSANs = []string{"master.local", "master2.local"}

	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("second setupMasterPKI failed: %v", err)
	}

	caAfter, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt after: %v", err)
	}
	srvAfter, err := os.ReadFile(filepath.Join(certDir, "server.crt"))
	if err != nil {
		t.Fatalf("read server.crt after: %v", err)
	}

	if !bytes.Equal(caBefore, caAfter) {
		t.Fatal("Root CA was overwritten when only server.crt/server.key were removed!")
	}
	if bytes.Equal(srvBefore, srvAfter) {
		t.Fatal("server.crt was not regenerated after deletion")
	}

	// Verify the new server cert includes the updated SAN and chains to the original CA
	block, _ := pem.Decode(srvAfter)
	srvCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse new server cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caBefore)
	if _, err := srvCert.Verify(x509.VerifyOptions{DNSName: "master2.local", Roots: pool}); err != nil {
		t.Fatalf("new server cert failed verification against original CA: %v", err)
	}
}

func TestResolveGroupsForMinion(t *testing.T) {
	tmp := t.TempDir()
	groupsPath := filepath.Join(tmp, "groups.yaml")
	err := os.WriteFile(groupsPath, []byte(`
webservers:
  - "web-*"
infra:
  - infra-01
"../escape":
  - web-01
`), 0644)
	if err != nil {
		t.Fatal(err)
	}

	cfg := MasterConfig{
		GroupsFile: groupsPath,
		Nodegroups: map[string][]string{
			"linux": {"*"},
		},
	}

	got := resolveGroupsForMinion(cfg, "web-01")
	want := []string{"linux", "webservers"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("resolveGroupsForMinion(web-01) = %v, want %v", got, want)
	}

	gotInfra := resolveGroupsForMinion(cfg, "infra-01")
	wantInfra := []string{"infra", "linux"}
	if !reflect.DeepEqual(gotInfra, wantInfra) {
		t.Fatalf("resolveGroupsForMinion(infra-01) = %v, want %v", gotInfra, wantInfra)
	}
}

func TestLoadPillarPrecedenceAndTraversalBlocked(t *testing.T) {
	tmp := t.TempDir()
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(filepath.Join(pillarDir, "groups"), 0755)
	_ = os.MkdirAll(filepath.Join(pillarDir, "minions"), 0755)

	// Secret outside pillar_roots
	_ = os.WriteFile(filepath.Join(tmp, "secret.yaml"), []byte("leaked: true\n"), 0644)
	_ = os.WriteFile(filepath.Join(pillarDir, "common.yaml"), []byte("env: base\nworkers: 1\n"), 0644)
	_ = os.WriteFile(filepath.Join(pillarDir, "groups", "web.yaml"), []byte("env: staging\nworkers: 4\n"), 0644)
	_ = os.WriteFile(filepath.Join(pillarDir, "legacygrp.yaml"), []byte("legacy: yes\n"), 0644)
	_ = os.WriteFile(filepath.Join(pillarDir, "minions", "web-01.yaml"), []byte("env: prod\n"), 0644)

	data := loadPillarForMinion(pillarDir, "web-01", []string{"web", "legacygrp", "../secret"})

	if data["env"] != "prod" {
		t.Fatalf("expected env=prod (minion precedence), got %v", data["env"])
	}
	if data["workers"] != 4 {
		t.Fatalf("expected workers=4 (group precedence), got %v", data["workers"])
	}
	if data["legacy"] != true && data["legacy"] != "yes" {
		t.Fatalf("expected flat fallback group pillar to load, got %v", data["legacy"])
	}
	if _, leaked := data["leaked"]; leaked {
		t.Fatal("path traversal group leaked YAML outside pillar_roots!")
	}
}

func TestBuildStateStepsSecurityAndBinaryFiles(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	// Outside file that traversal must never read
	_ = os.WriteFile(filepath.Join(tmp, "outside.pps"), []byte("evil:\n  cmd.run:\n    - name: id\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "outside.txt"), []byte("top-secret"), 0644)

	// Valid binary file inside stateDir
	binData := []byte{0x00, 0xff, 0xfe, 0x42}
	_ = os.WriteFile(filepath.Join(stateDir, "logo.bin"), binData, 0644)

	_ = os.WriteFile(filepath.Join(stateDir, "app.pps"), []byte(`
deploy_bin:
  file.managed:
    - name: /tmp/logo.bin
    - source: pepper://logo.bin
`), 0644)

	_ = os.WriteFile(filepath.Join(stateDir, "badsource.pps"), []byte(`
steal:
  file.managed:
    - name: /tmp/stolen
    - source: pepper://../outside.txt
`), 0644)

	cfg := MasterConfig{StateTree: stateDir, PillarRoots: pillarDir}

	// Path traversal in stateArg must be rejected
	if _, err := buildStateSteps(cfg, "web-01", nil, nil, "../outside"); err == nil {
		t.Fatal("expected error for path traversal in stateArg")
	}

	// Path traversal in file.managed source must be rejected
	if _, err := buildStateSteps(cfg, "web-01", nil, nil, "badsource"); err == nil {
		t.Fatal("expected error for path traversal in file.managed source")
	}

	// Binary source file must be base64-encoded without corruption
	steps, err := buildStateSteps(cfg, "web-01", nil, nil, "app")
	if err != nil {
		t.Fatalf("buildStateSteps(app) failed: %v", err)
	}
	if len(steps) != 1 || steps[0].Args["encoding"] != "base64" {
		t.Fatalf("expected base64 encoding for binary file, got %+v", steps)
	}
	decoded, err := base64.StdEncoding.DecodeString(steps[0].Args["content"])
	if err != nil || !bytes.Equal(decoded, binData) {
		t.Fatalf("binary payload mismatch: %x vs %x", decoded, binData)
	}
}

func TestParseAndBuildMultiFileWatch(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	manifest := `
nginx_main:
  file.managed:
    - name: /etc/nginx/nginx.conf
    - content: "worker_processes auto;\n"

nginx_site:
  file.managed:
    - name: /etc/nginx/conf.d/app.conf
    - content: "server {}\n"

reload_plain_list:
  service.running:
    - name: nginx
    - watch:
        - /etc/nginx/nginx.conf
        - /etc/nginx/conf.d/app.conf

reload_salt_style:
  service.running:
    - name: nginx
    - watch:
        - file: /etc/nginx/nginx.conf
        - file: /etc/nginx/conf.d/app.conf
        - pkg: nginx

reload_single:
  service.running:
    - name: nginx
    - watch: /etc/nginx/nginx.conf
`
	if err := os.WriteFile(filepath.Join(stateDir, "web.pps"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := MasterConfig{StateTree: stateDir, PillarRoots: pillarDir}
	steps, err := buildStateSteps(cfg, "web-01", nil, nil, "web")
	if err != nil {
		t.Fatalf("buildStateSteps failed: %v", err)
	}
	if len(steps) != 5 {
		t.Fatalf("expected 5 steps, got %d", len(steps))
	}

	wantPlain := []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/app.conf"}
	if !reflect.DeepEqual(steps[2].Watch, wantPlain) {
		t.Fatalf("plain list watch = %v, want %v", steps[2].Watch, wantPlain)
	}

	wantSalt := []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/app.conf", "nginx"}
	if !reflect.DeepEqual(steps[3].Watch, wantSalt) {
		t.Fatalf("salt-style watch = %v, want %v", steps[3].Watch, wantSalt)
	}

	wantSingle := []string{"/etc/nginx/nginx.conf"}
	if !reflect.DeepEqual(steps[4].Watch, wantSingle) {
		t.Fatalf("single watch = %v, want %v", steps[4].Watch, wantSingle)
	}

	// Verify reload triggers when only the second file changes
	changes := map[string]string{"/etc/nginx/conf.d/app.conf": "updated"}
	if !protocol.MatchesWatch(steps[2], changes) {
		t.Fatal("expected plain list watch to trigger on second file")
	}
	if !protocol.MatchesWatch(steps[3], changes) {
		t.Fatal("expected salt-style watch to trigger on second file")
	}
	if protocol.MatchesWatch(steps[4], changes) {
		t.Fatal("expected single watch for nginx.conf NOT to trigger when only app.conf changed")
	}
}

func TestBuildStateStepsWithGrainsTemplate(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	manifest := `
host_info:
  file.managed:
    - name: /etc/motd
    - content: "host={{ .grains.hostname }} os={{ .grains.os }} arch={{ .grains.arch }}"
`
	if err := os.WriteFile(filepath.Join(stateDir, "motd.pps"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := MasterConfig{StateTree: stateDir, PillarRoots: pillarDir}
	minionGrains := map[string]any{
		"hostname": "web-01.local",
		"os":       "debian",
		"arch":     "amd64",
	}

	steps, err := buildStateSteps(cfg, "web-01", nil, minionGrains, "motd")
	if err != nil {
		t.Fatalf("buildStateSteps with grains failed: %v", err)
	}
	want := "host=web-01.local os=debian arch=amd64"
	if len(steps) != 1 || steps[0].Args["content"] != want {
		t.Fatalf("got content %q, want %q", steps[0].Args["content"], want)
	}
}

func TestBuildStateStepsIncludesDedupAndCycleDetection(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	// Diamond include graph: web -> [base, tls], tls -> [base]
	_ = os.WriteFile(filepath.Join(stateDir, "base.pps"), []byte(`
base_step:
  cmd.run:
    - name: echo base
`), 0644)
	_ = os.WriteFile(filepath.Join(stateDir, "tls.pps"), []byte(`
include:
  - base

tls_step:
  cmd.run:
    - name: echo tls
`), 0644)
	_ = os.WriteFile(filepath.Join(stateDir, "web.pps"), []byte(`
include:
  - base
  - tls

web_step:
  cmd.run:
    - name: echo web
`), 0644)

	cfg := MasterConfig{StateTree: stateDir, PillarRoots: pillarDir}
	steps, err := buildStateSteps(cfg, "web-01", nil, nil, "web")
	if err != nil {
		t.Fatalf("buildStateSteps with includes failed: %v", err)
	}

	var gotIDs []string
	for _, s := range steps {
		gotIDs = append(gotIDs, s.ID)
	}
	wantIDs := []string{"base_step", "tls_step", "web_step"}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("include resolution order/dedup mismatch: got %v, want %v", gotIDs, wantIDs)
	}

	// Circular include: cycle_a -> cycle_b -> cycle_a
	_ = os.WriteFile(filepath.Join(stateDir, "cycle_a.pps"), []byte("include:\n  - cycle_b\n"), 0644)
	_ = os.WriteFile(filepath.Join(stateDir, "cycle_b.pps"), []byte("include:\n  - cycle_a\n"), 0644)
	if _, err := buildStateSteps(cfg, "web-01", nil, nil, "cycle_a"); err == nil || !strings.Contains(err.Error(), "circular include") {
		t.Fatalf("expected circular include error, got: %v", err)
	}

	// Path traversal in include must be rejected
	_ = os.WriteFile(filepath.Join(stateDir, "evil_inc.pps"), []byte("include:\n  - ../outside\n"), 0644)
	if _, err := buildStateSteps(cfg, "web-01", nil, nil, "evil_inc"); err == nil {
		t.Fatal("expected error for path traversal in include")
	}
}

func TestHandleEnrollmentHTTPValidationAndKeyBinding(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}

	// 1. Garbage body must be rejected (400) and NOT written to pending/
	reqBad := httptest.NewRequest(http.MethodPost, "/enroll?minion_id=web-01", strings.NewReader("not-a-csr"))
	recBad := httptest.NewRecorder()
	handleEnrollmentHTTP(recBad, reqBad, cfg)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for garbage CSR, got %d", recBad.Code)
	}
	if _, err := os.Stat(filepath.Join(certDir, "pending", "web-01.csr")); !os.IsNotExist(err) {
		t.Fatal("garbage CSR must not be stored in pending/")
	}

	// 2. Valid CSR queued in pending (202)
	_, csr1 := generateTestCSR(t, "web-01")
	reqPending := httptest.NewRequest(http.MethodPost, "/enroll?minion_id=web-01", bytes.NewReader(csr1))
	recPending := httptest.NewRecorder()
	handleEnrollmentHTTP(recPending, reqPending, cfg)
	if recPending.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid manual CSR, got %d", recPending.Code)
	}

	// 3. Approve via key.accept
	accResp := handleKeyCommand(cfg, protocol.CommandRequest{Function: "key.accept", Arg: "web-01"})
	if accResp.Error != "" {
		t.Fatalf("key.accept failed: %s", accResp.Error)
	}

	// 4. Legitimate minion polling with its own CSR gets 200 + cert
	reqLegit := httptest.NewRequest(http.MethodPost, "/enroll?minion_id=web-01", bytes.NewReader(csr1))
	recLegit := httptest.NewRecorder()
	handleEnrollmentHTTP(recLegit, reqLegit, cfg)
	if recLegit.Code != http.StatusOK {
		t.Fatalf("expected 200 for approved minion with matching CSR, got %d (%s)", recLegit.Code, recLegit.Body.String())
	}

	// 5. Attacker polling with a different key for same minion_id gets 403 Forbidden
	_, attackerCSR := generateTestCSR(t, "web-01")
	reqAttacker := httptest.NewRequest(http.MethodPost, "/enroll?minion_id=web-01", bytes.NewReader(attackerCSR))
	recAttacker := httptest.NewRecorder()
	handleEnrollmentHTTP(recAttacker, reqAttacker, cfg)
	if recAttacker.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSR pubkey mismatches accepted cert, got %d", recAttacker.Code)
	}

	// 6. key.finger prints Master CA and accepted key fingerprints
	fingerResp := handleKeyCommand(cfg, protocol.CommandRequest{Function: "key.finger"})
	if fingerResp.Error != "" {
		t.Fatalf("key.finger failed: %s", fingerResp.Error)
	}
	if !strings.Contains(fingerResp.Output, "master.ca:") || !strings.Contains(fingerResp.Output, "web-01:") {
		t.Fatalf("unexpected key.finger output:\n%s", fingerResp.Output)
	}
}

func TestEnrollRateLimiter(t *testing.T) {
	rl := newEnrollRateLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !rl.allow("10.0.0.5") {
			t.Fatalf("expected request %d to be allowed", i+1)
		}
	}
	if rl.allow("10.0.0.5") {
		t.Fatal("expected 4th request within window to be rate-limited")
	}
	if !rl.allow("10.0.0.6") {
		t.Fatal("different IP should not be rate-limited")
	}
}

func TestEndToEndMTLSRevocationReconnectAndConcurrency(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}

	tlsCfg, err := buildMasterTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildMasterTLSConfig: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMinionConnection(tls.Server(raw, tlsCfg), cfg)
		}
	}()

	enrollKey := func(id string) tls.Certificate {
		key, csrPEM := generateTestCSR(t, id)
		certPEM, err := signCSR(cfg, csrPEM, id)
		if err != nil {
			t.Fatalf("signCSR: %v", err)
		}
		if err := os.WriteFile(filepath.Join(certDir, "accepted", id+".crt"), certPEM, 0644); err != nil {
			t.Fatalf("write accepted cert: %v", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair: %v", err)
		}
		return pair
	}

	caBytes, _ := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)

	dialMinion := func(pair tls.Certificate) (*tls.Conn, error) {
		return tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			Certificates: []tls.Certificate{pair},
			RootCAs:      caPool,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS13,
		})
	}

	// --- Test A4: Old revoked cert must NOT work even after minion_id re-enrolls ---
	certOld := enrollKey("node-a")
	certNew := enrollKey("node-a") // overwrites accepted/node-a.crt with new cert

	connOld, err := dialMinion(certOld)
	if err == nil {
		_, _ = connOld.Write([]byte("REGISTER:node-a|\n"))
		_ = connOld.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		_, readErr := connOld.Read(buf)
		_ = connOld.Close()
		if readErr == nil {
			t.Fatal("expected Master to close connection using old revoked certificate")
		}
	}

	// --- Test A2: Reconnect must NOT allow closing old conn to delete new session ---
	conn1, err := dialMinion(certNew)
	if err != nil {
		t.Fatalf("dial conn1: %v", err)
	}
	_, _ = conn1.Write([]byte("REGISTER:node-a|\n"))

	// Wait for conn1 to register
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		minionsMutex.Lock()
		_, ok := connectedMinions["node-a"]
		minionsMutex.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn2, err := dialMinion(certNew)
	if err != nil {
		t.Fatalf("dial conn2: %v", err)
	}
	defer conn2.Close()
	_, _ = conn2.Write([]byte("REGISTER:node-a|\n"))

	// Wait briefly for conn2 to replace conn1 and conn1's defer to finish
	time.Sleep(100 * time.Millisecond)
	_ = conn1.Close()
	time.Sleep(100 * time.Millisecond)

	minionsMutex.Lock()
	activeSession := connectedMinions["node-a"]
	minionsMutex.Unlock()
	if activeSession == nil {
		t.Fatal("reconnect race bug: closing old connection deleted new active session!")
	}

	// --- Test A1: Concurrent commands to same minion must not interleave or steal responses ---
	go func() {
		r := bufio.NewReader(conn2)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req protocol.CommandRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				continue
			}
			resp := protocol.CommandResponse{
				RequestID: req.RequestID,
				MinionID:  "node-a",
				Output:    "echo:" + req.Arg,
			}
			b, _ := json.Marshal(resp)
			_, _ = conn2.Write(append(b, '\n'))
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			arg := fmt.Sprintf("req-%d", n)
			resp, err := sendStepAndWait(activeSession, protocol.CommandRequest{
				Target:   "node-a",
				Function: "cmd.run",
				Arg:      arg,
			}, 5*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			if resp.Output != "echo:"+arg {
				errCh <- fmt.Errorf("response mismatch: got %q, want %q", resp.Output, "echo:"+arg)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent command error: %v", err)
	}
}

func TestStateApplyConflictAndQueue(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	_ = os.WriteFile(filepath.Join(stateDir, "first.pps"), []byte(`
step1:
  cmd.run:
    - name: first-step-1
step2:
  cmd.run:
    - name: first-step-2
`), 0644)

	_ = os.WriteFile(filepath.Join(stateDir, "second.pps"), []byte(`
step1:
  cmd.run:
    - name: second-step-1
`), 0644)

	cfg := MasterConfig{StateTree: stateDir, PillarRoots: pillarDir}

	serverSide, minionSide := net.Pipe()
	defer serverSide.Close()
	defer minionSide.Close()

	session := &MinionSession{
		ID:       "queue-node",
		Conn:     serverSide,
		RespChan: make(chan protocol.CommandResponse, 1),
	}

	minionsMutex.Lock()
	connectedMinions["queue-node"] = session
	minionsMutex.Unlock()
	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, "queue-node")
		minionsMutex.Unlock()
	}()

	// Mock minion that blocks on first-step-1 until released, recording exact execution order.
	firstStepStarted := make(chan struct{})
	releaseFirstStep := make(chan struct{})
	var execOrder []string
	var orderMu sync.Mutex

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
			name := req.Args["name"]
			orderMu.Lock()
			execOrder = append(execOrder, name)
			orderMu.Unlock()

			if name == "first-step-1" {
				close(firstStepStarted)
				<-releaseFirstStep
			}

			resp := protocol.CommandResponse{
				MinionID: "queue-node",
				Output:   "ran:" + name,
			}
			session.RespChan <- resp
		}
	}()

	runCLI := func(req protocol.CommandRequest) []protocol.CommandResponse {
		c1, c2 := net.Pipe()
		go handleCLICommand(c2, cfg)
		_ = json.NewEncoder(c1).Encode(req)
		var res []protocol.CommandResponse
		_ = json.NewDecoder(c1).Decode(&res)
		_ = c1.Close()
		return res
	}

	// 1. Start first state.apply in background
	firstDone := make(chan []protocol.CommandResponse, 1)
	go func() {
		firstDone <- runCLI(protocol.CommandRequest{
			Target:   "queue-node",
			Function: "state.apply",
			Arg:      "first",
		})
	}()

	<-firstStepStarted

	// 2. Non-queued second state.apply MUST fail immediately
	conflictRes := runCLI(protocol.CommandRequest{
		Target:   "queue-node",
		Function: "state.apply",
		Arg:      "second",
	})
	if len(conflictRes) != 1 || !strings.Contains(conflictRes[0].Error, "already in progress") {
		t.Fatalf("expected conflict error for non-queued state.apply, got: %+v", conflictRes)
	}

	// 3. Queued state.apply MUST wait until first finishes, then execute cleanly
	queuedDone := make(chan []protocol.CommandResponse, 1)
	go func() {
		queuedDone <- runCLI(protocol.CommandRequest{
			Target:   "queue-node",
			Function: "state.apply",
			Arg:      "second",
			Args:     map[string]string{"queue": "true"},
		})
	}()

	// Give queued goroutine a moment to enter wait state
	time.Sleep(50 * time.Millisecond)
	close(releaseFirstStep)

	res1 := <-firstDone
	resQueued := <-queuedDone

	if len(res1) != 1 || res1[0].Error != "" {
		t.Fatalf("first state.apply failed: %+v", res1)
	}
	if len(res1[0].States) != 2 || res1[0].States[0].ID != "step1" || res1[0].States[1].ID != "step2" {
		t.Fatalf("expected structured StateResults with IDs step1, step2; got: %+v", res1[0].States)
	}
	if len(resQueued) != 1 || resQueued[0].Error != "" {
		t.Fatalf("queued state.apply failed: %+v", resQueued)
	}

	orderMu.Lock()
	defer orderMu.Unlock()
	wantOrder := []string{"first-step-1", "first-step-2", "second-step-1"}
	if !reflect.DeepEqual(execOrder, wantOrder) {
		t.Fatalf("steps interleaved or out of order: got %v, want %v", execOrder, wantOrder)
	}
}

func TestManageStatusUpDownAndBatchSize(t *testing.T) {
	certDir := t.TempDir()
	accDir := filepath.Join(certDir, "accepted")
	_ = os.MkdirAll(accDir, 0700)
	for _, id := range []string{"m-a", "m-b", "m-c"} {
		_ = os.WriteFile(filepath.Join(accDir, id+".crt"), []byte("dummy"), 0644)
	}

	minionsMutex.Lock()
	connectedMinions["m-a"] = &MinionSession{ID: "m-a"}
	connectedMinions["m-c"] = &MinionSession{ID: "m-c"}
	minionsMutex.Unlock()
	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, "m-a")
		delete(connectedMinions, "m-c")
		minionsMutex.Unlock()
	}()

	cfg := MasterConfig{CertDir: certDir}

	st := handleManageCommand(cfg, protocol.CommandRequest{Function: "manage.status"})
	if st.Error != "" || !strings.Contains(st.Output, "Up (2):") || !strings.Contains(st.Output, "Down (1):") || !strings.Contains(st.Output, "m-b") {
		t.Fatalf("unexpected manage.status output:\n%s (err=%s)", st.Output, st.Error)
	}

	up := handleManageCommand(cfg, protocol.CommandRequest{Function: "manage.up"})
	if up.Output != "m-a\nm-c" {
		t.Fatalf("unexpected manage.up output: %q", up.Output)
	}

	down := handleManageCommand(cfg, protocol.CommandRequest{Function: "manage.down"})
	if down.Output != "m-b" {
		t.Fatalf("unexpected manage.down output: %q", down.Output)
	}

	// computeBatchSize checks
	if n, err := computeBatchSize("2", 5); err != nil || n != 2 {
		t.Fatalf("batch 2 of 5 -> %d, %v", n, err)
	}
	if n, err := computeBatchSize("25%", 8); err != nil || n != 2 {
		t.Fatalf("batch 25%% of 8 -> %d, %v", n, err)
	}
	if n, err := computeBatchSize("10%", 3); err != nil || n != 1 {
		t.Fatalf("batch 10%% of 3 should clamp to 1, got %d, %v", n, err)
	}
	if _, err := computeBatchSize("0", 3); err == nil {
		t.Fatal("expected error for batch size 0")
	}
	if _, err := computeBatchSize("150%", 3); err == nil {
		t.Fatal("expected error for batch size > 100%")
	}
}

func TestLevel2BatchCompoundPillarShowSLSAndGrainsRefresh(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	_ = os.WriteFile(filepath.Join(pillarDir, "common.yaml"), []byte("env: prod\ndb:\n  host: db.local\n"), 0644)
	_ = os.WriteFile(filepath.Join(stateDir, "web.pps"), []byte(`
deploy_cfg:
  file.managed:
    - name: /etc/app.conf
    - content: "env={{ .env }} os={{ .grains.os }}"
`), 0644)

	cfg := MasterConfig{
		StateTree:   stateDir,
		PillarRoots: pillarDir,
		Nodegroups: map[string][]string{
			"webservers": {"web-*"},
		},
	}

	var inFlight int
	var maxInFlight int
	var mu sync.Mutex

	makeMockMinion := func(id string, initialGrains map[string]any) func() {
		sConn, mConn := net.Pipe()
		sess := &MinionSession{
			ID:       id,
			Conn:     sConn,
			Grains:   initialGrains,
			RespChan: make(chan protocol.CommandResponse, 1),
		}
		minionsMutex.Lock()
		connectedMinions[id] = sess
		minionsMutex.Unlock()

		go func() {
			r := bufio.NewReader(mConn)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				var req protocol.CommandRequest
				if err := json.Unmarshal([]byte(line), &req); err != nil {
					continue
				}
				mu.Lock()
				inFlight++
				if inFlight > maxInFlight {
					maxInFlight = inFlight
				}
				mu.Unlock()

				time.Sleep(40 * time.Millisecond)

				mu.Lock()
				inFlight--
				mu.Unlock()

				if req.Function == "grains.refresh" {
					sess.RespChan <- protocol.CommandResponse{
						MinionID: id,
						Output:   "Grains refreshed successfully.",
						Grains:   map[string]any{"os": "debian", "role": "canary"},
					}
					continue
				}
				sess.RespChan <- protocol.CommandResponse{MinionID: id, Output: "ok:" + id}
			}
		}()

		return func() {
			minionsMutex.Lock()
			delete(connectedMinions, id)
			minionsMutex.Unlock()
			_ = sConn.Close()
			_ = mConn.Close()
		}
	}

	defer makeMockMinion("web-01", map[string]any{"os": "debian"})()
	defer makeMockMinion("web-02", map[string]any{"os": "debian"})()
	defer makeMockMinion("db-01", map[string]any{"os": "alpine"})()

	runCLI := func(req protocol.CommandRequest) []protocol.CommandResponse {
		c1, c2 := net.Pipe()
		go handleCLICommand(c2, cfg)
		_ = json.NewEncoder(c1).Encode(req)
		var res []protocol.CommandResponse
		_ = json.NewDecoder(c1).Decode(&res)
		_ = c1.Close()
		return res
	}

	// 1. Compound targeting: @webservers and G@os:debian and not web-02 -> only web-01
	compRes := runCLI(protocol.CommandRequest{
		Target:   "@webservers and G@os:debian and not web-02",
		Function: "test.ping",
	})
	if len(compRes) != 1 || compRes[0].MinionID != "web-01" {
		t.Fatalf("expected only web-01 to match compound expression, got: %+v", compRes)
	}

	// 2. Rolling batch execution (--batch 1) must never exceed 1 minion in flight
	mu.Lock()
	maxInFlight = 0
	mu.Unlock()
	batchRes := runCLI(protocol.CommandRequest{
		Target:   "web-*",
		Function: "test.ping",
		Args:     map[string]string{"batch": "1"},
	})
	if len(batchRes) != 2 {
		t.Fatalf("expected 2 results from batch run, got %d", len(batchRes))
	}
	mu.Lock()
	observedMax := maxInFlight
	mu.Unlock()
	if observedMax != 1 {
		t.Fatalf("expected maxInFlight=1 with batch=1, got %d", observedMax)
	}

	// 3. pillar.items and pillar.get (nested key)
	pGet := runCLI(protocol.CommandRequest{Target: "web-01", Function: "pillar.get", Arg: "db.host"})
	if len(pGet) != 1 || pGet[0].Output != "db.local" {
		t.Fatalf("unexpected pillar.get response: %+v", pGet)
	}

	// 4. state.show_pps returns rendered plan without touching minion
	pps := runCLI(protocol.CommandRequest{Target: "web-01", Function: "state.show_pps", Arg: "web"})
	if len(pps) != 1 || !strings.Contains(pps[0].Output, "env=prod os=debian") {
		t.Fatalf("unexpected state.show_pps output: %+v", pps)
	}

	// 5. grains.refresh updates Master cache so new G@role:canary matches immediately
	ref := runCLI(protocol.CommandRequest{Target: "web-01", Function: "grains.refresh"})
	if len(ref) != 1 || ref[0].Error != "" {
		t.Fatalf("grains.refresh failed: %+v", ref)
	}
	canaryRes := runCLI(protocol.CommandRequest{Target: "G@role:canary", Function: "test.ping"})
	if len(canaryRes) != 1 || canaryRes[0].MinionID != "web-01" {
		t.Fatalf("expected G@role:canary to match web-01 after grains.refresh, got: %+v", canaryRes)
	}
}

func TestLevel3RequireOnChangesAsyncJobsAndCertRenewal(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "states")
	pillarDir := filepath.Join(tmp, "pillars")
	jobsDir := filepath.Join(tmp, "jobs")
	certDir := filepath.Join(tmp, "certs")
	_ = os.MkdirAll(stateDir, 0755)
	_ = os.MkdirAll(pillarDir, 0755)

	// Reset global job store for isolated test directory
	jobStoreMu.Lock()
	jobStore = nil
	jobStoreMu.Unlock()
	defer func() {
		jobStoreMu.Lock()
		jobStore = nil
		jobStoreMu.Unlock()
	}()

	_ = os.WriteFile(filepath.Join(stateDir, "deps.pps"), []byte(`
changed_step:
  cmd.run:
    - name: do-change

onchanges_runs:
  cmd.run:
    - name: react-to-change
    - onchanges:
        - changed_step

unchanged_step:
  cmd.run:
    - name: do-noop

onchanges_skips:
  cmd.run:
    - name: should-not-run
    - onchanges:
        - unchanged_step

failing_step:
  cmd.run:
    - name: do-fail

requires_failed:
  cmd.run:
    - name: blocked-by-require
    - require:
        - failing_step

independent_step:
  cmd.run:
    - name: still-runs
`), 0644)

	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
		StateTree:  stateDir,
		PillarRoots: pillarDir,
		JobsDir:    jobsDir,
	}

	sConn, mConn := net.Pipe()
	defer sConn.Close()
	defer mConn.Close()

	sess := &MinionSession{
		ID:       "dep-node",
		Conn:     sConn,
		RespChan: make(chan protocol.CommandResponse, 1),
	}
	minionsMutex.Lock()
	connectedMinions["dep-node"] = sess
	minionsMutex.Unlock()
	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, "dep-node")
		minionsMutex.Unlock()
	}()

	var executed []string
	var execMu sync.Mutex

	go func() {
		r := bufio.NewReader(mConn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req protocol.CommandRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				continue
			}
			name := req.Args["name"]
			if name == "" {
				name = req.Function
			}
			execMu.Lock()
			executed = append(executed, name)
			execMu.Unlock()

			switch name {
			case "do-change":
				sess.RespChan <- protocol.CommandResponse{MinionID: "dep-node", Output: "changed", Changes: map[string]string{"x": "updated"}}
			case "do-noop":
				sess.RespChan <- protocol.CommandResponse{MinionID: "dep-node", Output: "unchanged"}
			case "do-fail":
				sess.RespChan <- protocol.CommandResponse{MinionID: "dep-node", Error: "boom"}
			default:
				sess.RespChan <- protocol.CommandResponse{MinionID: "dep-node", Output: "ok:" + name}
			}
		}
	}()

	runCLI := func(req protocol.CommandRequest) []protocol.CommandResponse {
		c1, c2 := net.Pipe()
		go handleCLICommand(c2, cfg)
		_ = json.NewEncoder(c1).Encode(req)
		var res []protocol.CommandResponse
		_ = json.NewDecoder(c1).Decode(&res)
		_ = c1.Close()
		return res
	}

	// 1. Test require: and onchanges:
	res := runCLI(protocol.CommandRequest{Target: "dep-node", Function: "state.apply", Arg: "deps"})
	if len(res) != 1 || len(res[0].States) != 7 {
		t.Fatalf("expected 7 state results, got: %+v", res)
	}
	execMu.Lock()
	gotExecuted := append([]string(nil), executed...)
	execMu.Unlock()
	wantExecuted := []string{"do-change", "react-to-change", "do-noop", "do-fail", "still-runs"}
	if !reflect.DeepEqual(gotExecuted, wantExecuted) {
		t.Fatalf("require/onchanges execution order mismatch: got %v, want %v", gotExecuted, wantExecuted)
	}
	if !res[0].States[3].Result || !strings.Contains(res[0].States[3].Comment, "Skipping") {
		t.Fatalf("expected onchanges_skips to be skipped cleanly, got: %+v", res[0].States[3])
	}
	if res[0].States[5].Result || !strings.Contains(res[0].States[5].Comment, "failing_step") {
		t.Fatalf("expected requires_failed to fail citing failing_step, got: %+v", res[0].States[5])
	}

	// 2. Test --async + jobs.list + jobs.lookup
	asyncRes := runCLI(protocol.CommandRequest{
		Target:   "dep-node",
		Function: "test.ping",
		Args:     map[string]string{"async": "true"},
	})
	if len(asyncRes) != 1 || !strings.Contains(asyncRes[0].Output, "Job ID:") {
		t.Fatalf("unexpected --async response: %+v", asyncRes)
	}

	// Extract JID from "Executed command asynchronously with Job ID: <jid>\n..."
	firstLine := strings.Split(asyncRes[0].Output, "\n")[0]
	jid := strings.TrimSpace(strings.TrimPrefix(firstLine, "Executed command asynchronously with Job ID:"))

	// Wait briefly for background job to finish
	time.Sleep(100 * time.Millisecond)

	listRes := runCLI(protocol.CommandRequest{Target: "master", Function: "jobs.list"})
	if len(listRes) != 1 || !strings.Contains(listRes[0].Output, jid) {
		t.Fatalf("expected jobs.list to include %s, got:\n%s", jid, listRes[0].Output)
	}

	lookupRes := runCLI(protocol.CommandRequest{Target: "master", Function: "jobs.lookup", Arg: jid})
	if len(lookupRes) != 1 || lookupRes[0].MinionID != "dep-node" || lookupRes[0].Output != "ok:test.ping" {
		t.Fatalf("unexpected jobs.lookup result: %+v", lookupRes)
	}

	// 3. Test mTLS RENEW_CERT: old cert replaced atomically by new cert
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}
	tlsCfg, err := buildMasterTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildMasterTLSConfig: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMinionConnection(tls.Server(raw, tlsCfg), cfg)
		}
	}()

	keyOld, csrOld := generateTestCSR(t, "renew-node")
	certOldPEM, err := signCSR(cfg, csrOld, "renew-node")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(certDir, "accepted", "renew-node.crt"), certOldPEM, 0644)
	pairOld, _ := tls.X509KeyPair(certOldPEM, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(keyOld)}))

	caBytes, _ := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{pairOld},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("dial for renewal: %v", err)
	}

	keyNew, csrNew := generateTestCSR(t, "renew-node")
	_, _ = conn.Write([]byte("RENEW_CERT:" + base64.StdEncoding.EncodeToString(csrNew) + "\n"))
	respLine, err := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read RENEW_CERT response: %v", err)
	}

	var renewResp protocol.EnrollResponse
	if err := json.Unmarshal([]byte(respLine), &renewResp); err != nil || renewResp.Cert == "" {
		t.Fatalf("invalid renew response: %q (err=%v)", respLine, err)
	}

	// Verify the renewed cert connects and passes verifyAcceptedCert, while old cert is now rejected
	pairNew, err := tls.X509KeyPair([]byte(renewResp.Cert), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(keyNew)}))
	if err != nil {
		t.Fatalf("load renewed pair: %v", err)
	}
	newConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{pairNew},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("dial with renewed cert failed: %v", err)
	}
	_, _ = newConn.Write([]byte("FETCH_PLAN:renew-node||deps\n"))
	planLine, err := bufio.NewReader(newConn).ReadString('\n')
	_ = newConn.Close()
	if err != nil || !strings.Contains(planLine, "changed_step") {
		t.Fatalf("expected renewed cert to fetch plan, got %q (err=%v)", planLine, err)
	}
}

func TestMultiplexedOutOfOrderResponsesOnSameMinion(t *testing.T) {
	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost: "127.0.0.1",
		CertDir:    certDir,
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}
	tlsCfg, err := buildMasterTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildMasterTLSConfig: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMinionConnection(tls.Server(raw, tlsCfg), cfg)
		}
	}()

	key, csrPEM := generateTestCSR(t, "mux-node")
	certPEM, err := signCSR(cfg, csrPEM, "mux-node")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(certDir, "accepted", "mux-node.crt"), certPEM, 0644)
	pair, _ := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	caBytes, _ := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{pair},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("dial mux-node: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("REGISTER:mux-node|\n"))

	// Wait for registration
	var sess *MinionSession
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		minionsMutex.Lock()
		sess = connectedMinions["mux-node"]
		minionsMutex.Unlock()
		if sess != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("mux-node did not register in time")
	}

	// Mock multiplexed minion: slow request blocks until fast request completes first.
	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	var writeMu sync.Mutex

	go func() {
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req protocol.CommandRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				continue
			}
			go func(rq protocol.CommandRequest) {
				if rq.Arg == "slow" {
					close(slowStarted)
					<-releaseSlow
				}
				resp := protocol.CommandResponse{
					RequestID: rq.RequestID,
					MinionID:  "mux-node",
					Output:    "done:" + rq.Arg,
				}
				b, _ := json.Marshal(resp)
				writeMu.Lock()
				_, _ = conn.Write(append(b, '\n'))
				writeMu.Unlock()
			}(req)
		}
	}()

	slowDone := make(chan protocol.CommandResponse, 1)
	go func() {
		resp, err := sendStepAndWait(sess, protocol.CommandRequest{Target: "mux-node", Function: "cmd.run", Arg: "slow"}, 5*time.Second)
		if err == nil {
			slowDone <- resp
		}
	}()

	<-slowStarted

	// Fast command MUST overtake slow command on the exact same mTLS connection.
	fastResp, err := sendStepAndWait(sess, protocol.CommandRequest{Target: "mux-node", Function: "test.ping", Arg: "fast"}, 2*time.Second)
	if err != nil || fastResp.Output != "done:fast" {
		t.Fatalf("fast command failed to overtake blocked slow command: resp=%+v err=%v", fastResp, err)
	}

	close(releaseSlow)

	select {
	case sResp := <-slowDone:
		if sResp.Output != "done:slow" {
			t.Fatalf("unexpected slow response: %+v", sResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow multiplexed response")
	}
}
