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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"pepper/internal/jobs"
	"pepper/internal/protocol"
)

// TestScaleBenchmark connects N real Ed25519 mTLS 1.3 simulated minions to a live
// pepper-master listener over loopback TCP and measures handshake throughput,
// heap memory, goroutine count, and full-fleet NDJSON-streamed `test.ping` latency.
//
// Run explicitly with:
//
//	PEPPER_SCALE_BENCH=1 go test -v -run TestScaleBenchmark ./cmd/master
//	PEPPER_SCALE_BENCH=1 PEPPER_BENCH_MINIONS=1000 go test -v -run TestScaleBenchmark ./cmd/master
func TestScaleBenchmark(t *testing.T) {
	if os.Getenv("PEPPER_SCALE_BENCH") == "" {
		t.Skip("set PEPPER_SCALE_BENCH=1 to run the synthetic mTLS 1.3 fleet scale benchmark")
	}

	numMinions := 1000
	if raw := os.Getenv("PEPPER_BENCH_MINIONS"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			numMinions = n
		}
	}

	// Silence slog during high-volume connect/disconnect so stdout doesn't dominate timings.
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prevLogger)

	// Isolate global job store and minion registry for the benchmark.
	jobStoreMu.Lock()
	prevStore := jobStore
	jobStore = jobs.NewStore(t.TempDir())
	jobStoreMu.Unlock()
	defer func() {
		jobStoreMu.Lock()
		jobStore = prevStore
		jobStoreMu.Unlock()
	}()

	certDir := t.TempDir()
	cfg := MasterConfig{
		MasterHost:       "127.0.0.1",
		CertDir:          certDir,
		JobsDir:          t.TempDir(),
		HeartbeatSeconds: -1, // disable background heartbeat noise during tight timing
	}
	if err := setupMasterPKI(cfg); err != nil {
		t.Fatalf("setupMasterPKI: %v", err)
	}

	tlsCfg, err := buildMasterTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildMasterTLSConfig: %v", err)
	}

	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)

	// Pre-issue Ed25519 client certificates for all N minions.
	type minionCred struct {
		id   string
		pair tls.Certificate
	}
	creds := make([]minionCred, numMinions)
	certGenStart := time.Now()
	for i := 0; i < numMinions; i++ {
		id := fmt.Sprintf("bench-%04d", i)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: id},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
		certPEM, err := signCSR(cfg, csrPEM, id)
		if err != nil {
			t.Fatalf("signCSR(%s): %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(certDir, "accepted", id+".crt"), certPEM, 0644); err != nil {
			t.Fatal(err)
		}
		keyPEM, err := marshalEd25519KeyPEM(priv)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		creds[i] = minionCred{id: id, pair: pair}
	}
	certGenDur := time.Since(certGenStart)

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

	grainsB64 := base64.StdEncoding.EncodeToString([]byte(`{"os":"debian","kernel":"Linux","arch":"amd64","pepper_version":"1.5.1"}`))

	var connsMu sync.Mutex
	conns := make([]net.Conn, 0, numMinions)
	defer func() {
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	// Dial and register all N minions concurrently (capped at 128 dial workers so OS backlog stays happy).
	connectStart := time.Now()
	dialSem := make(chan struct{}, 128)
	var dialWG sync.WaitGroup
	errCh := make(chan error, numMinions)

	for _, c := range creds {
		dialWG.Add(1)
		go func(cred minionCred) {
			defer dialWG.Done()
			dialSem <- struct{}{}
			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				Certificates: []tls.Certificate{cred.pair},
				RootCAs:      caPool,
				ServerName:   "localhost",
				MinVersion:   tls.VersionTLS13,
			})
			<-dialSem
			if err != nil {
				errCh <- fmt.Errorf("dial %s: %w", cred.id, err)
				return
			}

			connsMu.Lock()
			conns = append(conns, conn)
			connsMu.Unlock()

			regLine := fmt.Sprintf("REGISTER:%s||%s\n", cred.id, grainsB64)
			if _, err := conn.Write([]byte(regLine)); err != nil {
				errCh <- fmt.Errorf("register %s: %w", cred.id, err)
				return
			}

			go func(id string, nc net.Conn) {
				r := bufio.NewReader(nc)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					var req protocol.CommandRequest
					if err := json.Unmarshal([]byte(line), &req); err != nil {
						continue
					}
					respBytes, _ := json.Marshal(protocol.CommandResponse{
						RequestID: req.RequestID,
						MinionID:  id,
						Output:    "True",
					})
					if _, err := nc.Write(append(respBytes, '\n')); err != nil {
						return
					}
				}
			}(cred.id, conn)
		}(c)
	}
	dialWG.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Wait for Master registry to contain all N sessions.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		minionsMutex.Lock()
		n := len(connectedMinions)
		minionsMutex.Unlock()
		if n >= numMinions {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	connectDur := time.Since(connectStart)

	minionsMutex.Lock()
	connected := len(connectedMinions)
	minionsMutex.Unlock()
	if connected < numMinions {
		t.Fatalf("expected %d connected minions, got %d", numMinions, connected)
	}

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	goroutinesIdle := runtime.NumGoroutine()

	// Run 3 consecutive full-fleet NDJSON-streamed `test.ping` sweeps.
	var pingDurs []time.Duration
	for round := 0; round < 3; round++ {
		cliMaster, cliClient := net.Pipe()
		cliDone := make(chan struct{})
		go func() {
			defer close(cliDone)
			handleCLICommand(cliMaster, cfg)
		}()

		start := time.Now()
		_ = json.NewEncoder(cliClient).Encode(protocol.CommandRequest{
			Target:   "bench-*",
			Function: "test.ping",
			Stream:   true,
		})

		dec := json.NewDecoder(cliClient)
		received := 0
		for {
			var resp protocol.CommandResponse
			if err := dec.Decode(&resp); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("round %d decode error: %v", round, err)
			}
			if resp.Error != "" || resp.Output != "True" {
				t.Fatalf("round %d unexpected response from %s: %+v", round, resp.MinionID, resp)
			}
			received++
		}
		elapsed := time.Since(start)
		_ = cliClient.Close()
		<-cliDone

		if received != numMinions {
			t.Fatalf("round %d expected %d streamed responses, got %d", round, numMinions, received)
		}
		pingDurs = append(pingDurs, elapsed)
	}

	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	t.Logf("=== Pepper v%s Synthetic mTLS 1.3 Fleet Benchmark (%s/%s, %d CPUs) ===", Version, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	t.Logf("Simulated minions (Ed25519 mTLS 1.3): %d", numMinions)
	t.Logf("Ed25519 cert issuance (%d certs):     %v", numMinions, certGenDur.Round(time.Millisecond))
	t.Logf("Full mTLS 1.3 handshake + register:   %v (%.0f conn/s)", connectDur.Round(time.Millisecond), float64(numMinions)/connectDur.Seconds())
	t.Logf("Idle goroutines (master + %d sims):  %d", numMinions, goroutinesIdle)
	t.Logf("Combined process HeapAlloc (idle):    %.2f MiB (Master + %d simulated clients)", float64(memBefore.HeapAlloc)/(1024*1024), numMinions)
	t.Logf("Combined process HeapAlloc (post):    %.2f MiB", float64(memAfter.HeapAlloc)/(1024*1024))
	for i, d := range pingDurs {
		t.Logf("test.ping '*' NDJSON round %d:         %v (%.0f minions/s)", i+1, d.Round(time.Millisecond), float64(numMinions)/d.Seconds())
	}
}
