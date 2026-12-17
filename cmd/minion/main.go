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

// Command pepper-minion is the lightweight mTLS 1.3 agent that enrolls with
// pepper-master, maintains a persistent connection, and executes dispatched modules.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"pepper/internal/config"
	"pepper/internal/grains"
	"pepper/internal/logging"
	"pepper/internal/modules"
	"pepper/internal/protocol"
	"pepper/internal/statelock"
)

var Version = "1.5.1"

const (
	reconnectBaseDelay  = 2 * time.Second
	reconnectMaxDelay   = 60 * time.Second
	reconnectJitterFrac = 0.30
	stableSessionWindow = 10 * time.Second
)

// computeReconnectDelay calculates an exponential backoff delay starting at 2s,
// doubling per attempt up to 60s, and applying ±30% jitter scaled by jitterUnit in [-1, 1].
func computeReconnectDelay(attempt int, jitterUnit float64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	delay := reconnectBaseDelay
	for i := 0; i < attempt && delay < reconnectMaxDelay; i++ {
		delay *= 2
		if delay > reconnectMaxDelay {
			delay = reconnectMaxDelay
			break
		}
	}
	if jitterUnit < -1 {
		jitterUnit = -1
	} else if jitterUnit > 1 {
		jitterUnit = 1
	}
	jittered := float64(delay) * (1.0 + jitterUnit*reconnectJitterFrac)
	if jittered < float64(time.Second) {
		return time.Second
	}
	return time.Duration(jittered)
}

// nextReconnectDelay returns a jittered exponential backoff delay using crypto/rand
// so fleet-wide restarts do not synchronize TLS handshakes (thundering herd).
func nextReconnectDelay(attempt int) time.Duration {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return computeReconnectDelay(attempt, 0)
	}
	u := binary.LittleEndian.Uint64(b[:])
	// Map uint64 uniformly to [-1.0, 1.0].
	unit := (float64(u)/float64(^uint64(0)))*2.0 - 1.0
	return computeReconnectDelay(attempt, unit)
}

// main loads minion configuration, initializes logging, and runs the reconnect loop
// (certificate enrollment + mTLS daemon) until interrupted by SIGINT or SIGTERM.
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version":
			fmt.Printf("pepper-minion %s\n", Version)
			return
		case "-h", "--help":
			fmt.Printf("Pepper Minion v%s - Lightweight mTLS 1.3 Agent\n\n", Version)
			fmt.Println("Usage: pepper-minion [options]")
			fmt.Println("  -v, --version    Show version and exit")
			fmt.Println("  -h, --help       Show this help message")
			return
		}
	}

	cfg := config.LoadMinionConfig(config.DefaultMinionConfigPath)

	closeLog := logging.Setup(cfg.LogFile, cfg.LogLevel)
	defer closeLog()

	slog.Info("starting pepper-minion", "version", Version, "minion_id", cfg.MinionID)

	confirmUpgrade := func() {}
	if exePath, exeErr := resolveCurrentExecutable(); exeErr == nil {
		confirmUpgrade = startUpgradeRollbackWatchdog(exePath, upgradeRollbackTimeout, restartSelf)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		attempt := 0
		for {
			if err := ensureCertificates(cfg); err != nil {
				delay := nextReconnectDelay(attempt)
				slog.Warn("certificate enrollment pending or failed; retrying", "retry_in", delay.Round(100*time.Millisecond), "attempt", attempt+1, "err", err)
				attempt++
				time.Sleep(delay)
				continue
			}

			certPath := filepath.Join(cfg.CertDir, "client.crt")
			if needs, exp, err := certNeedsRenewal(certPath, certRenewWindow); err == nil && needs {
				slog.Info("client certificate expiring soon; attempting mTLS auto-renewal", "expires_at", exp.Format(time.RFC3339))
				if rErr := renewClientCertificate(cfg); rErr != nil {
					slog.Warn("certificate auto-renewal failed; continuing with existing cert", "err", rErr)
				}
			}

			sessionStart := time.Now()
			err := startMinionDaemon(cfg, confirmUpgrade)
			if time.Since(sessionStart) >= stableSessionWindow {
				attempt = 0
			}
			delay := nextReconnectDelay(attempt)
			if err != nil {
				slog.Warn("connection lost with master; retrying", "retry_in", delay.Round(100*time.Millisecond), "attempt", attempt+1, "err", err)
			}
			attempt++
			time.Sleep(delay)
		}
	}()

	<-sigChan
	slog.Info("shutting down pepper-minion gracefully")
}

// loadOrCreatePrivateKey loads an existing PEM-encoded private key (Ed25519, ECDSA,
// or legacy RSA) from keyPath, or generates and saves a new Ed25519 key in PKCS#8
// PEM format if the file does not exist.
func loadOrCreatePrivateKey(keyPath string) (crypto.Signer, error) {
	if _, err := os.Stat(keyPath); err == nil {
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read existing private key %s: %w", keyPath, err)
		}
		block, _ := pem.Decode(keyBytes)
		if block == nil {
			return nil, fmt.Errorf("existing private key %s contains invalid PEM; refusing to overwrite", keyPath)
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if signer, ok := key.(crypto.Signer); ok {
				return signer, nil
			}
			return nil, fmt.Errorf("existing PKCS#8 key %s does not implement crypto.Signer", keyPath)
		}
		if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return rsaKey, nil
		}
		if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return ecKey, nil
		}
		return nil, fmt.Errorf("failed to parse existing private key %s (unsupported format)", keyPath)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}
	return privKey, nil
}

// verifyEnrolledCertificates validates the Master CA fingerprint (if configured)
// and verifies that the signed client certificate chains back to the returned CA.
func verifyEnrolledCertificates(caPEM, certPEM []byte, expectedMasterFinger string) (string, error) {
	caFinger, err := protocol.PEMCertFingerprint(caPEM)
	if err != nil {
		return "", fmt.Errorf("invalid Master CA certificate received: %w", err)
	}

	if expectedMasterFinger != "" {
		if !protocol.FingerprintsMatch(expectedMasterFinger, caFinger) {
			return "", fmt.Errorf("master CA fingerprint mismatch (possible MITM): expected %s, got %s", expectedMasterFinger, caFinger)
		}
	}

	// Verify that the returned client certificate actually chains to the returned CA.
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("invalid client certificate PEM received from Master")
	}
	clientCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse client certificate from Master: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return "", fmt.Errorf("failed to add Master CA to verification pool")
	}
	if _, err := clientCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", fmt.Errorf("received client certificate does not chain to Master CA: %w", err)
	}

	return caFinger, nil
}

// ensureCertificates ensures ca.crt, client.crt, and client.key exist in CertDir,
// generating a CSR and requesting enrollment from pepper-master when missing.
func ensureCertificates(cfg config.MinionConfig) error {
	caPath := filepath.Join(cfg.CertDir, "ca.crt")
	certPath := filepath.Join(cfg.CertDir, "client.crt")
	keyPath := filepath.Join(cfg.CertDir, "client.key")

	_, errCA := os.Stat(caPath)
	_, errCert := os.Stat(certPath)
	_, errKey := os.Stat(keyPath)

	if errCA == nil && errCert == nil && errKey == nil {
		return nil
	}

	if err := os.MkdirAll(cfg.CertDir, 0700); err != nil {
		return err
	}

	privKey, err := loadOrCreatePrivateKey(keyPath)
	if err != nil {
		return fmt.Errorf("failed to generate/load local private key: %v", err)
	}

	csrTemplate := x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cfg.MinionID},
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &csrTemplate, privKey)
	if err != nil {
		return fmt.Errorf("failed to create CSR: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})

	enrollURL, err := url.Parse(cfg.EnrollURL)
	if err != nil {
		return fmt.Errorf("invalid enroll_url %q: %v", cfg.EnrollURL, err)
	}
	q := enrollURL.Query()
	q.Set("minion_id", cfg.MinionID)
	enrollURL.RawQuery = q.Encode()

	req, err := http.NewRequest(http.MethodPost, enrollURL.String(), bytes.NewReader(csrPEM))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-pem-file")
	if cfg.EnrollToken != "" {
		req.Header.Set("X-Pepper-Token", cfg.EnrollToken)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	if enrollURL.Scheme == "https" {
		// During initial bootstrap the minion does not have ca.crt yet; integrity is
		// verified via master_finger (SHA-256) on the received ca.crt and cert chain.
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // Bootstrap TLS verified via master_finger below.
			},
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to connect to enroll_url: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusAccepted {
		csrFP, _ := protocol.PEMCSRFingerprint(csrPEM)
		return fmt.Errorf("CSR sent to Master (fingerprint: %s). Waiting for approval (run: pepper key accept %s)", csrFP, cfg.MinionID)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Master rejected enrollment with status code %d", resp.StatusCode)
	}

	var enrollResp protocol.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&enrollResp); err != nil {
		return fmt.Errorf("error decoding enrollment response: %v", err)
	}

	caFinger, err := verifyEnrolledCertificates([]byte(enrollResp.CA), []byte(enrollResp.Cert), cfg.MasterFinger)
	if err != nil {
		return err
	}

	if err := os.WriteFile(caPath, []byte(enrollResp.CA), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, []byte(enrollResp.Cert), 0644); err != nil {
		return err
	}

	if cfg.MasterFinger != "" {
		slog.Info("CSR approved and master CA fingerprint verified", "ca_fingerprint", caFinger)
	} else {
		slog.Info("CSR approved and certificates saved (TOFU mode)", "ca_fingerprint", caFinger)
	}
	return nil
}

const certRenewWindow = 30 * 24 * time.Hour

// certNeedsRenewal reports whether the client certificate at certPath expires within renewBefore.
func certNeedsRenewal(certPath string, renewBefore time.Duration) (bool, time.Time, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false, time.Time{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false, time.Time{}, fmt.Errorf("invalid PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, time.Time{}, err
	}
	return time.Until(cert.NotAfter) <= renewBefore, cert.NotAfter, nil
}

// renewClientCertificate rotates the minion's private key and requests a newly signed
// certificate from the Master over the existing authenticated mTLS 1.3 connection.
func renewClientCertificate(cfg config.MinionConfig) error {
	caPath := filepath.Join(cfg.CertDir, "ca.crt")
	certPath := filepath.Join(cfg.CertDir, "client.crt")
	keyPath := filepath.Join(cfg.CertDir, "client.key")

	currentPair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("failed to load current keypair for renewal: %w", err)
	}
	caCertBytes, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("failed to read ca.crt for renewal: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCertBytes) {
		return fmt.Errorf("failed to parse ca.crt for renewal")
	}

	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate renewal Ed25519 private key: %w", err)
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cfg.MinionID},
	}, newKey)
	if err != nil {
		return fmt.Errorf("failed to create renewal CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config: &tls.Config{
			Certificates: []tls.Certificate{currentPair},
			RootCAs:      caPool,
			MinVersion:   tls.VersionTLS13,
		},
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	conn, err := dialer.Dial("tcp", masterAddr)
	if err != nil {
		return fmt.Errorf("failed to connect to master for renewal: %w", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reqLine := fmt.Sprintf("RENEW_CERT:%s\n", base64.StdEncoding.EncodeToString(csrPEM))
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		return fmt.Errorf("failed to send RENEW_CERT: %w", err)
	}

	respLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return fmt.Errorf("failed to read renewal response: %w", err)
	}

	var enrollResp protocol.EnrollResponse
	if err := json.Unmarshal([]byte(respLine), &enrollResp); err != nil {
		return fmt.Errorf("invalid renewal response JSON: %w", err)
	}

	if _, err := verifyEnrolledCertificates([]byte(enrollResp.CA), []byte(enrollResp.Cert), cfg.MasterFinger); err != nil {
		return fmt.Errorf("renewed certificate verification failed: %w", err)
	}

	newKeyDER, err := x509.MarshalPKCS8PrivateKey(newKey)
	if err != nil {
		return fmt.Errorf("failed to marshal renewed private key: %w", err)
	}
	newKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: newKeyDER,
	})

	// Write temp files and atomically swap key & cert into place.
	tmpKey := keyPath + ".new"
	tmpCert := certPath + ".new"
	if err := os.WriteFile(tmpKey, newKeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write renewed key: %w", err)
	}
	if err := os.WriteFile(tmpCert, []byte(enrollResp.Cert), 0644); err != nil {
		_ = os.Remove(tmpKey)
		return fmt.Errorf("failed to write renewed cert: %w", err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpKey)
		_ = os.Remove(tmpCert)
		return fmt.Errorf("failed to activate renewed key: %w", err)
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return fmt.Errorf("failed to activate renewed cert: %w", err)
	}

	slog.Info("client certificate renewed successfully over mTLS", "minion_id", cfg.MinionID)
	return nil
}

// startMinionDaemon connects to pepper-master over mTLS 1.3, registers the minion
// with its host grains, invokes onRegistered once the tunnel is established, and
// loops to execute incoming CommandRequest payloads.
func startMinionDaemon(cfg config.MinionConfig, onRegistered func()) error {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "client.crt"),
		filepath.Join(cfg.CertDir, "client.key"),
	)
	if err != nil {
		return fmt.Errorf("error loading client certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return fmt.Errorf("error reading ca.crt: %v", err)
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCertBytes) {
		return fmt.Errorf("failed to parse CA certificate from ca.crt")
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS13,
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		},
		Config: tlsConfig,
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	slog.Info("connecting to master via mTLS 1.3", "addr", masterAddr)
	conn, err := dialer.Dial("tcp", masterAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	slog.Info("connected to master via mTLS 1.3", "addr", masterAddr)

	var grainsMu sync.RWMutex
	hostGrains := grains.Collect(cfg.MinionID, Version, cfg.Grains)
	grainsB64 := ""
	if grainsJSON, err := json.Marshal(hostGrains); err == nil {
		grainsB64 = base64.StdEncoding.EncodeToString(grainsJSON)
	}

	regPayload := fmt.Sprintf("REGISTER:%s|%s|%s\n", cfg.MinionID, strings.Join(cfg.Groups, ","), grainsB64)
	if _, err := conn.Write([]byte(regPayload)); err != nil {
		return fmt.Errorf("error sending registration: %v", err)
	}
	if onRegistered != nil {
		onRegistered()
	}

	stopRenewCheck := make(chan struct{})
	defer close(stopRenewCheck)
	go func() {
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		certPath := filepath.Join(cfg.CertDir, "client.crt")
		for {
			select {
			case <-stopRenewCheck:
				return
			case <-ticker.C:
				if needs, exp, err := certNeedsRenewal(certPath, certRenewWindow); err == nil && needs {
					slog.Info("client certificate expiring soon; renewing in background", "expires_at", exp.Format(time.RFC3339))
					if err := renewClientCertificate(cfg); err != nil {
						slog.Warn("background certificate renewal failed", "err", err)
					} else {
						// Close connection so the outer loop reconnects with the newly signed certificate.
						_ = conn.Close()
						return
					}
				}
			}
		}
	}()

	reader := bufio.NewReader(conn)
	lockPath := statelock.ResolvePath(cfg.StateLockPath)
	var writeMu sync.Mutex

	sendResponse := func(resp protocol.CommandResponse) {
		respBytes, err := json.Marshal(resp)
		if err != nil {
			slog.Warn("error marshaling response", "err", err)
			return
		}
		respBytes = append(respBytes, '\n')
		writeMu.Lock()
		_, err = conn.Write(respBytes)
		writeMu.Unlock()
		if err != nil {
			slog.Warn("error sending response to master; closing tunnel", "err", err)
			_ = conn.Close()
		}
	}

	snapshotGrains := func() map[string]any {
		grainsMu.RLock()
		defer grainsMu.RUnlock()
		cp := make(map[string]any, len(hostGrains))
		for k, v := range hostGrains {
			cp[k] = v
		}
		return cp
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("connection closed by Master: %v", err)
		}

		var req protocol.CommandRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}

		// Execute each incoming command concurrently so multiple requests multiplex
		// cleanly over this single mTLS 1.3 connection via RequestID.
		go func(r protocol.CommandRequest) {
			if r.Function == "__pepper.heartbeat" {
				slog.Debug("heartbeat received from master", "request_id", r.RequestID)
				sendResponse(protocol.CommandResponse{
					RequestID: r.RequestID,
					MinionID:  cfg.MinionID,
					Output:    "pong",
				})
				return
			}

			if strings.HasPrefix(r.Function, "__pepper.upgrade_") {
				resp, postSend := minionUpgrader.handleUpgradeRequest(cfg.MinionID, cfg.AllowSelfUpgrade, Version, r)
				resp.RequestID = r.RequestID
				sendResponse(resp)
				if postSend != nil {
					postSend()
				}
				return
			}

			slog.Info("executing module function", "function", r.Function, "request_id", r.RequestID, "test", r.Args["test"] == "true", "queue", r.Args["queue"] == "true")

			var resp protocol.CommandResponse
			if r.Function == "grains.refresh" || r.Function == "saltutil.refresh_grains" {
				freshCfg := config.LoadMinionConfig(config.DefaultMinionConfigPath)
				refreshed := grains.Collect(cfg.MinionID, Version, freshCfg.Grains)
				grainsMu.Lock()
				hostGrains = refreshed
				grainsMu.Unlock()
				resp = protocol.CommandResponse{
					MinionID: cfg.MinionID,
					Output:   "Grains refreshed successfully.",
					Grains:   refreshed,
				}
			} else if r.Args["state_run"] == "true" {
				queueMode := strings.EqualFold(r.Args["queue"], "true")
				lock, lockErr := statelock.Acquire(lockPath, queueMode)
				if lockErr != nil {
					resp = protocol.CommandResponse{MinionID: cfg.MinionID, Error: lockErr.Error()}
				} else {
					resp = modules.ExecuteWithGrains(cfg.MinionID, "pepper-minion", Version, snapshotGrains(), r)
					lock.Release()
				}
			} else {
				resp = modules.ExecuteWithGrains(cfg.MinionID, "pepper-minion", Version, snapshotGrains(), r)
			}

			resp.RequestID = r.RequestID
			if resp.Error != "" {
				slog.Warn("module function failed", "function", r.Function, "request_id", r.RequestID, "err", resp.Error)
			} else {
				slog.Info("module function completed", "function", r.Function, "request_id", r.RequestID, "changes", len(resp.Changes))
			}

			sendResponse(resp)
		}(req)
	}
}
