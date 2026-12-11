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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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
	"syscall"
	"time"

	"pepper/internal/config"
	"pepper/internal/grains"
	"pepper/internal/logging"
	"pepper/internal/modules"
	"pepper/internal/protocol"
	"pepper/internal/statelock"
)

var Version = "1.3.2"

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

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		for {
			if err := ensureCertificates(cfg); err != nil {
				slog.Warn("certificate enrollment pending or failed; retrying in 5s", "err", err)
				time.Sleep(5 * time.Second)
				continue
			}

			err := startMinionDaemon(cfg)
			if err != nil {
				slog.Warn("connection lost with master; retrying in 5s", "err", err)
			}
			time.Sleep(5 * time.Second)
		}
	}()

	<-sigChan
	slog.Info("shutting down pepper-minion gracefully")
}

// loadOrCreatePrivateKey loads an existing PEM-encoded RSA private key from keyPath,
// or generates and saves a new 2048-bit RSA key if the file does not exist.
func loadOrCreatePrivateKey(keyPath string) (*rsa.PrivateKey, error) {
	if _, err := os.Stat(keyPath); err == nil {
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read existing private key %s: %w", keyPath, err)
		}
		block, _ := pem.Decode(keyBytes)
		if block == nil {
			return nil, fmt.Errorf("existing private key %s contains invalid PEM; refusing to overwrite", keyPath)
		}
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse existing private key %s: %w", keyPath, err)
		}
		return priv, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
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

// startMinionDaemon connects to pepper-master over mTLS 1.3, registers the minion
// with its host grains, and loops to execute incoming CommandRequest payloads.
func startMinionDaemon(cfg config.MinionConfig) error {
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

	hostGrains := grains.Collect(cfg.MinionID, Version, cfg.Grains)
	grainsB64 := ""
	if grainsJSON, err := json.Marshal(hostGrains); err == nil {
		grainsB64 = base64.StdEncoding.EncodeToString(grainsJSON)
	}

	regPayload := fmt.Sprintf("REGISTER:%s|%s|%s\n", cfg.MinionID, strings.Join(cfg.Groups, ","), grainsB64)
	if _, err := conn.Write([]byte(regPayload)); err != nil {
		return fmt.Errorf("error sending registration: %v", err)
	}

	reader := bufio.NewReader(conn)
	lockPath := statelock.ResolvePath(cfg.StateLockPath)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("connection closed by Master: %v", err)
		}

		var req protocol.CommandRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}

		slog.Info("executing module function", "function", req.Function, "test", req.Args["test"] == "true", "queue", req.Args["queue"] == "true")

		var resp protocol.CommandResponse
		if req.Function == "grains.refresh" || req.Function == "saltutil.refresh_grains" {
			freshCfg := config.LoadMinionConfig(config.DefaultMinionConfigPath)
			hostGrains = grains.Collect(cfg.MinionID, Version, freshCfg.Grains)
			resp = protocol.CommandResponse{
				MinionID: cfg.MinionID,
				Output:   "Grains refreshed successfully.",
				Grains:   hostGrains,
			}
		} else if req.Args["state_run"] == "true" {
			queueMode := strings.EqualFold(req.Args["queue"], "true")
			lock, lockErr := statelock.Acquire(lockPath, queueMode)
			if lockErr != nil {
				resp = protocol.CommandResponse{MinionID: cfg.MinionID, Error: lockErr.Error()}
			} else {
				resp = modules.ExecuteWithGrains(cfg.MinionID, "pepper-minion", Version, hostGrains, req)
				lock.Release()
			}
		} else {
			resp = modules.ExecuteWithGrains(cfg.MinionID, "pepper-minion", Version, hostGrains, req)
		}

		if resp.Error != "" {
			slog.Warn("module function failed", "function", req.Function, "err", resp.Error)
		} else {
			slog.Info("module function completed", "function", req.Function, "changes", len(resp.Changes))
		}

		respBytes, err := json.Marshal(resp)
		if err != nil {
			return fmt.Errorf("error marshaling response: %v", err)
		}
		respBytes = append(respBytes, '\n')
		if _, err := conn.Write(respBytes); err != nil {
			return fmt.Errorf("error sending response to Master: %v", err)
		}
	}
}
