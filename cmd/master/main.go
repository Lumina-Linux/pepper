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

// Command pepper-master is the mTLS 1.3 orchestrator that manages minion PKI
// enrollment, renders state/pillar plans, and dispatches commands from the CLI.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"pepper/internal/grains"
	"pepper/internal/jobs"
	"pepper/internal/logging"
	"pepper/internal/output"
	"pepper/internal/protocol"
	"pepper/internal/targeting"
)

var Version = "1.5.1"

const (
	configPath        = "pepper-master.yaml"
	defaultSocketPath = "/run/pepper/pepper.sock"
	maxControlLine    = 64 * 1024        // 64 KiB for REGISTER / FETCH_PLAN / RENEW_CERT
	maxResponseLine   = 16 * 1024 * 1024 // 16 MiB for module responses
	defaultMaxPendingCSRs = 100 // Default cap on pending CSR files to prevent disk flooding
	defaultReleasesDir    = "/var/lib/pepper/releases"
	certRenewWindow       = 30 * 24 * time.Hour
)

// MasterConfig holds the YAML configuration for pepper-master.
type MasterConfig struct {
	MasterHost            string              `yaml:"master_host"`
	MasterPort            int                 `yaml:"master_port"`
	EnrollPort            int                 `yaml:"enroll_port"`
	EnrollToken           string              `yaml:"enroll_token"`
	EnrollTLS             bool                `yaml:"enroll_tls"`
	CertDir               string              `yaml:"cert_dir"`
	StateTree             string              `yaml:"state_tree"`
	PillarRoots           string              `yaml:"pillar_roots"`
	GroupsFile            string              `yaml:"groups_file"`
	Nodegroups            map[string][]string `yaml:"nodegroups"`
	SocketPath            string              `yaml:"socket_path"`
	JobsDir               string              `yaml:"jobs_dir"`
	JobsRetention         int                 `yaml:"jobs_retention"`
	HeartbeatSeconds      int                 `yaml:"heartbeat_seconds"`
	MaxPendingCSRs        int                 `yaml:"max_pending_csrs"`
	MaxConcurrentTargets  int                 `yaml:"max_concurrent_targets"`
	MetricsAddr           string              `yaml:"metrics_addr"`
	ReleasesDir           string              `yaml:"releases_dir"`
	AutoUpgradeMinions    bool                `yaml:"auto_upgrade_minions"`
	MaxConcurrentUpgrades int                 `yaml:"max_concurrent_upgrades"`
	LogFile               string              `yaml:"log_file"`
	LogLevel              string              `yaml:"log_level"`
	CertSANs              []string            `yaml:"cert_sans"`
}

// MinionSession represents an active mTLS connection and multiplexed command channels for a connected minion.
type MinionSession struct {
	ID        string
	Conn      net.Conn
	GrainsMu  sync.RWMutex
	Grains    map[string]any
	WriteMu   sync.Mutex
	PendingMu sync.Mutex
	Pending   map[string]chan protocol.CommandResponse
	Closed    bool
	RespChan  chan protocol.CommandResponse // Fallback for legacy minions that do not echo request_id
	StateMu   sync.Mutex
}

// closePending marks the session closed and unblocks all callers waiting on multiplexed responses.
func (m *MinionSession) closePending() {
	m.PendingMu.Lock()
	defer m.PendingMu.Unlock()
	if m.Closed {
		return
	}
	m.Closed = true
	for id, ch := range m.Pending {
		close(ch)
		delete(m.Pending, id)
	}
}

// dispatchResponse routes an incoming CommandResponse to its matching request_id channel
// (or to the legacy RespChan fallback when request_id is empty).
func (m *MinionSession) dispatchResponse(resp protocol.CommandResponse) {
	if resp.RequestID != "" {
		m.PendingMu.Lock()
		ch, ok := m.Pending[resp.RequestID]
		if ok {
			delete(m.Pending, resp.RequestID)
		}
		m.PendingMu.Unlock()
		if ok {
			select {
			case ch <- resp:
			default:
			}
			return
		}
	}
	if m.RespChan != nil {
		select {
		case m.RespChan <- resp:
		default:
		}
	}
}

// GetGrains returns a shallow snapshot of the minion's current host grains.
func (m *MinionSession) GetGrains() map[string]any {
	m.GrainsMu.RLock()
	defer m.GrainsMu.RUnlock()
	if m.Grains == nil {
		return map[string]any{}
	}
	cp := make(map[string]any, len(m.Grains))
	for k, v := range m.Grains {
		cp[k] = v
	}
	return cp
}

// SetGrains replaces the minion's cached host grains in a concurrency-safe manner.
func (m *MinionSession) SetGrains(g map[string]any) {
	m.GrainsMu.Lock()
	defer m.GrainsMu.Unlock()
	if g == nil {
		m.Grains = map[string]any{}
		return
	}
	cp := make(map[string]any, len(g))
	for k, v := range g {
		cp[k] = v
	}
	m.Grains = cp
}

// enrollRateLimiter implements a simple per-IP sliding-window rate limiter for /enroll.
type enrollRateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	entries map[string][]time.Time
}

// newEnrollRateLimiter creates a per-IP sliding-window rate limiter allowing
// up to limit requests per window duration.
func newEnrollRateLimiter(limit int, window time.Duration) *enrollRateLimiter {
	return &enrollRateLimiter{
		window:  window,
		limit:   limit,
		entries: make(map[string][]time.Time),
	}
}

// allow records an enrollment attempt for ip and reports whether it is within the rate limit.
func (rl *enrollRateLimiter) allow(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	timestamps := rl.entries[ip]
	kept := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.limit {
		rl.entries[ip] = kept
		return false
	}
	rl.entries[ip] = append(kept, now)

	// Opportunistically prune stale IPs if map grows large.
	if len(rl.entries) > 1000 {
		for k, v := range rl.entries {
			if len(v) == 0 || v[len(v)-1].Before(cutoff) {
				delete(rl.entries, k)
			}
		}
	}
	return true
}

var (
	connectedMinions = make(map[string]*MinionSession)
	minionsMutex     sync.Mutex
	enrollLimiter    = newEnrollRateLimiter(30, time.Minute)
	jobStoreMu       sync.Mutex
	jobStore         *jobs.Store
	requestSeq       atomic.Uint64
)

// nextRequestID generates a process-unique request ID for mTLS tunnel multiplexing.
func nextRequestID() string {
	return fmt.Sprintf("r-%d", requestSeq.Add(1))
}

// getJobStore lazily initializes the persistent job cache for cfg.JobsDir.
func getJobStore(cfg MasterConfig) *jobs.Store {
	jobStoreMu.Lock()
	defer jobStoreMu.Unlock()
	if jobStore == nil {
		jobStore = jobs.NewStoreWithRetention(cfg.JobsDir, cfg.JobsRetention)
	}
	return jobStore
}

// main loads configuration, initializes PKI, starts the enrollment HTTP/HTTPS server,
// CLI Unix control socket, and mTLS minion listener, and handles graceful shutdown.
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version":
			fmt.Printf("pepper-master %s\n", Version)
			return
		case "-h", "--help":
			fmt.Printf("Pepper Master v%s - Lightweight mTLS 1.3 Orchestrator\n\n", Version)
			fmt.Println("Usage: pepper-master [options]")
			fmt.Println("  -v, --version    Show version and exit")
			fmt.Println("  -h, --help       Show this help message")
			return
		}
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := loadMasterConfig(configPath)
	if err != nil {
		slog.Error("failed to load master configuration", "err", err)
		os.Exit(1)
	}

	closeLog := logging.Setup(cfg.LogFile, cfg.LogLevel)
	defer closeLog()

	slog.Info("starting pepper-master", "version", Version)

	if err := setupMasterPKI(cfg); err != nil {
		slog.Error("failed to initialize master PKI", "err", err)
		os.Exit(1)
	}

	if caBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt")); err == nil {
		if fp, err := protocol.PEMCertFingerprint(caBytes); err == nil {
			slog.Info("master Root CA ready", "ca_fingerprint", fp)
		}
	}

	if cfg.EnrollToken != "" && !cfg.EnrollTLS {
		slog.Warn("enroll_token is configured without enroll_tls; consider enabling enroll_tls: true to protect the token in transit")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		handleEnrollmentHTTP(w, r, cfg)
	})
	enrollAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.EnrollPort)
	enrollServer := &http.Server{
		Addr:              enrollAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	if cfg.EnrollTLS {
		enrollServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}

	go func() {
		if cfg.EnrollTLS {
			slog.Info("CSR enrollment endpoint active", "scheme", "https", "addr", enrollAddr)
			err := enrollServer.ListenAndServeTLS(
				filepath.Join(cfg.CertDir, "server.crt"),
				filepath.Join(cfg.CertDir, "server.key"),
			)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("enrollment HTTPS server error", "err", err)
			}
		} else {
			slog.Info("CSR enrollment endpoint active", "scheme", "http", "addr", enrollAddr)
			if err := enrollServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("enrollment HTTP server error", "err", err)
			}
		}
	}()

	sockPath := cfg.SocketPath
	if sockPath == "" {
		sockPath = defaultSocketPath
	}
	ctrlListener, err := startControlSocket(sockPath, cfg)
	if err != nil {
		slog.Error("failed to create control socket", "socket", sockPath, "err", err)
		os.Exit(1)
	}

	tlsConfig, err := buildMasterTLSConfig(cfg)
	if err != nil {
		slog.Error("failed to configure mTLS", "err", err)
		os.Exit(1)
	}

	listenAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	tcpListener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		slog.Error("failed to listen on mTLS port", "addr", listenAddr, "err", err)
		os.Exit(1)
	}

	var metricsServer *http.Server
	if strings.TrimSpace(cfg.MetricsAddr) != "" {
		metricsMux := http.NewServeMux()
		metricsMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			handleMetricsHTTP(w, r, cfg)
		})
		metricsServer = &http.Server{
			Addr:              strings.TrimSpace(cfg.MetricsAddr),
			Handler:           metricsMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			slog.Info("Prometheus metrics endpoint active", "addr", metricsServer.Addr, "path", "/metrics")
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("metrics HTTP server error", "err", err)
			}
		}()
	}

	startReloadSignalHandler(func() {
		masterFileCache.InvalidateAll()
		slog.Info("received SIGHUP; flushed in-memory state/pillar/groups cache")
	})

	slog.Info("pepper-master listening for mTLS 1.3 connections", "addr", listenAddr)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		slog.Info("shutting down pepper-master gracefully")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = enrollServer.Shutdown(ctx)
		if metricsServer != nil {
			_ = metricsServer.Shutdown(ctx)
		}
		_ = tcpListener.Close()
		_ = ctrlListener.Close()
		_ = os.Remove(sockPath)

		minionsMutex.Lock()
		for _, session := range connectedMinions {
			_ = session.Conn.Close()
		}
		minionsMutex.Unlock()
	}()

	for {
		rawConn, err := tcpListener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}
			slog.Warn("error accepting mTLS connection", "err", err)
			continue
		}
		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(30 * time.Second)
		}
		tlsConn := tls.Server(rawConn, tlsConfig)
		go handleMinionConnection(tlsConn, cfg)
	}
}

// buildMasterTLSConfig loads the Master's server certificate and CA pool to
// construct an mTLS 1.3 tls.Config that requires verified client certificates.
func buildMasterTLSConfig(cfg MasterConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "server.crt"),
		filepath.Join(cfg.CertDir, "server.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("error loading server certificate: %w", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("error reading ca.crt: %w", err)
	}

	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caCertBytes) {
		return nil, fmt.Errorf("failed to parse CA certificate from ca.crt")
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// startControlSocket creates the restricted (0600) Unix domain socket used by
// the pepper CLI and spawns a goroutine to accept incoming CLI connections.
func startControlSocket(sockPath string, cfg MasterConfig) (net.Listener, error) {
	sockDir := filepath.Dir(sockPath)
	if sockDir != "" && sockDir != "." && sockDir != "/tmp" {
		if err := os.MkdirAll(sockDir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create control socket directory %s: %w", sockDir, err)
		}
		_ = os.Chmod(sockDir, 0700)
	}

	_ = os.Remove(sockPath)
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = l.Close()
		return nil, err
	}

	slog.Info("CLI control socket active", "socket", sockPath)

	go func() {
		for {
			cliConn, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go handleCLICommand(cliConn, cfg)
		}
	}()

	return l, nil
}

// sanitizeMinionID validates and trims a minion ID, returning an empty string if invalid.
func sanitizeMinionID(id string) string {
	return protocol.ValidateMinionID(id)
}

// randomSerialNumber generates a positive random 128-bit X.509 certificate serial number.
func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return serial, nil
}

// parseAndVerifyCSR decodes a PEM CSR, verifies its self-signature, and enforces
// minimum public key strength (RSA >= 2048, ECDSA >= 256, or Ed25519).
func parseAndVerifyCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	blockCSR, _ := pem.Decode(csrPEM)
	if blockCSR == nil {
		return nil, fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blockCSR.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %v", err)
	}

	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key too small (%d bits, minimum 2048)", pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			return nil, fmt.Errorf("ECDSA curve too small (%d bits, minimum 256)", pub.Curve.Params().BitSize)
		}
	case ed25519.PublicKey:
		// OK
	default:
		return nil, fmt.Errorf("unsupported CSR public key type")
	}

	return csr, nil
}

// publicKeysEqual reports whether two cryptographic public keys are equal.
func publicKeysEqual(a, b any) bool {
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	ka, ok := a.(equalKey)
	if !ok {
		return false
	}
	return ka.Equal(b)
}

// parsePrivateKeyPEM decodes a PEM-encoded Ed25519/ECDSA/RSA private key
// (PKCS#8 preferred, with PKCS#1 RSA and SEC1 EC fallbacks for backward compatibility).
func parsePrivateKeyPEM(keyBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM private key")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("parsed PKCS#8 private key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rsaKey, nil
	}
	if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return ecKey, nil
	}
	return nil, fmt.Errorf("unsupported or corrupt private key format")
}

// marshalEd25519KeyPEM encodes an Ed25519 private key in PKCS#8 PEM format.
func marshalEd25519KeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// loadCA loads the Master's Root CA certificate and private key (Ed25519, ECDSA,
// or legacy RSA) from certDir.
func loadCA(certDir string) (*x509.Certificate, crypto.Signer, error) {
	caCertBytes, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	caKeyBytes, err := os.ReadFile(filepath.Join(certDir, "ca.key"))
	if err != nil {
		return nil, nil, err
	}

	caPrivKey, err := parsePrivateKeyPEM(caKeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse ca.key: %w", err)
	}

	blockCACert, _ := pem.Decode(caCertBytes)
	if blockCACert == nil {
		return nil, nil, fmt.Errorf("invalid PEM in ca.crt")
	}
	caCert, err := x509.ParseCertificate(blockCACert.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse ca.crt: %w", err)
	}

	return caCert, caPrivKey, nil
}

// signCSR validates csrPEM and signs a 1-year client authentication certificate
// for minionID using the Master Root CA.
func signCSR(cfg MasterConfig, csrPEM []byte, minionID string) ([]byte, error) {
	csr, err := parseAndVerifyCSR(csrPEM)
	if err != nil {
		return nil, err
	}

	caCert, caPrivKey, err := loadCA(cfg.CertDir)
	if err != nil {
		return nil, err
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}

	clientTemplate := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: minionID},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	clientBytes, err := x509.CreateCertificate(rand.Reader, &clientTemplate, caCert, csr.PublicKey, caPrivKey)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientBytes}), nil
}

// verifyAcceptedCert confirms that peerCert byte-for-byte matches the currently
// accepted certificate stored on disk for minionID.
func verifyAcceptedCert(certDir, minionID string, peerCert *x509.Certificate) error {
	acceptedPath := filepath.Join(certDir, "accepted", minionID+".crt")
	acceptedBytes, err := os.ReadFile(acceptedPath)
	if err != nil {
		return fmt.Errorf("minion certificate not in accepted store")
	}
	block, _ := pem.Decode(acceptedBytes)
	if block == nil {
		return fmt.Errorf("corrupt accepted certificate on disk")
	}
	acceptedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("invalid accepted certificate on disk: %w", err)
	}
	if !bytes.Equal(peerCert.Raw, acceptedCert.Raw) {
		return fmt.Errorf("presented certificate does not match currently accepted certificate")
	}
	return nil
}

// handleKeyCommand processes local CLI key management commands
// (key.list, key.accept, key.finger, and key.reject).
func handleKeyCommand(cfg MasterConfig, req protocol.CommandRequest) protocol.CommandResponse {
	pendingDir := filepath.Join(cfg.CertDir, "pending")
	acceptedDir := filepath.Join(cfg.CertDir, "accepted")
	_ = os.MkdirAll(pendingDir, 0700)
	_ = os.MkdirAll(acceptedDir, 0700)

	switch req.Function {
	case "key.list":
		var out strings.Builder
		out.WriteString("Accepted Keys:\n")
		if entries, err := os.ReadDir(acceptedDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".crt") {
					out.WriteString("  " + strings.TrimSuffix(e.Name(), ".crt") + "\n")
					count++
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		out.WriteString("Pending Keys:\n")
		if entries, err := os.ReadDir(pendingDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".csr") {
					out.WriteString("  " + strings.TrimSuffix(e.Name(), ".csr") + "\n")
					count++
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		return protocol.CommandResponse{MinionID: "master", Output: strings.TrimSpace(out.String())}

	case "key.accept":
		id := sanitizeMinionID(req.Arg)
		if id == "" {
			return protocol.CommandResponse{MinionID: "master", Error: "key.accept requires a valid minion_id"}
		}
		csrPath := filepath.Join(pendingDir, id+".csr")
		csrPEM, err := os.ReadFile(csrPath)
		if err != nil {
			return protocol.CommandResponse{MinionID: "master", Error: fmt.Sprintf("No pending CSR found for '%s'", id)}
		}

		certPEM, err := signCSR(cfg, csrPEM, id)
		if err != nil {
			return protocol.CommandResponse{MinionID: "master", Error: fmt.Sprintf("Failed to sign CSR for '%s': %v", id, err)}
		}

		if err := os.WriteFile(filepath.Join(acceptedDir, id+".crt"), certPEM, 0644); err != nil {
			return protocol.CommandResponse{MinionID: "master", Error: err.Error()}
		}
		_ = os.Remove(csrPath)
		slog.Info("approved and signed CSR", "minion_id", id)
		return protocol.CommandResponse{MinionID: "master", Output: fmt.Sprintf("Key for '%s' accepted and signed.", id)}

	case "key.finger":
		var out strings.Builder
		out.WriteString("Master CA Fingerprint (SHA-256):\n")
		if caBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt")); err == nil {
			if fp, err := protocol.PEMCertFingerprint(caBytes); err == nil {
				out.WriteString("  master.ca: " + fp + "\n")
			} else {
				out.WriteString("  master.ca: (error parsing ca.crt)\n")
			}
		} else {
			out.WriteString("  (CA not initialized)\n")
		}

		out.WriteString("Accepted Keys:\n")
		if entries, err := os.ReadDir(acceptedDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".crt") {
					id := strings.TrimSuffix(e.Name(), ".crt")
					data, err := os.ReadFile(filepath.Join(acceptedDir, e.Name()))
					if err == nil {
						if fp, err := protocol.PEMCertFingerprint(data); err == nil {
							out.WriteString("  " + id + ": " + fp + "\n")
							count++
						}
					}
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		out.WriteString("Pending Keys:\n")
		if entries, err := os.ReadDir(pendingDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".csr") {
					id := strings.TrimSuffix(e.Name(), ".csr")
					data, err := os.ReadFile(filepath.Join(pendingDir, e.Name()))
					if err == nil {
						if fp, err := protocol.PEMCSRFingerprint(data); err == nil {
							out.WriteString("  " + id + ": " + fp + "\n")
							count++
						}
					}
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		return protocol.CommandResponse{MinionID: "master", Output: strings.TrimSpace(out.String())}

	case "key.reject":
		id := sanitizeMinionID(req.Arg)
		if id == "" {
			return protocol.CommandResponse{MinionID: "master", Error: "key.reject requires a valid minion_id"}
		}
		removedPending := os.Remove(filepath.Join(pendingDir, id+".csr")) == nil
		removedAccepted := os.Remove(filepath.Join(acceptedDir, id+".crt")) == nil
		if !removedPending && !removedAccepted {
			return protocol.CommandResponse{MinionID: "master", Error: fmt.Sprintf("No pending or accepted key found for '%s'", id)}
		}

		minionsMutex.Lock()
		if session, ok := connectedMinions[id]; ok {
			_ = session.Conn.Close()
		}
		minionsMutex.Unlock()

		slog.Info("rejected/removed minion key", "minion_id", id)
		return protocol.CommandResponse{MinionID: "master", Output: fmt.Sprintf("Key for '%s' rejected/removed.", id)}

	default:
		return protocol.CommandResponse{MinionID: "master", Error: "Unknown key command: " + req.Function}
	}
}

// safeJoinUnderRoot ensures relPath stays strictly inside rootDir, even across symlinks.
func safeJoinUnderRoot(rootDir, relPath string) (string, error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return "", fmt.Errorf("empty relative path")
	}
	cleanRel := filepath.Clean(trimmed)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
		return "", fmt.Errorf("invalid path outside root: %s", relPath)
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	if resolvedRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolvedRoot
	}

	joined := filepath.Join(absRoot, cleanRel)
	absTarget, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}

	relCheck, err := filepath.Rel(absRoot, absTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes root directory: %s", relPath)
	}

	if resolvedTarget, err := filepath.EvalSymlinks(absTarget); err == nil {
		relResolved, err := filepath.Rel(absRoot, resolvedTarget)
		if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("symlink escapes root directory: %s", relPath)
		}
		return resolvedTarget, nil
	}

	return absTarget, nil
}

// readStateTreeFile reads a file referenced by a state (optionally prefixed with "pepper://")
// while ensuring the path remains confined inside stateTree.
func readStateTreeFile(stateTree, rawSource string) ([]byte, error) {
	rel := strings.TrimPrefix(strings.TrimSpace(rawSource), "pepper://")
	fullPath, err := safeJoinUnderRoot(stateTree, rel)
	if err != nil {
		return nil, fmt.Errorf("invalid source path %s: %v", rawSource, err)
	}
	data, err := masterFileCache.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read source file %s: %v", fullPath, err)
	}
	return data, nil
}

// loadNodegroups loads and merges Master-defined nodegroups from inline config
// and the external groups YAML file.
func loadNodegroups(cfg MasterConfig) map[string][]string {
	merged := make(map[string][]string)

	for group, members := range cfg.Nodegroups {
		if validGroup := protocol.ValidateGroupName(group); validGroup != "" {
			merged[validGroup] = append(merged[validGroup], members...)
		}
	}

	var data []byte
	var err error
	if cfg.GroupsFile != "" {
		data, err = masterFileCache.ReadFile(cfg.GroupsFile)
	} else {
		data, err = masterFileCache.ReadFile("groups.yaml")
		if err != nil {
			data, err = masterFileCache.ReadFile("/opt/pepper/groups.yaml")
		}
	}
	if err != nil {
		return merged
	}

	var fileGroups map[string][]string
	if err := yaml.Unmarshal(data, &fileGroups); err != nil {
		slog.Warn("failed to parse groups YAML", "err", err)
		return merged
	}

	for group, members := range fileGroups {
		if validGroup := protocol.ValidateGroupName(group); validGroup != "" {
			merged[validGroup] = append(merged[validGroup], members...)
		}
	}

	return merged
}

// matchGroupsForMinion computes authoritative group membership from an already-loaded
// nodegroups map using exact ID matches or glob patterns (e.g. "web-*").
func matchGroupsForMinion(nodegroups map[string][]string, minionID string) []string {
	if len(nodegroups) == 0 {
		return nil
	}

	var matched []string
	for group, patterns := range nodegroups {
		for _, pattern := range patterns {
			p := strings.TrimSpace(pattern)
			if p == "" {
				continue
			}
			if p == minionID {
				matched = append(matched, group)
				break
			}
			if ok, err := path.Match(p, minionID); err == nil && ok {
				matched = append(matched, group)
				break
			}
		}
	}

	sort.Strings(matched)
	return matched
}

// resolveGroupsForMinion computes authoritative group membership on the Master
// using exact ID matches or glob patterns (e.g. "web-*").
func resolveGroupsForMinion(cfg MasterConfig, minionID string) []string {
	return matchGroupsForMinion(loadNodegroups(cfg), minionID)
}

// deepMergeMaps recursively merges keys from src into dst, overwriting scalar
// values while merging nested maps in place.
func deepMergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			if dstMap, exists := dst[k].(map[string]any); exists {
				deepMergeMaps(dstMap, srcMap)
				continue
			}
		}
		dst[k] = v
	}
}

// loadYAMLFileIntoMap reads a YAML file at path and deep-merges its contents
// into target, returning true if the file was successfully loaded.
func loadYAMLFileIntoMap(path string, target map[string]any) bool {
	data, err := masterFileCache.ReadFile(path)
	if err != nil {
		return false
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		slog.Warn("failed to parse pillar YAML", "path", path, "err", err)
		return false
	}
	deepMergeMaps(target, parsed)
	return true
}

// loadPillarForMinion builds a minion's pillar data by layering common.yaml,
// matching group pillar files, and minion-specific pillar files in order of precedence.
func loadPillarForMinion(pillarRoots, minionID string, groups []string) map[string]any {
	data := map[string]any{
		"minion_id": minionID,
		"groups":    strings.Join(groups, ","),
	}

	if commonPath, err := safeJoinUnderRoot(pillarRoots, "common.yaml"); err == nil {
		loadYAMLFileIntoMap(commonPath, data)
	}

	for _, rawGroup := range groups {
		g := protocol.ValidateGroupName(rawGroup)
		if g == "" {
			continue
		}
		// Prefer dedicated groups/ subdirectory, falling back to flat <group>.yaml for backward compatibility.
		loaded := false
		if groupSubPath, err := safeJoinUnderRoot(pillarRoots, filepath.Join("groups", g+".yaml")); err == nil {
			loaded = loadYAMLFileIntoMap(groupSubPath, data)
		}
		if !loaded {
			if flatGroupPath, err := safeJoinUnderRoot(pillarRoots, g+".yaml"); err == nil {
				loadYAMLFileIntoMap(flatGroupPath, data)
			}
		}
	}

	if validID := sanitizeMinionID(minionID); validID != "" {
		loaded := false
		if minionSubPath, err := safeJoinUnderRoot(pillarRoots, filepath.Join("minions", validID+".yaml")); err == nil {
			loaded = loadYAMLFileIntoMap(minionSubPath, data)
		}
		if !loaded {
			if flatMinionPath, err := safeJoinUnderRoot(pillarRoots, validID+".yaml"); err == nil {
				loadYAMLFileIntoMap(flatMinionPath, data)
			}
		}
	}

	return data
}

// renderTemplate renders a Go text/template string against data with missing keys
// resolving to zero values.
func renderTemplate(raw string, data map[string]any) (string, error) {
	tmpl, err := template.New("pepper").Option("missingkey=zero").Parse(raw)
	if err != nil {
		return "", fmt.Errorf("template parse error: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("template render error: %v", err)
	}
	return buf.String(), nil
}

// parseTopPPS parses top.pps and returns the ordered, deduplicated list of state
// names whose target matches "*", minionID, or any of the minion's @groups.
func parseTopPPS(content, minionID string, groups []string) ([]string, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return nil, fmt.Errorf("invalid top.pps YAML: %v", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}

	groupSet := make(map[string]bool)
	for _, g := range groups {
		groupSet[g] = true
	}

	var matchedStates []string
	seen := make(map[string]bool)
	mapping := root.Content[0]

	for i := 0; i < len(mapping.Content)-1; i += 2 {
		target := mapping.Content[i].Value
		valNode := mapping.Content[i+1]

		matches := target == "*" || target == minionID
		if !matches && strings.HasPrefix(target, "@") {
			matches = groupSet[strings.TrimPrefix(target, "@")]
		}
		if !matches || valNode.Kind != yaml.SequenceNode {
			continue
		}

		for _, item := range valNode.Content {
			stateName := strings.TrimSpace(item.Value)
			if stateName != "" && !seen[stateName] {
				matchedStates = append(matchedStates, stateName)
				seen[stateName] = true
			}
		}
	}

	return matchedStates, nil
}

// parsePPSManifest parses a rendered .pps YAML state manifest into an ordered
// slice of StateSteps, preserving declaration order and watch dependencies.
func parsePPSManifest(content string) ([]protocol.StateStep, error) {
	_, steps, err := parsePPSManifestWithIncludes(content)
	return steps, err
}

// parsePPSManifestWithIncludes parses both top-level `include:` lists and state
// blocks from a rendered .pps YAML manifest.
func parsePPSManifestWithIncludes(content string) ([]string, []protocol.StateStep, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return nil, nil, fmt.Errorf("invalid .pps YAML: %v", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil, nil
	}

	var includes []string
	var steps []protocol.StateStep
	topMap := root.Content[0]

	for i := 0; i < len(topMap.Content)-1; i += 2 {
		stateID := strings.TrimSpace(topMap.Content[i].Value)
		stateBlock := topMap.Content[i+1]

		if stateID == "include" && stateBlock.Kind == yaml.SequenceNode {
			for _, incNode := range stateBlock.Content {
				if inc := strings.TrimSpace(incNode.Value); inc != "" {
					includes = append(includes, inc)
				}
			}
			continue
		}

		if stateBlock.Kind != yaml.MappingNode {
			continue
		}

		for j := 0; j < len(stateBlock.Content)-1; j += 2 {
			funcName := stateBlock.Content[j].Value
			argsSeq := stateBlock.Content[j+1]

			args := make(map[string]string)
			var watchTargets []string
			var requireTargets []string
			var onchangesTargets []string
			if argsSeq.Kind == yaml.SequenceNode {
				for _, item := range argsSeq.Content {
					if item.Kind == yaml.MappingNode && len(item.Content) >= 2 {
						k := item.Content[0].Value
						valNode := item.Content[1]
						switch k {
						case "watch":
							watchTargets = append(watchTargets, parseRefListNode(valNode)...)
							if len(watchTargets) > 0 {
								args[k] = strings.Join(watchTargets, ",")
							}
							continue
						case "require":
							requireTargets = append(requireTargets, parseRefListNode(valNode)...)
							continue
						case "onchanges":
							onchangesTargets = append(onchangesTargets, parseRefListNode(valNode)...)
							continue
						}

						if valNode.Kind == yaml.SequenceNode {
							var vals []string
							for _, seqItem := range valNode.Content {
								if v := strings.TrimSpace(seqItem.Value); v != "" {
									vals = append(vals, v)
								}
							}
							args[k] = strings.Join(vals, ",")
						} else {
							args[k] = valNode.Value
						}
					}
				}
			}

			steps = append(steps, protocol.StateStep{
				ID:        stateID,
				Function:  funcName,
				Args:      args,
				Watch:     watchTargets,
				Require:   requireTargets,
				OnChanges: onchangesTargets,
			})
		}
	}

	return includes, steps, nil
}

// parseRefListNode extracts dependency references (watch/require/onchanges) from
// either a scalar string, a plain YAML sequence, or SaltStack-style mapping items.
func parseRefListNode(valNode *yaml.Node) []string {
	var refs []string
	if valNode.Kind == yaml.SequenceNode {
		for _, seqItem := range valNode.Content {
			switch seqItem.Kind {
			case yaml.ScalarNode:
				if v := strings.TrimSpace(seqItem.Value); v != "" {
					refs = append(refs, v)
				}
			case yaml.MappingNode:
				if len(seqItem.Content) >= 2 {
					if v := strings.TrimSpace(seqItem.Content[1].Value); v != "" {
						refs = append(refs, v)
					}
				}
			}
		}
	} else if v := strings.TrimSpace(valNode.Value); v != "" {
		refs = append(refs, v)
	}
	return refs
}

// decodeGrainsPayload base64-decodes and unmarshals a minion's JSON grains payload,
// returning an empty map on missing or malformed input.
func decodeGrainsPayload(encoded string) map[string]any {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return map[string]any{}
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return map[string]any{}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed == nil {
		return map[string]any{}
	}
	return parsed
}

// buildStateSteps compiles and renders the requested state (or highstate via top.pps)
// for a minion, embedding file.managed sources and template outputs into each step.
func buildStateSteps(cfg MasterConfig, minionID string, groups []string, minionGrains map[string]any, stateArg string) ([]protocol.StateStep, error) {
	// Pillars are loaded strictly from Master-authoritative groups and mTLS CN.
	// Grains are injected ONLY into the template rendering context under .grains.
	pillarData := loadPillarForMinion(cfg.PillarRoots, minionID, groups)
	if minionGrains == nil {
		minionGrains = map[string]any{}
	}
	pillarData["grains"] = minionGrains

	var stateNames []string
	if stateArg != "" && stateArg != "highstate" {
		stateNames = []string{strings.TrimSuffix(stateArg, ".pps")}
	} else {
		topPath := filepath.Join(cfg.StateTree, "top.pps")
		if topBytes, err := masterFileCache.ReadFile(topPath); err == nil {
			var err error
			stateNames, err = parseTopPPS(string(topBytes), minionID, groups)
			if err != nil {
				return nil, err
			}
			if len(stateNames) == 0 {
				return nil, nil
			}
		} else {
			stateNames = []string{"base"}
		}
	}

	var steps []protocol.StateStep
	visited := make(map[string]bool)
	inStack := make(map[string]bool)
	var stack []string

	var loadState func(stateName string) error
	loadState = func(stateName string) error {
		cleanState := strings.TrimSuffix(strings.TrimSpace(stateName), ".pps")
		if cleanState == "" {
			return nil
		}
		if inStack[cleanState] {
			return fmt.Errorf("circular include detected: %s -> %s", strings.Join(stack, " -> "), cleanState)
		}
		if visited[cleanState] {
			return nil
		}

		ppsPath, err := safeJoinUnderRoot(cfg.StateTree, cleanState+".pps")
		if err != nil {
			return fmt.Errorf("invalid state name %q: %v", stateName, err)
		}

		rawContent, err := masterFileCache.ReadFile(ppsPath)
		if err != nil {
			return fmt.Errorf("failed to read state manifest %s: %v", ppsPath, err)
		}

		renderedPPS, err := renderTemplate(string(rawContent), pillarData)
		if err != nil {
			return fmt.Errorf("failed to render state %s: %v", cleanState, err)
		}

		includes, parsedSteps, err := parsePPSManifestWithIncludes(renderedPPS)
		if err != nil {
			return fmt.Errorf("failed to parse state %s: %v", cleanState, err)
		}

		inStack[cleanState] = true
		stack = append(stack, cleanState)

		for _, inc := range includes {
			if err := loadState(inc); err != nil {
				return err
			}
		}

		for _, step := range parsedSteps {
			stepArgs := make(map[string]string, len(step.Args))
			for k, v := range step.Args {
				stepArgs[k] = v
			}

			if step.Function == "file.managed" && stepArgs["source"] != "" {
				fileBytes, err := readStateTreeFile(cfg.StateTree, stepArgs["source"])
				if err != nil {
					return err
				}
				if stepArgs["template"] == "true" {
					renderedFile, err := renderTemplate(string(fileBytes), pillarData)
					if err != nil {
						return fmt.Errorf("failed to render file %s: %v", stepArgs["source"], err)
					}
					stepArgs["content"] = renderedFile
				} else if !utf8.Valid(fileBytes) {
					stepArgs["content"] = base64.StdEncoding.EncodeToString(fileBytes)
					stepArgs["encoding"] = "base64"
				} else {
					stepArgs["content"] = string(fileBytes)
				}
			}

			steps = append(steps, protocol.StateStep{
				ID:        step.ID,
				Function:  step.Function,
				Arg:       step.Arg,
				Args:      stepArgs,
				Watch:     step.Watch,
				Require:   step.Require,
				OnChanges: step.OnChanges,
			})
		}

		stack = stack[:len(stack)-1]
		delete(inStack, cleanState)
		visited[cleanState] = true
		return nil
	}

	for _, stateName := range stateNames {
		if err := loadState(stateName); err != nil {
			return nil, err
		}
	}

	return steps, nil
}

// sendStepAndWait sends a single CommandRequest to a minion session tagged with a
// unique request_id so multiple concurrent commands can multiplex over one mTLS tunnel.
func sendStepAndWait(m *MinionSession, stepReq protocol.CommandRequest, timeout time.Duration) (protocol.CommandResponse, error) {
	reqID := nextRequestID()
	stepReq.RequestID = reqID

	payload, err := json.Marshal(stepReq)
	if err != nil {
		return protocol.CommandResponse{}, fmt.Errorf("error marshaling command [%s]: %v", stepReq.Function, err)
	}
	payload = append(payload, '\n')

	respCh := make(chan protocol.CommandResponse, 1)

	m.PendingMu.Lock()
	if m.Closed {
		m.PendingMu.Unlock()
		return protocol.CommandResponse{}, fmt.Errorf("minion disconnected while executing [%s]", stepReq.Function)
	}
	if m.Pending == nil {
		m.Pending = make(map[string]chan protocol.CommandResponse)
	}
	m.Pending[reqID] = respCh
	m.PendingMu.Unlock()

	defer func() {
		m.PendingMu.Lock()
		delete(m.Pending, reqID)
		m.PendingMu.Unlock()
	}()

	m.WriteMu.Lock()
	_, writeErr := m.Conn.Write(payload)
	m.WriteMu.Unlock()
	if writeErr != nil {
		return protocol.CommandResponse{}, fmt.Errorf("error sending command [%s]: %v", stepReq.Function, writeErr)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resp, ok := <-respCh:
		if !ok {
			return protocol.CommandResponse{}, fmt.Errorf("minion disconnected while executing [%s]", stepReq.Function)
		}
		return resp, nil
	case resp, ok := <-m.RespChan:
		if !ok {
			return protocol.CommandResponse{}, fmt.Errorf("minion disconnected while executing [%s]", stepReq.Function)
		}
		return resp, nil
	case <-timer.C:
		return protocol.CommandResponse{}, fmt.Errorf("timeout waiting for response on step [%s] (%v)", stepReq.Function, timeout)
	}
}

// handleManageCommand executes Master-side fleet status queries (manage.status, manage.up, manage.down).
func handleManageCommand(cfg MasterConfig, req protocol.CommandRequest) protocol.CommandResponse {
	acceptedDir := filepath.Join(cfg.CertDir, "accepted")
	acceptedSet := make(map[string]bool)
	if entries, err := os.ReadDir(acceptedDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".crt") {
				acceptedSet[strings.TrimSuffix(e.Name(), ".crt")] = true
			}
		}
	}

	minionsMutex.Lock()
	connectedSet := make(map[string]bool, len(connectedMinions))
	for id := range connectedMinions {
		connectedSet[id] = true
	}
	minionsMutex.Unlock()

	var up, down []string
	for id := range connectedSet {
		up = append(up, id)
	}
	for id := range acceptedSet {
		if !connectedSet[id] {
			down = append(down, id)
		}
	}
	sort.Strings(up)
	sort.Strings(down)

	switch req.Function {
	case "manage.up":
		if len(up) == 0 {
			return protocol.CommandResponse{MinionID: "master", Output: "(none)"}
		}
		return protocol.CommandResponse{MinionID: "master", Output: strings.Join(up, "\n")}

	case "manage.down":
		if len(down) == 0 {
			return protocol.CommandResponse{MinionID: "master", Output: "(none)"}
		}
		return protocol.CommandResponse{MinionID: "master", Output: strings.Join(down, "\n")}

	case "manage.status":
		var out strings.Builder
		fmt.Fprintf(&out, "Up (%d):\n", len(up))
		if len(up) == 0 {
			out.WriteString("  (none)\n")
		} else {
			for _, id := range up {
				out.WriteString("  " + id + "\n")
			}
		}
		fmt.Fprintf(&out, "Down (%d):\n", len(down))
		if len(down) == 0 {
			out.WriteString("  (none)\n")
		} else {
			for _, id := range down {
				out.WriteString("  " + id + "\n")
			}
		}
		return protocol.CommandResponse{MinionID: "master", Output: strings.TrimSpace(out.String())}

	default:
		return protocol.CommandResponse{MinionID: "master", Error: "Unknown manage command: " + req.Function}
	}
}

// computeBatchSize parses a --batch value ("2" or "25%") into a positive wave size.
func computeBatchSize(raw string, total int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return total, nil
	}
	if total <= 0 {
		return 0, nil
	}
	if strings.HasSuffix(trimmed, "%") {
		pctStr := strings.TrimSpace(strings.TrimSuffix(trimmed, "%"))
		pct, err := strconv.ParseFloat(pctStr, 64)
		if err != nil || pct <= 0 || pct > 100 {
			return 0, fmt.Errorf("invalid batch percentage %q (must be between 1%% and 100%%)", raw)
		}
		n := int(math.Floor(float64(total) * pct / 100.0))
		if n < 1 {
			n = 1
		}
		return n, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid batch size %q (must be a positive integer or percentage)", raw)
	}
	if n > total {
		n = total
	}
	return n, nil
}

// handleJobsCommand serves Master job cache queries (jobs.list, jobs.lookup).
func handleJobsCommand(cfg MasterConfig, req protocol.CommandRequest) []protocol.CommandResponse {
	store := getJobStore(cfg)

	switch req.Function {
	case "jobs.list":
		limit := 20
		if n, err := strconv.Atoi(strings.TrimSpace(req.Arg)); err == nil && n > 0 {
			limit = n
		}
		list := store.List(limit)
		if len(list) == 0 {
			return []protocol.CommandResponse{{MinionID: "master", Output: "(no jobs recorded)"}}
		}
		var out strings.Builder
		out.WriteString("JID                   STATUS      FUNCTION             TARGET                 STARTED (UTC)\n")
		for _, j := range list {
			fn := j.Function
			if j.Arg != "" {
				fn = fn + " " + j.Arg
			}
			if len(fn) > 20 {
				fn = fn[:17] + "..."
			}
			tgt := j.Target
			if len(tgt) > 22 {
				tgt = tgt[:19] + "..."
			}
			fmt.Fprintf(&out, "%-21s %-11s %-20s %-22s %s\n",
				j.JID, j.Status, fn, tgt, j.StartedAt.Format("2006-01-02 15:04:05"))
		}
		return []protocol.CommandResponse{{MinionID: "master", Output: strings.TrimSpace(out.String())}}

	case "jobs.lookup":
		jid := strings.TrimSpace(req.Arg)
		if jid == "" {
			return []protocol.CommandResponse{{MinionID: "master", Error: "jobs.lookup requires a JID argument"}}
		}
		rec, ok := store.Get(jid)
		if !ok {
			return []protocol.CommandResponse{{MinionID: "master", Error: fmt.Sprintf("Job '%s' not found", jid)}}
		}
		if rec.Status == "running" {
			return []protocol.CommandResponse{{
				MinionID: "master",
				Output:   fmt.Sprintf("Job %s is still running (function: %s, targets: %s, started: %s)", rec.JID, rec.Function, strings.Join(rec.Targets, ", "), rec.StartedAt.Format(time.RFC3339)),
			}}
		}
		if len(rec.Results) == 0 {
			return []protocol.CommandResponse{{
				MinionID: "master",
				Output:   fmt.Sprintf("Job %s finished with status '%s' and no minion results.", rec.JID, rec.Status),
			}}
		}
		return rec.Results

	default:
		return []protocol.CommandResponse{{MinionID: "master", Error: "Unknown jobs command: " + req.Function}}
	}
}

// formatShowPPS renders a compiled slice of StateSteps into human-readable YAML
// (truncating large inline file payloads so plans remain easy to inspect).
func formatShowPPS(steps []protocol.StateStep) string {
	type displayStep struct {
		ID        string            `yaml:"id,omitempty"`
		Function  string            `yaml:"function"`
		Arg       string            `yaml:"arg,omitempty"`
		Args      map[string]string `yaml:"args,omitempty"`
		Watch     []string          `yaml:"watch,omitempty"`
		Require   []string          `yaml:"require,omitempty"`
		OnChanges []string          `yaml:"onchanges,omitempty"`
	}
	view := make([]displayStep, 0, len(steps))
	for _, s := range steps {
		argsCopy := make(map[string]string, len(s.Args))
		for k, v := range s.Args {
			if k == "content" && len(v) > 200 {
				argsCopy[k] = fmt.Sprintf("<%d bytes>", len(v))
			} else {
				argsCopy[k] = v
			}
		}
		view = append(view, displayStep{
			ID:        s.ID,
			Function:  s.Function,
			Arg:       s.Arg,
			Args:      argsCopy,
			Watch:     s.Watch,
			Require:   s.Require,
			OnChanges: s.OnChanges,
		})
	}
	b, err := yaml.Marshal(view)
	if err != nil {
		return fmt.Sprintf("%v", view)
	}
	return strings.TrimSpace(string(b))
}

// handleCLICommand decodes a command from the pepper CLI socket, resolves matching
// minions (or handles key.*/manage.* commands), dispatches steps (optionally in batches),
// and writes back results.
func handleCLICommand(cliConn net.Conn, cfg MasterConfig) {
	defer cliConn.Close()

	var req protocol.CommandRequest
	if err := json.NewDecoder(cliConn).Decode(&req); err != nil {
		return
	}

	var cliWriteMu sync.Mutex
	writeStreamResponse := func(resp protocol.CommandResponse) {
		cliWriteMu.Lock()
		defer cliWriteMu.Unlock()
		_ = json.NewEncoder(cliConn).Encode(resp)
	}
	writeCLIResponses := func(resps []protocol.CommandResponse) {
		if req.Stream {
			for _, r := range resps {
				writeStreamResponse(r)
			}
			return
		}
		cliWriteMu.Lock()
		defer cliWriteMu.Unlock()
		_ = json.NewEncoder(cliConn).Encode(resps)
	}

	if strings.HasPrefix(req.Function, "key.") {
		resp := handleKeyCommand(cfg, req)
		writeCLIResponses([]protocol.CommandResponse{resp})
		return
	}

	if strings.HasPrefix(req.Function, "manage.") {
		resp := handleManageCommand(cfg, req)
		writeCLIResponses([]protocol.CommandResponse{resp})
		return
	}

	if strings.HasPrefix(req.Function, "jobs.") {
		resps := handleJobsCommand(cfg, req)
		writeCLIResponses(resps)
		return
	}

	type targetEntry struct {
		session *MinionSession
		groups  []string
	}

	// Validate expression syntax even if no minions are connected, and load nodegroups once per command.
	nodegroups := loadNodegroups(cfg)
	minionsMutex.Lock()
	var targets []targetEntry
	var matchErr error

	if _, err := targeting.Match(req.Target, targeting.MinionView{ID: "_syntax_check"}); err != nil {
		matchErr = err
	} else {
		for id, session := range connectedMinions {
			groups := matchGroupsForMinion(nodegroups, id)
			matched, err := targeting.Match(req.Target, targeting.MinionView{
				ID:     id,
				Groups: groups,
				Grains: session.GetGrains(),
			})
			if err != nil {
				matchErr = err
				break
			}
			if matched {
				targets = append(targets, targetEntry{session: session, groups: groups})
			}
		}
	}
	minionsMutex.Unlock()

	if matchErr != nil {
		writeCLIResponses([]protocol.CommandResponse{{
			MinionID: req.Target,
			Error:    fmt.Sprintf("Invalid target expression: %v", matchErr),
		}})
		return
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].session.ID < targets[j].session.ID
	})

	var results []protocol.CommandResponse
	if len(targets) == 0 {
		slog.Info("command matched no connected minions", "target", req.Target, "function", req.Function)
		results = append(results, protocol.CommandResponse{
			MinionID: req.Target,
			Error:    "No connected minion matches the target",
		})
		writeCLIResponses(results)
		return
	}

	batchSize, err := computeBatchSize(req.Args["batch"], len(targets))
	if err != nil {
		writeCLIResponses([]protocol.CommandResponse{{
			MinionID: "master",
			Error:    err.Error(),
		}})
		return
	}
	if cfg.MaxConcurrentTargets > 0 && batchSize > cfg.MaxConcurrentTargets {
		batchSize = cfg.MaxConcurrentTargets
	}

	isStateRun := req.Function == "state.apply" || req.Function == "state.highstate"
	queueMode := strings.EqualFold(req.Args["queue"], "true")
	testMode := strings.EqualFold(req.Args["test"], "true")
	asyncMode := strings.EqualFold(req.Args["async"], "true")

	jid := jobs.GenerateJID()
	targetIDs := make([]string, len(targets))
	for i, t := range targets {
		targetIDs[i] = t.session.ID
	}

	store := getJobStore(cfg)
	store.Create(jobs.JobRecord{
		JID:       jid,
		Target:    req.Target,
		Function:  req.Function,
		Arg:       req.Arg,
		Args:      req.Args,
		Async:     asyncMode,
		Status:    "running",
		StartedAt: time.Now().UTC(),
		Targets:   targetIDs,
	})

	slog.Info("dispatching command", "jid", jid, "target", req.Target, "function", req.Function, "arg", req.Arg, "test", testMode, "queue", queueMode, "async", asyncMode, "batch", req.Args["batch"], "matched_minions", len(targets))

	var resultsMu sync.Mutex

	runForTarget := func(m *MinionSession, groups []string) protocol.CommandResponse {
		// Master-side utility functions (do not require round-trip execution on minion).
		switch req.Function {
		case "pillar.items":
			pData := loadPillarForMinion(cfg.PillarRoots, m.ID, groups)
			return protocol.CommandResponse{MinionID: m.ID, Output: grains.FormatValue(pData)}

		case "pillar.get":
			key := strings.TrimSpace(req.Arg)
			if key == "" {
				key = strings.TrimSpace(req.Args["key"])
			}
			if key == "" {
				return protocol.CommandResponse{MinionID: m.ID, Error: "pillar.get requires a pillar key argument"}
			}
			pData := loadPillarForMinion(cfg.PillarRoots, m.ID, groups)
			val, ok := grains.Get(pData, key)
			if !ok {
				return protocol.CommandResponse{MinionID: m.ID, Output: ""}
			}
			return protocol.CommandResponse{MinionID: m.ID, Output: grains.FormatValue(val)}

		case "state.show_pps":
			stateArg := req.Arg
			if stateArg == "" {
				stateArg = "highstate"
			}
			steps, err := buildStateSteps(cfg, m.ID, groups, m.GetGrains(), stateArg)
			if err != nil {
				return protocol.CommandResponse{MinionID: m.ID, Error: err.Error()}
			}
			if len(steps) == 0 {
				return protocol.CommandResponse{MinionID: m.ID, Output: "No states matched in top.pps. Nothing to do."}
			}
			return protocol.CommandResponse{MinionID: m.ID, Output: formatShowPPS(steps)}

		case "minion.upgrade":
			return executeMinionUpgrade(cfg, m, req, testMode)
		}

		if isStateRun {
			if !m.StateMu.TryLock() {
				if !queueMode {
					return protocol.CommandResponse{
						MinionID: m.ID,
						Error:    "Another state run is already in progress on this minion (pass queue=true or --queue to wait)",
					}
				}
				slog.Info("state run queued waiting for active state on minion", "minion_id", m.ID, "state", req.Arg)
				m.StateMu.Lock()
			}
			defer m.StateMu.Unlock()
		}

		var combinedOutputs []string
		combinedChanges := make(map[string]string)
		failedRefs := make(map[string]bool)
		var stateResults []protocol.StateResult
		var stepError string

		var steps []protocol.StateStep
		if isStateRun {
			stateArg := req.Arg
			if req.Function == "state.highstate" {
				stateArg = "highstate"
			}
			var err error
			steps, err = buildStateSteps(cfg, m.ID, groups, m.GetGrains(), stateArg)
			if err != nil {
				stepError = err.Error()
			} else if len(steps) == 0 {
				return protocol.CommandResponse{
					MinionID: m.ID,
					Output:   "No states matched in top.pps. Nothing to do.",
				}
			}
		} else {
			steps = append(steps, protocol.StateStep{
				Function: req.Function,
				Arg:      req.Arg,
				Args:     req.Args,
			})
		}

		if stepError == "" {
			for _, step := range steps {
				if isStateRun {
					// 1. Evaluate `require:` prerequisites.
					if failedReq := protocol.FailedRequirement(step, failedRefs); failedReq != "" {
						skipMsg := fmt.Sprintf("Prerequisite '%s' failed — skipped", failedReq)
						stateResults = append(stateResults, protocol.StateResult{
							ID:       step.ID,
							Function: step.Function,
							Name:     protocol.StepTargetName(step),
							Result:   false,
							Test:     testMode,
							Comment:  skipMsg,
						})
						if step.ID != "" {
							failedRefs[step.ID] = true
						}
						if tgt := protocol.StepTargetName(step); tgt != "" {
							failedRefs[tgt] = true
						}
						if stepError == "" {
							stepError = skipMsg
						}
						continue
					}

					// 2. Evaluate `onchanges:` triggers.
					if !protocol.ShouldRunOnChanges(step, combinedChanges) {
						stateResults = append(stateResults, protocol.StateResult{
							ID:       step.ID,
							Function: step.Function,
							Name:     protocol.StepTargetName(step),
							Result:   true,
							Changed:  false,
							Test:     testMode,
							Comment:  "No watched prerequisites changed. Skipping.",
						})
						continue
					}
				}

				stepArgs := make(map[string]string, len(step.Args))
				for k, v := range step.Args {
					stepArgs[k] = v
				}

				if testMode {
					stepArgs["test"] = "true"
				}
				if isStateRun {
					stepArgs["state_run"] = "true"
					if queueMode {
						stepArgs["queue"] = "true"
					}
				}

				if step.Function == "service.running" && protocol.MatchesWatch(step, combinedChanges) {
					stepArgs["reload"] = "true"
				}

				stepReq := protocol.CommandRequest{
					Target:   m.ID,
					Function: step.Function,
					Arg:      step.Arg,
					Args:     stepArgs,
				}

				stepStart := time.Now()
				var resp protocol.CommandResponse
				var err error
				if step.Function == "file.managed" && stepArgs["name"] != "" {
					resp, err = dispatchFileManagedStep(m, stepReq, testMode)
				} else {
					resp, err = sendStepAndWait(m, stepReq, 120*time.Second)
				}
				elapsed := time.Since(stepStart)
				if err != nil {
					stepError = err.Error()
					if isStateRun {
						stateResults = append(stateResults, output.BuildStateResult(step, protocol.CommandResponse{
							MinionID: m.ID,
							Error:    stepError,
						}, testMode, elapsed))
					}
					break
				}

				// If minion returned refreshed grains (grains.refresh / saltutil.refresh_grains),
				// update the Master's cached grains immediately without reconnecting.
				if len(resp.Grains) > 0 {
					m.SetGrains(resp.Grains)
					slog.Info("updated cached grains for minion", "minion_id", m.ID)
				}

				if isStateRun {
					stateResults = append(stateResults, output.BuildStateResult(step, resp, testMode, elapsed))
				} else if resp.Output != "" {
					combinedOutputs = append(combinedOutputs, resp.Output)
				}

				if len(resp.Changes) > 0 {
					for k, v := range resp.Changes {
						if k != "diff" {
							combinedChanges[k] = v
						}
					}
					if step.ID != "" {
						combinedChanges[step.ID] = "changed"
					}
				}

				if resp.Error != "" {
					if stepError == "" {
						stepError = resp.Error
					}
					if isStateRun {
						if step.ID != "" {
							failedRefs[step.ID] = true
						}
						if tgt := protocol.StepTargetName(step); tgt != "" {
							failedRefs[tgt] = true
						}
						continue
					}
					break
				}
			}
		}

		return protocol.CommandResponse{
			MinionID: m.ID,
			Output:   strings.Join(combinedOutputs, "\n"),
			Changes:  combinedChanges,
			States:   stateResults,
			Error:    stepError,
		}
	}

	cmdStart := time.Now()
	executeAllWaves := func(streamLive bool) []protocol.CommandResponse {
		var waveResults []protocol.CommandResponse
		for start := 0; start < len(targets); start += batchSize {
			end := start + batchSize
			if end > len(targets) {
				end = len(targets)
			}
			wave := targets[start:end]
			if batchSize < len(targets) {
				slog.Info("executing batch wave", "jid", jid, "wave_start", start+1, "wave_end", end, "total", len(targets))
			}

			var wg sync.WaitGroup
			for _, target := range wave {
				wg.Add(1)
				go func(m *MinionSession, groups []string) {
					defer wg.Done()
					finalResp := runForTarget(m, groups)
					store.RecordResult(jid, finalResp)
					if streamLive {
						writeStreamResponse(finalResp)
					}
					resultsMu.Lock()
					waveResults = append(waveResults, finalResp)
					resultsMu.Unlock()
				}(target.session, target.groups)
			}
			wg.Wait()
		}

		sort.Slice(waveResults, func(i, j int) bool {
			return waveResults[i].MinionID < waveResults[j].MinionID
		})
		store.Complete(jid, waveResults)

		errCount := 0
		for _, r := range waveResults {
			if r.Error != "" {
				errCount++
			}
		}
		metrics.recordCommand(time.Since(cmdStart), errCount)
		slog.Info("command completed", "jid", jid, "target", req.Target, "function", req.Function, "minions", len(waveResults), "errors", errCount)
		return waveResults
	}

	if asyncMode {
		go executeAllWaves(false)
		writeCLIResponses([]protocol.CommandResponse{{
			MinionID: "master",
			Output: fmt.Sprintf("Executed command asynchronously with Job ID: %s\nTargeted minions: %s\nRun 'pepper jobs lookup %s' to view results.",
				jid, strings.Join(targetIDs, ", "), jid),
		}})
		return
	}

	if req.Stream {
		_ = executeAllWaves(true)
		return
	}

	results = executeAllWaves(false)
	_ = json.NewEncoder(cliConn).Encode(results)
}

// readBoundedLine reads a newline-delimited line from r, failing if the line
// exceeds maxBytes to guard against unbounded memory consumption.
func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		if buf.Len()+len(chunk) > maxBytes {
			return "", fmt.Errorf("line exceeds maximum allowed size (%d bytes)", maxBytes)
		}
		buf.Write(chunk)
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

// handleMinionConnection authenticates a minion's mTLS connection against the
// accepted certificate store and handles either a one-shot FETCH_PLAN or a persistent REGISTER session.
func handleMinionConnection(conn net.Conn, cfg MasterConfig) {
	remoteAddr := conn.RemoteAddr().String()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return
	}

	// Enforce a strict deadline for TLS handshake and initial protocol line.
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		slog.Warn("mTLS handshake failed", "remote", remoteAddr, "err", err)
		_ = conn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = conn.Close()
		return
	}

	peerCert := state.PeerCertificates[0]
	minionID := sanitizeMinionID(peerCert.Subject.CommonName)
	if minionID == "" {
		slog.Warn("rejected minion with invalid certificate CN", "remote", remoteAddr)
		_ = conn.Close()
		return
	}

	// Verify exact match against accepted/<minionID>.crt so revoked certs can never be reused.
	if err := verifyAcceptedCert(cfg.CertDir, minionID, peerCert); err != nil {
		slog.Warn("rejected minion connection", "minion_id", minionID, "remote", remoteAddr, "reason", err)
		_ = conn.Close()
		return
	}

	reader := bufio.NewReader(conn)
	line, err := readBoundedLine(reader, maxControlLine)
	if err != nil {
		_ = conn.Close()
		return
	}

	// Clear the handshake/control deadline once initial framing succeeds.
	_ = conn.SetDeadline(time.Time{})

	cleanLine := strings.TrimSpace(line)

	if strings.HasPrefix(cleanLine, "FETCH_PLAN:") {
		defer conn.Close()
		payload := strings.TrimPrefix(cleanLine, "FETCH_PLAN:")
		parts := strings.SplitN(payload, "|", 4)

		var stateArg string
		var reqGrains map[string]any
		if len(parts) >= 3 {
			stateArg = strings.TrimSpace(parts[2])
		}
		if len(parts) == 4 {
			reqGrains = decodeGrainsPayload(parts[3])
		}

		// Authoritative identity (CN) and Master-defined groups only.
		groups := resolveGroupsForMinion(cfg, minionID)
		steps, err := buildStateSteps(cfg, minionID, groups, reqGrains, stateArg)
		var planResp protocol.PlanFetchResponse
		if err != nil {
			planResp.Error = err.Error()
		} else {
			planResp.Steps = steps
		}

		respBytes, err := json.Marshal(planResp)
		if err != nil {
			return
		}
		respBytes = append(respBytes, '\n')
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, _ = conn.Write(respBytes)
		slog.Info("served rendered state plan", "state", stateArg, "minion_id", minionID, "groups", groups, "remote", remoteAddr)
		return
	}

	if strings.HasPrefix(cleanLine, "RENEW_CERT:") {
		defer conn.Close()
		csrB64 := strings.TrimSpace(strings.TrimPrefix(cleanLine, "RENEW_CERT:"))
		csrPEM, err := base64.StdEncoding.DecodeString(csrB64)
		if err != nil {
			slog.Warn("invalid base64 CSR in RENEW_CERT", "minion_id", minionID, "remote", remoteAddr)
			return
		}
		newCertPEM, err := signCSR(cfg, csrPEM, minionID)
		if err != nil {
			slog.Warn("failed to sign renewal CSR", "minion_id", minionID, "err", err)
			return
		}
		caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
		if err != nil {
			return
		}

		// Atomically replace accepted/<minionID>.crt so revocation checks immediately use the renewed cert.
		acceptedDir := filepath.Join(cfg.CertDir, "accepted")
		acceptedPath := filepath.Join(acceptedDir, minionID+".crt")
		tmp, err := os.CreateTemp(acceptedDir, ".renew-*")
		if err != nil {
			slog.Error("failed to create temp file for renewed cert", "minion_id", minionID, "err", err)
			return
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(newCertPEM); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return
		}
		_ = tmp.Close()
		_ = os.Chmod(tmpName, 0644)
		if err := os.Rename(tmpName, acceptedPath); err != nil {
			_ = os.Remove(tmpName)
			slog.Error("failed to persist renewed cert", "minion_id", minionID, "err", err)
			return
		}

		respBytes, err := json.Marshal(protocol.EnrollResponse{
			CA:   string(caCertBytes),
			Cert: string(newCertPEM),
		})
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = conn.Write(append(respBytes, '\n'))
		slog.Info("renewed client certificate over mTLS", "minion_id", minionID, "remote", remoteAddr)
		return
	}

	if !strings.HasPrefix(cleanLine, "REGISTER:") {
		slog.Warn("rejected unexpected initial frame", "minion_id", minionID, "remote", remoteAddr)
		_ = conn.Close()
		return
	}

	var minionGrains map[string]any
	regPayload := strings.TrimPrefix(cleanLine, "REGISTER:")
	regParts := strings.SplitN(regPayload, "|", 3)
	if len(regParts) == 3 {
		minionGrains = decodeGrainsPayload(regParts[2])
	}

	session := &MinionSession{
		ID:       minionID,
		Conn:     conn,
		Grains:   minionGrains,
		Pending:  make(map[string]chan protocol.CommandResponse),
		RespChan: make(chan protocol.CommandResponse, 1),
	}

	minionsMutex.Lock()
	if prev, exists := connectedMinions[minionID]; exists && prev != session {
		_ = prev.Conn.Close()
	}
	connectedMinions[minionID] = session
	minionsMutex.Unlock()
	metrics.connectsTotal.Add(1)

	groups := resolveGroupsForMinion(cfg, minionID)
	slog.Info("minion connected via mTLS 1.3", "minion_id", minionID, "groups", groups, "remote", remoteAddr)

	stopHeartbeat := make(chan struct{})
	if cfg.HeartbeatSeconds > 0 {
		go startSessionHeartbeat(session, time.Duration(cfg.HeartbeatSeconds)*time.Second, stopHeartbeat)
	}
	maybeScheduleAutoUpgrade(cfg, session)

	defer func() {
		close(stopHeartbeat)
		minionsMutex.Lock()
		if connectedMinions[minionID] == session {
			delete(connectedMinions, minionID)
		}
		minionsMutex.Unlock()
		metrics.disconnectsTotal.Add(1)
		session.closePending()
		close(session.RespChan)
		_ = conn.Close()
		slog.Info("minion disconnected", "minion_id", minionID)
	}()

	for {
		respLine, err := readBoundedLine(reader, maxResponseLine)
		if err != nil {
			break
		}

		var resp protocol.CommandResponse
		if err := json.Unmarshal([]byte(respLine), &resp); err == nil {
			session.dispatchResponse(resp)
		} else {
			slog.Warn("unstructured message from minion", "minion_id", minionID, "msg", strings.TrimSpace(respLine))
		}
	}
}

// startSessionHeartbeat periodically probes a connected minion over its multiplexed
// mTLS tunnel so silently dropped NAT/firewall connections are evicted promptly.
func startSessionHeartbeat(m *MinionSession, interval time.Duration, stopCh <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			_, err := sendStepAndWait(m, protocol.CommandRequest{
				Target:   m.ID,
				Function: "__pepper.heartbeat",
			}, 10*time.Second)
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
				}
				slog.Warn("minion heartbeat failed; closing stale connection", "minion_id", m.ID, "err", err)
				_ = m.Conn.Close()
				return
			}
		}
	}
}

// loadMasterConfig loads pepper-master.yaml from path or /opt/pepper/pepper-master.yaml,
// applying sensible defaults for any omitted fields.
func loadMasterConfig(path string) (MasterConfig, error) {
	cfg := MasterConfig{
		MasterHost:            "0.0.0.0",
		MasterPort:            9000,
		EnrollPort:            9001,
		CertDir:               "/opt/pepper/certs",
		StateTree:             "/opt/pepper/states",
		PillarRoots:           "/opt/pepper/pillars",
		SocketPath:            defaultSocketPath,
		JobsDir:               jobs.DefaultJobsDir,
		JobsRetention:         jobs.DefaultMaxStoredJobs,
		HeartbeatSeconds:      30,
		MaxPendingCSRs:        defaultMaxPendingCSRs,
		MaxConcurrentTargets:  0,
		ReleasesDir:           defaultReleasesDir,
		AutoUpgradeMinions:    false,
		MaxConcurrentUpgrades: 5,
	}

	data, err := os.ReadFile(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-master.yaml"
		data, err = os.ReadFile(altPath)
		if err != nil {
			return cfg, fmt.Errorf("config file not found at '%s' or '%s': %v", path, altPath, err)
		}
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("error parsing master YAML: %v", err)
	}
	return cfg, nil
}

// setupMasterPKI initializes the certificate directories, creates an Ed25519 Root CA
// if none exists (preserving any existing Ed25519/ECDSA/RSA CA), and issues an Ed25519
// server certificate if missing or expiring within certRenewWindow.
func setupMasterPKI(cfg MasterConfig) error {
	if err := os.MkdirAll(cfg.CertDir, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cfg.CertDir, "pending"), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cfg.CertDir, "accepted"), 0700); err != nil {
		return err
	}

	caCertPath := filepath.Join(cfg.CertDir, "ca.crt")
	caKeyPath := filepath.Join(cfg.CertDir, "ca.key")
	serverCertPath := filepath.Join(cfg.CertDir, "server.crt")
	serverKeyPath := filepath.Join(cfg.CertDir, "server.key")

	// 1. Ensure Root CA exists — NEVER regenerate CA if it already exists!
	var caCert *x509.Certificate
	var caPrivKey crypto.Signer

	_, errCACert := os.Stat(caCertPath)
	_, errCAKey := os.Stat(caKeyPath)

	if errCACert == nil && errCAKey == nil {
		var err error
		caCert, caPrivKey, err = loadCA(cfg.CertDir)
		if err != nil {
			return fmt.Errorf("failed to load existing Root CA: %w", err)
		}
	} else {
		caPubKey, newCAPrivKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		caPrivKey = newCAPrivKey
		serial, err := randomSerialNumber()
		if err != nil {
			return err
		}

		caTemplate := x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "Pepper Root CA", Organization: []string{"Pepper Orchestrator"}},
			NotBefore:             time.Now().Add(-5 * time.Minute),
			NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}

		caBytes, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, caPubKey, caPrivKey)
		if err != nil {
			return err
		}
		caCert, err = x509.ParseCertificate(caBytes)
		if err != nil {
			return err
		}

		caKeyPEM, err := marshalEd25519KeyPEM(newCAPrivKey)
		if err != nil {
			return fmt.Errorf("failed to marshal ca.key: %w", err)
		}
		if err := os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes}), 0644); err != nil {
			return fmt.Errorf("failed to write ca.crt: %w", err)
		}
		if err := os.WriteFile(caKeyPath, caKeyPEM, 0600); err != nil {
			return fmt.Errorf("failed to write ca.key: %w", err)
		}
	}

	// 2. Ensure Server certificate exists and is not expiring within certRenewWindow
	//    (can also be regenerated manually by deleting server.crt/server.key).
	_, errServerCert := os.Stat(serverCertPath)
	_, errServerKey := os.Stat(serverKeyPath)
	if errServerCert == nil && errServerKey == nil {
		if srvBytes, err := os.ReadFile(serverCertPath); err == nil {
			if block, _ := pem.Decode(srvBytes); block != nil {
				if srvCert, err := x509.ParseCertificate(block.Bytes); err == nil {
					if time.Until(srvCert.NotAfter) > certRenewWindow {
						return nil
					}
					slog.Info("server certificate expiring soon; auto-regenerating using existing Root CA", "expires_at", srvCert.NotAfter.Format(time.RFC3339))
				}
			}
		} else {
			return nil
		}
	}

	serverPubKey, serverPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	dnsNames := []string{"localhost", "pepper-master"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1")}

	if cfg.MasterHost != "" && cfg.MasterHost != "0.0.0.0" {
		if ip := net.ParseIP(cfg.MasterHost); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, cfg.MasterHost)
		}
	}
	for _, san := range cfg.CertSANs {
		if ip := net.ParseIP(san); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else if san != "" {
			dnsNames = append(dnsNames, san)
		}
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return err
	}

	serverTemplate := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pepper-master"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
	}

	serverBytes, err := x509.CreateCertificate(rand.Reader, &serverTemplate, caCert, serverPubKey, caPrivKey)
	if err != nil {
		return err
	}

	serverKeyPEM, err := marshalEd25519KeyPEM(serverPrivKey)
	if err != nil {
		return fmt.Errorf("failed to marshal server.key: %w", err)
	}
	if err := os.WriteFile(serverCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverBytes}), 0644); err != nil {
		return fmt.Errorf("failed to write server.crt: %w", err)
	}
	if err := os.WriteFile(serverKeyPath, serverKeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write server.key: %w", err)
	}
	return nil
}

// handleEnrollmentHTTP handles POST /enroll requests from minions, validating the CSR
// and either returning an accepted cert, auto-signing via token, or queuing the CSR for approval.
func handleEnrollmentHTTP(w http.ResponseWriter, r *http.Request, cfg MasterConfig) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST method required with CSR body", http.StatusMethodNotAllowed)
		return
	}

	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
	if !enrollLimiter.allow(clientIP) {
		slog.Warn("rate-limited enrollment request", "ip", clientIP)
		http.Error(w, "too many enrollment requests; retry later", http.StatusTooManyRequests)
		return
	}

	minionID := sanitizeMinionID(r.URL.Query().Get("minion_id"))
	if minionID == "" {
		http.Error(w, "invalid or missing minion_id", http.StatusBadRequest)
		return
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		http.Error(w, "CA not initialized", http.StatusInternalServerError)
		return
	}

	csrPEM, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil || len(csrPEM) == 0 {
		http.Error(w, "missing CSR in request body", http.StatusBadRequest)
		return
	}

	// Validate CSR signature and key strength before accepting, returning certs, or writing pending/.
	csr, err := parseAndVerifyCSR(csrPEM)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid CSR: %v", err), http.StatusBadRequest)
		return
	}

	// 1. If already approved, only return the signed cert if the CSR proves possession of the matching key.
	acceptedPath := filepath.Join(cfg.CertDir, "accepted", minionID+".crt")
	if certBytes, err := os.ReadFile(acceptedPath); err == nil {
		block, _ := pem.Decode(certBytes)
		if block == nil {
			http.Error(w, "stored accepted certificate is corrupt", http.StatusInternalServerError)
			return
		}
		acceptedCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			http.Error(w, "stored accepted certificate is invalid", http.StatusInternalServerError)
			return
		}
		if !publicKeysEqual(acceptedCert.PublicKey, csr.PublicKey) {
			http.Error(w, "CSR public key does not match accepted certificate for this minion_id", http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
			CA:   string(caCertBytes),
			Cert: string(certBytes),
		})
		return
	}

	// 2. Auto-enrollment mode with constant-time token comparison.
	providedToken := r.Header.Get("X-Pepper-Token")
	if cfg.EnrollToken != "" && subtle.ConstantTimeCompare([]byte(providedToken), []byte(cfg.EnrollToken)) == 1 {
		certPEM, err := signCSR(cfg, csrPEM, minionID)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to sign CSR: %v", err), http.StatusBadRequest)
			return
		}
		if err := os.WriteFile(acceptedPath, certPEM, 0644); err != nil {
			http.Error(w, "failed to store signed certificate", http.StatusInternalServerError)
			return
		}
		slog.Info("auto-enrolled minion via token", "minion_id", minionID, "ip", clientIP)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
			CA:   string(caCertBytes),
			Cert: string(certPEM),
		})
		return
	}

	// 3. Manual approval mode: store validated CSR in pending/ and reply 202 Accepted.
	pendingDir := filepath.Join(cfg.CertDir, "pending")
	pendingPath := filepath.Join(pendingDir, minionID+".csr")
	if _, err := os.Stat(pendingPath); os.IsNotExist(err) {
		if entries, err := os.ReadDir(pendingDir); err == nil {
			pendingCount := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".csr") {
					pendingCount++
				}
			}
			maxPending := cfg.MaxPendingCSRs
			if maxPending <= 0 {
				maxPending = defaultMaxPendingCSRs
			}
			if pendingCount >= maxPending {
				slog.Warn("pending CSR queue full; rejecting new CSR", "minion_id", minionID, "max_pending", maxPending)
				http.Error(w, "pending CSR queue is full", http.StatusTooManyRequests)
				return
			}
		}
		if err := os.WriteFile(pendingPath, csrPEM, 0644); err != nil {
			http.Error(w, "failed to store pending CSR", http.StatusInternalServerError)
			return
		}
		csrFP, _ := protocol.PEMCSRFingerprint(csrPEM)
		slog.Info("new CSR queued for manual approval", "minion_id", minionID, "csr_fingerprint", csrFP, "ip", clientIP)
	}

	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("Enrollment pending admin approval"))
}
