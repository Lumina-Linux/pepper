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
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

// masterMetrics holds lock-free operational counters exposed on the optional
// Prometheus text format /metrics endpoint.
type masterMetrics struct {
	connectsTotal      atomic.Uint64
	disconnectsTotal   atomic.Uint64
	commandsTotal      atomic.Uint64
	commandErrorsTotal atomic.Uint64
	commandDurMicros   atomic.Uint64
	commandDurCount    atomic.Uint64
	fileHashHitsTotal  atomic.Uint64
	fileTransfersTotal atomic.Uint64
	upgradesTotal      atomic.Uint64
	upgradeErrorsTotal atomic.Uint64
}

var metrics = &masterMetrics{}

// recordCommand records completion latency and error status for a dispatched command.
func (m *masterMetrics) recordCommand(elapsed time.Duration, errCount int) {
	m.commandsTotal.Add(1)
	if errCount > 0 {
		m.commandErrorsTotal.Add(uint64(errCount))
	}
	m.commandDurMicros.Add(uint64(elapsed.Microseconds()))
	m.commandDurCount.Add(1)
}

// countCertsAndExpiring counts accepted minion certs, pending CSRs, and certificates
// (server + accepted minions) expiring within certRenewWindow.
func countCertsAndExpiring(certDir string) (accepted, pending, expiringSoon int) {
	if certDir == "" {
		return 0, 0, 0
	}

	checkExpiring := func(path string) bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return false
		}
		return time.Until(cert.NotAfter) <= certRenewWindow
	}

	if checkExpiring(filepath.Join(certDir, "server.crt")) {
		expiringSoon++
	}

	acceptedDir := filepath.Join(certDir, "accepted")
	if entries, err := os.ReadDir(acceptedDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".crt") {
				accepted++
				if checkExpiring(filepath.Join(acceptedDir, e.Name())) {
					expiringSoon++
				}
			}
		}
	}

	pendingDir := filepath.Join(certDir, "pending")
	if entries, err := os.ReadDir(pendingDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".csr") {
				pending++
			}
		}
	}

	return accepted, pending, expiringSoon
}

// handleMetricsHTTP serves Pepper Master telemetry in standard Prometheus text
// exposition format using only the Go standard library.
func handleMetricsHTTP(w http.ResponseWriter, r *http.Request, cfg MasterConfig) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	minionsMutex.Lock()
	connectedCount := len(connectedMinions)
	minionsMutex.Unlock()

	acceptedCount, pendingCount, expiringCount := countCertsAndExpiring(cfg.CertDir)

	activeJobs := 0
	jobStoreMu.Lock()
	if jobStore != nil {
		activeJobs = jobStore.ActiveCount()
	}
	jobStoreMu.Unlock()

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	durSeconds := float64(metrics.commandDurMicros.Load()) / 1e6

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP pepper_master_info Pepper Master build version information.\n")
	fmt.Fprintf(&b, "# TYPE pepper_master_info gauge\n")
	fmt.Fprintf(&b, "pepper_master_info{version=%q} 1\n", Version)

	fmt.Fprintf(&b, "# HELP pepper_connected_minions Currently connected minions over mTLS 1.3.\n")
	fmt.Fprintf(&b, "# TYPE pepper_connected_minions gauge\n")
	fmt.Fprintf(&b, "pepper_connected_minions %d\n", connectedCount)

	fmt.Fprintf(&b, "# HELP pepper_accepted_minions Total accepted minion certificates.\n")
	fmt.Fprintf(&b, "# TYPE pepper_accepted_minions gauge\n")
	fmt.Fprintf(&b, "pepper_accepted_minions %d\n", acceptedCount)

	fmt.Fprintf(&b, "# HELP pepper_pending_csrs Pending minion CSRs awaiting approval.\n")
	fmt.Fprintf(&b, "# TYPE pepper_pending_csrs gauge\n")
	fmt.Fprintf(&b, "pepper_pending_csrs %d\n", pendingCount)

	fmt.Fprintf(&b, "# HELP pepper_certs_expiring_soon Certificates expiring within the 30-day renewal window.\n")
	fmt.Fprintf(&b, "# TYPE pepper_certs_expiring_soon gauge\n")
	fmt.Fprintf(&b, "pepper_certs_expiring_soon %d\n", expiringCount)

	fmt.Fprintf(&b, "# HELP pepper_minion_connections_total Cumulative minion mTLS registrations.\n")
	fmt.Fprintf(&b, "# TYPE pepper_minion_connections_total counter\n")
	fmt.Fprintf(&b, "pepper_minion_connections_total %d\n", metrics.connectsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_minion_disconnects_total Cumulative minion mTLS disconnects.\n")
	fmt.Fprintf(&b, "# TYPE pepper_minion_disconnects_total counter\n")
	fmt.Fprintf(&b, "pepper_minion_disconnects_total %d\n", metrics.disconnectsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_active_jobs Currently running Master jobs.\n")
	fmt.Fprintf(&b, "# TYPE pepper_active_jobs gauge\n")
	fmt.Fprintf(&b, "pepper_active_jobs %d\n", activeJobs)

	fmt.Fprintf(&b, "# HELP pepper_commands_total Cumulative targeted commands dispatched by Master.\n")
	fmt.Fprintf(&b, "# TYPE pepper_commands_total counter\n")
	fmt.Fprintf(&b, "pepper_commands_total %d\n", metrics.commandsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_command_errors_total Cumulative per-minion command errors.\n")
	fmt.Fprintf(&b, "# TYPE pepper_command_errors_total counter\n")
	fmt.Fprintf(&b, "pepper_command_errors_total %d\n", metrics.commandErrorsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_command_duration_seconds_sum Total seconds spent executing dispatched commands.\n")
	fmt.Fprintf(&b, "# TYPE pepper_command_duration_seconds_sum counter\n")
	fmt.Fprintf(&b, "pepper_command_duration_seconds_sum %.6f\n", durSeconds)

	fmt.Fprintf(&b, "# HELP pepper_command_duration_seconds_count Number of timed command executions.\n")
	fmt.Fprintf(&b, "# TYPE pepper_command_duration_seconds_count counter\n")
	fmt.Fprintf(&b, "pepper_command_duration_seconds_count %d\n", metrics.commandDurCount.Load())

	fmt.Fprintf(&b, "# HELP pepper_file_hash_cache_hits_total file.managed steps skipped because minion SHA256 already matched.\n")
	fmt.Fprintf(&b, "# TYPE pepper_file_hash_cache_hits_total counter\n")
	fmt.Fprintf(&b, "pepper_file_hash_cache_hits_total %d\n", metrics.fileHashHitsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_file_transfers_total file.managed payload transfers sent to minions.\n")
	fmt.Fprintf(&b, "# TYPE pepper_file_transfers_total counter\n")
	fmt.Fprintf(&b, "pepper_file_transfers_total %d\n", metrics.fileTransfersTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_minion_upgrades_total Cumulative successful minion self-upgrades.\n")
	fmt.Fprintf(&b, "# TYPE pepper_minion_upgrades_total counter\n")
	fmt.Fprintf(&b, "pepper_minion_upgrades_total %d\n", metrics.upgradesTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_minion_upgrade_errors_total Cumulative failed minion self-upgrades.\n")
	fmt.Fprintf(&b, "# TYPE pepper_minion_upgrade_errors_total counter\n")
	fmt.Fprintf(&b, "pepper_minion_upgrade_errors_total %d\n", metrics.upgradeErrorsTotal.Load())

	fmt.Fprintf(&b, "# HELP pepper_cached_files Number of state/pillar/group files currently in the Master memory cache.\n")
	fmt.Fprintf(&b, "# TYPE pepper_cached_files gauge\n")
	fmt.Fprintf(&b, "pepper_cached_files %d\n", masterFileCache.Len())

	fmt.Fprintf(&b, "# HELP pepper_goroutines Current number of Go goroutines in pepper-master.\n")
	fmt.Fprintf(&b, "# TYPE pepper_goroutines gauge\n")
	fmt.Fprintf(&b, "pepper_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintf(&b, "# HELP pepper_mem_alloc_bytes Current heap allocation in bytes.\n")
	fmt.Fprintf(&b, "# TYPE pepper_mem_alloc_bytes gauge\n")
	fmt.Fprintf(&b, "pepper_mem_alloc_bytes %d\n", mem.Alloc)

	_, _ = w.Write([]byte(b.String()))
}
