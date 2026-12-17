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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"pepper/internal/protocol"
)

const (
	upgradeSessionTTL      = 30 * time.Minute
	upgradeRollbackTimeout = 60 * time.Second
	upgradeMaxBootAttempts = 3
)

// pendingUpgradeMarker is written alongside the minion executable right before an
// atomic upgrade swap so the newly launched binary can automatically roll back to
// its .prev backup if it fails to register with the Master over mTLS 1.3.
type pendingUpgradeMarker struct {
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	BackupPath  string    `json:"backup_path"`
	CreatedAt   time.Time `json:"created_at"`
	Attempts    int       `json:"attempts"`
}

// upgradeMarkerPath returns the sentinel file path paired with exePath.
func upgradeMarkerPath(exePath string) string {
	return exePath + ".upgrade-pending"
}

// writePendingUpgradeMarker persists the pre-swap rollback marker for exePath.
func writePendingUpgradeMarker(exePath, fromVer, toVer string) error {
	m := pendingUpgradeMarker{
		FromVersion: fromVer,
		ToVersion:   toVer,
		BackupPath:  exePath + ".prev",
		CreatedAt:   time.Now().UTC(),
		Attempts:    0,
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(upgradeMarkerPath(exePath), data, 0600)
}

// readPendingUpgradeMarker loads the rollback sentinel for exePath if present.
func readPendingUpgradeMarker(exePath string) (*pendingUpgradeMarker, error) {
	data, err := os.ReadFile(upgradeMarkerPath(exePath))
	if err != nil {
		return nil, err
	}
	var m pendingUpgradeMarker
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// confirmPendingUpgrade deletes the rollback sentinel once the upgraded binary
// successfully completes an mTLS 1.3 registration with the Master.
func confirmPendingUpgrade(exePath string) {
	markerPath := upgradeMarkerPath(exePath)
	if _, err := os.Stat(markerPath); err != nil {
		return
	}
	if err := os.Remove(markerPath); err == nil {
		slog.Info("post-upgrade mTLS health check passed; cleared rollback sentinel", "exe", exePath)
	}
}

// rollbackPendingUpgrade restores the .prev backup over exePath and removes the
// pending marker so the minion does not loop indefinitely.
func rollbackPendingUpgrade(exePath string, marker *pendingUpgradeMarker) error {
	backupPath := marker.BackupPath
	if backupPath == "" {
		backupPath = exePath + ".prev"
	}
	if _, err := os.Stat(backupPath); err != nil {
		_ = os.Remove(upgradeMarkerPath(exePath))
		return fmt.Errorf("rollback backup %s not found: %w", backupPath, err)
	}
	// Copy backup to a temp file in the same directory and atomically swap it back
	// so the restore is crash-safe and works identically on Unix and Windows.
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".pepper-rollback-*")
	if err != nil {
		return fmt.Errorf("failed to create rollback temp file: %w", err)
	}
	tmpPath := tmp.Name()
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to read rollback backup %s: %w", backupPath, err)
	}
	if _, err := tmp.Write(backupBytes); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_ = tmp.Chmod(0755)
	_ = tmp.Sync()
	_ = tmp.Close()

	// Remove marker before swapping so the restored binary boots cleanly.
	_ = os.Remove(upgradeMarkerPath(exePath))

	if err := atomicReplaceBinary(tmpPath, exePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to restore previous binary %s: %w", exePath, err)
	}
	slog.Error("post-upgrade health check failed; automatically rolled back to previous binary",
		"exe", exePath, "from_version", marker.ToVersion, "restored_version", marker.FromVersion)
	return nil
}

// startUpgradeRollbackWatchdog checks for an active .upgrade-pending sentinel on
// startup. If the upgraded binary has already crashed upgradeMaxBootAttempts times
// or fails to complete an mTLS registration within timeout, it automatically restores
// the .prev backup and invokes restartFn. Returns a confirm() function to call upon
// successful Master registration.
func startUpgradeRollbackWatchdog(exePath string, timeout time.Duration, restartFn func(string)) func() {
	marker, err := readPendingUpgradeMarker(exePath)
	if err != nil {
		return func() {}
	}

	marker.Attempts++
	if updated, mErr := json.MarshalIndent(marker, "", "  "); mErr == nil {
		_ = os.WriteFile(upgradeMarkerPath(exePath), updated, 0600)
	}

	// Immediate rollback if repeated crash-restarts exceeded max attempts or deadline already elapsed.
	if marker.Attempts > upgradeMaxBootAttempts || (!marker.CreatedAt.IsZero() && time.Since(marker.CreatedAt) >= timeout) {
		slog.Warn("upgraded binary exceeded boot attempts or rollback deadline; rolling back immediately",
			"attempts", marker.Attempts, "to_version", marker.ToVersion)
		if rErr := rollbackPendingUpgrade(exePath, marker); rErr != nil {
			slog.Error("automatic rollback failed", "err", rErr)
			return func() {}
		}
		restartFn(exePath)
		return func() {}
	}

	confirmed := make(chan struct{})
	var confirmOnce sync.Once
	confirm := func() {
		confirmOnce.Do(func() {
			close(confirmed)
			confirmPendingUpgrade(exePath)
		})
	}

	remaining := timeout
	if !marker.CreatedAt.IsZero() {
		if r := timeout - time.Since(marker.CreatedAt); r < remaining {
			remaining = r
		}
	}
	if remaining < time.Second {
		remaining = time.Second
	}

	slog.Info("post-upgrade rollback watchdog active", "timeout", remaining.Round(time.Second), "target_version", marker.ToVersion, "attempt", marker.Attempts)
	go func() {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-confirmed:
			return
		case <-timer.C:
			if rErr := rollbackPendingUpgrade(exePath, marker); rErr != nil {
				slog.Error("automatic rollback failed after timeout", "err", rErr)
				return
			}
			restartFn(exePath)
		}
	}()

	return confirm
}

// stagedBinaryUpgrade tracks an active chunked binary upload on the minion,
// accumulating chunks into a temporary executable and computing a running SHA256 digest.
type stagedBinaryUpgrade struct {
	mu             sync.Mutex
	id             string
	binary         string
	targetPath     string
	tmpPath        string
	file           *os.File
	hasher         hash.Hash
	targetVersion  string
	expectedSHA256 string
	expectedIndex  int
	bytesWritten   int64
	createdAt      time.Time
}

// upgradeManager handles Master-driven chunked binary upgrades on the minion with
// opt-in gating, SHA256 integrity checks, --version smoke-testing, and atomic swaps.
type upgradeManager struct {
	mu         sync.Mutex
	sessions   map[string]*stagedBinaryUpgrade
	resolveExe func() (string, error)
	restartFn  func(exePath string)
	smokeTest  func(tmpPath, binaryName, targetVersion string) error
}

// newUpgradeManager creates an upgradeManager wired to real OS executable resolution,
// --version smoke testing, and process restart.
func newUpgradeManager() *upgradeManager {
	return &upgradeManager{
		sessions:   make(map[string]*stagedBinaryUpgrade),
		resolveExe: resolveCurrentExecutable,
		restartFn:  restartSelf,
		smokeTest:  defaultSmokeTestBinary,
	}
}

var minionUpgrader = newUpgradeManager()

// resolveCurrentExecutable returns the resolved absolute path of the running binary.
func resolveCurrentExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

// defaultSmokeTestBinary executes "<tmpPath> --version" with a 5-second timeout and
// verifies that it exits cleanly and prints targetVersion.
func defaultSmokeTestBinary(tmpPath, binaryName, targetVersion string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, tmpPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("smoke-test '%s --version' failed: %v (%s)", binaryName, err, strings.TrimSpace(string(out)))
	}
	trimmed := strings.TrimSpace(string(out))
	if targetVersion != "" && !strings.Contains(trimmed, targetVersion) {
		return fmt.Errorf("smoke-test version mismatch: expected %q in %q", targetVersion, trimmed)
	}
	return nil
}

// resolveUpgradeTargetPath maps an allowlisted binary name ("pepper-minion" or "pepper-call")
// to its destination path on disk relative to the running executable.
func (u *upgradeManager) resolveUpgradeTargetPath(binaryName string) (string, error) {
	exePath, err := u.resolveExe()
	if err != nil {
		return "", fmt.Errorf("cannot resolve minion executable path: %w", err)
	}
	switch binaryName {
	case "", "pepper-minion":
		return exePath, nil
	case "pepper-call":
		name := "pepper-call"
		if runtime.GOOS == "windows" || strings.HasSuffix(strings.ToLower(exePath), ".exe") {
			name += ".exe"
		}
		return filepath.Join(filepath.Dir(exePath), name), nil
	default:
		return "", fmt.Errorf("unsupported upgrade binary %q (allowed: pepper-minion, pepper-call)", binaryName)
	}
}

// cleanupStaleLocked removes abandoned staged upgrade sessions older than upgradeSessionTTL.
func (u *upgradeManager) cleanupStaleLocked() {
	cutoff := time.Now().Add(-upgradeSessionTTL)
	for id, st := range u.sessions {
		if st.createdAt.Before(cutoff) {
			st.mu.Lock()
			if st.file != nil {
				_ = st.file.Close()
				st.file = nil
			}
			_ = os.Remove(st.tmpPath)
			st.mu.Unlock()
			delete(u.sessions, id)
		}
	}
}

// handleUpgradeRequest dispatches __pepper.upgrade_* control RPCs from the Master.
// It returns the CommandResponse and an optional post-send callback to trigger restart
// after the response has been flushed to the Master.
func (u *upgradeManager) handleUpgradeRequest(minionID string, allowSelfUpgrade bool, currentVersion string, req protocol.CommandRequest) (protocol.CommandResponse, func()) {
	if !allowSelfUpgrade {
		return protocol.CommandResponse{
			MinionID: minionID,
			Error:    "Self-upgrade is disabled on this minion (set allow_self_upgrade: true in pepper-minion.yaml)",
		}, nil
	}

	switch req.Function {
	case "__pepper.upgrade_check":
		targetPath, err := u.resolveUpgradeTargetPath("pepper-minion")
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}, nil
		}
		dir := filepath.Dir(targetPath)
		probe, err := os.CreateTemp(dir, ".pepper-upgrade-probe-*")
		if err != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Error:    fmt.Sprintf("Target directory %s is not writable for self-upgrade: %v", dir, err),
			}, nil
		}
		probePath := probe.Name()
		_ = probe.Close()
		_ = os.Remove(probePath)

		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("READY|%s|%s", currentVersion, targetPath),
		}, nil

	case "__pepper.upgrade_begin":
		binaryName := strings.TrimSpace(req.Args["binary"])
		if binaryName == "" {
			binaryName = "pepper-minion"
		}
		targetVersion := strings.TrimPrefix(strings.TrimSpace(req.Args["target_version"]), "v")
		expectedSHA := strings.ToLower(strings.TrimSpace(req.Args["sha256"]))
		if targetVersion == "" || expectedSHA == "" {
			return protocol.CommandResponse{MinionID: minionID, Error: "__pepper.upgrade_begin requires 'target_version' and 'sha256'"}, nil
		}

		targetPath, err := u.resolveUpgradeTargetPath(binaryName)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}, nil
		}

		dir := filepath.Dir(targetPath)
		tmpFile, err := os.CreateTemp(dir, ".pepper-upgrade-*")
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create upgrade staging file in %s: %v", dir, err)}, nil
		}

		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		transferID := hex.EncodeToString(rnd[:])

		u.mu.Lock()
		u.cleanupStaleLocked()
		u.sessions[transferID] = &stagedBinaryUpgrade{
			id:             transferID,
			binary:         binaryName,
			targetPath:     targetPath,
			tmpPath:        tmpFile.Name(),
			file:           tmpFile,
			hasher:         sha256.New(),
			targetVersion:  targetVersion,
			expectedSHA256: expectedSHA,
			createdAt:      time.Now(),
		}
		u.mu.Unlock()

		return protocol.CommandResponse{MinionID: minionID, Output: transferID}, nil

	case "__pepper.upgrade_chunk":
		transferID := strings.TrimSpace(req.Args["transfer_id"])
		idx, err := strconv.Atoi(strings.TrimSpace(req.Args["index"]))
		if transferID == "" || err != nil || idx < 0 {
			return protocol.CommandResponse{MinionID: minionID, Error: "__pepper.upgrade_chunk requires valid 'transfer_id' and 'index'"}, nil
		}
		raw, err := base64.StdEncoding.DecodeString(req.Args["data"])
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid base64 upgrade chunk %d: %v", idx, err)}, nil
		}

		u.mu.Lock()
		st, ok := u.sessions[transferID]
		u.mu.Unlock()
		if !ok {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown or expired upgrade transfer_id '%s'", transferID)}, nil
		}

		st.mu.Lock()
		defer st.mu.Unlock()
		if st.file == nil {
			return protocol.CommandResponse{MinionID: minionID, Error: "Upgrade staging file is already closed"}, nil
		}
		if idx != st.expectedIndex {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Out-of-order upgrade chunk: expected %d, got %d", st.expectedIndex, idx)}, nil
		}
		if _, err := st.file.Write(raw); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed writing upgrade chunk %d: %v", idx, err)}, nil
		}
		_, _ = st.hasher.Write(raw)
		st.expectedIndex++
		st.bytesWritten += int64(len(raw))
		return protocol.CommandResponse{MinionID: minionID, Output: "OK"}, nil

	case "__pepper.upgrade_commit":
		transferID := strings.TrimSpace(req.Args["transfer_id"])
		if transferID == "" {
			return protocol.CommandResponse{MinionID: minionID, Error: "__pepper.upgrade_commit requires 'transfer_id'"}, nil
		}

		u.mu.Lock()
		st, ok := u.sessions[transferID]
		if ok {
			delete(u.sessions, transferID)
		}
		u.mu.Unlock()
		if !ok {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown or expired upgrade transfer_id '%s'", transferID)}, nil
		}

		st.mu.Lock()
		defer st.mu.Unlock()

		cleanup := true
		defer func() {
			if st.file != nil {
				_ = st.file.Close()
				st.file = nil
			}
			if cleanup {
				_ = os.Remove(st.tmpPath)
			}
		}()

		if err := st.file.Sync(); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed syncing staged binary: %v", err)}, nil
		}
		if err := st.file.Chmod(0755); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed setting executable permissions on staged binary: %v", err)}, nil
		}
		if err := st.file.Close(); err != nil {
			st.file = nil
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed closing staged binary: %v", err)}, nil
		}
		st.file = nil

		actualSHA := hex.EncodeToString(st.hasher.Sum(nil))
		if actualSHA != st.expectedSHA256 {
			return protocol.CommandResponse{
				MinionID: minionID,
				Error:    fmt.Sprintf("Upgrade SHA256 mismatch for %s: expected %s, got %s", st.binary, st.expectedSHA256, actualSHA),
			}, nil
		}

		if err := u.smokeTest(st.tmpPath, st.binary, st.targetVersion); err != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Error:    fmt.Sprintf("Pre-swap smoke test failed for %s: %v", st.binary, err),
			}, nil
		}

		if st.binary == "pepper-minion" {
			if err := writePendingUpgradeMarker(st.targetPath, currentVersion, st.targetVersion); err != nil {
				slog.Warn("failed to write post-upgrade rollback sentinel", "err", err)
			}
		}

		if err := atomicReplaceBinary(st.tmpPath, st.targetPath); err != nil {
			if st.binary == "pepper-minion" {
				_ = os.Remove(upgradeMarkerPath(st.targetPath))
			}
			return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}, nil
		}
		cleanup = false

		shouldRestart := st.binary == "pepper-minion" && !strings.EqualFold(req.Args["restart"], "false")
		var postSend func()
		if shouldRestart {
			targetExe := st.targetPath
			restartFn := u.restartFn
			postSend = func() {
				go func() {
					time.Sleep(300 * time.Millisecond)
					restartFn(targetExe)
				}()
			}
		}

		msg := fmt.Sprintf("Upgraded %s from v%s to v%s (%d bytes, backup: %s.prev)", st.binary, currentVersion, st.targetVersion, st.bytesWritten, st.targetPath)
		if shouldRestart {
			msg += "; restarting daemon..."
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   msg,
			Changes:  map[string]string{st.binary: fmt.Sprintf("v%s -> v%s", currentVersion, st.targetVersion)},
		}, postSend

	case "__pepper.upgrade_abort":
		transferID := strings.TrimSpace(req.Args["transfer_id"])
		u.mu.Lock()
		st, ok := u.sessions[transferID]
		if ok {
			delete(u.sessions, transferID)
		}
		u.mu.Unlock()
		if ok {
			st.mu.Lock()
			if st.file != nil {
				_ = st.file.Close()
				st.file = nil
			}
			_ = os.Remove(st.tmpPath)
			st.mu.Unlock()
		}
		return protocol.CommandResponse{MinionID: minionID, Output: "aborted"}, nil

	default:
		return protocol.CommandResponse{MinionID: minionID, Error: "Unknown upgrade control function: " + req.Function}, nil
	}
}
