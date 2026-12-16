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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"pepper/internal/protocol"
)

const (
	upgradeChunkSize      = 256 * 1024 // 256 KiB raw bytes per mTLS upgrade chunk
	autoUpgradeCooldown   = 10 * time.Minute
	defaultUpgradeWorkers = 5
)

var (
	autoUpgradeMu       sync.Mutex
	autoUpgradeLastTry  = make(map[string]time.Time)
	autoUpgradeSemMu    sync.Mutex
	autoUpgradeSem      chan struct{}
	autoUpgradeSemLimit int
)

// getAutoUpgradeSemaphore returns a bounded concurrency semaphore of size limit
// used to throttle background automatic minion upgrades.
func getAutoUpgradeSemaphore(limit int) chan struct{} {
	if limit <= 0 {
		limit = defaultUpgradeWorkers
	}
	autoUpgradeSemMu.Lock()
	defer autoUpgradeSemMu.Unlock()
	if autoUpgradeSem == nil || autoUpgradeSemLimit != limit {
		autoUpgradeSem = make(chan struct{}, limit)
		autoUpgradeSemLimit = limit
	}
	return autoUpgradeSem
}

// normalizeUpgradePlatform maps grain kernel/os and arch values into Go release naming.
func normalizeUpgradePlatform(minionGrains map[string]any) (goos, goarch string) {
	strVal := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := minionGrains[k]; ok && v != nil {
				if s := strings.ToLower(strings.TrimSpace(fmt.Sprint(v))); s != "" {
					return s
				}
			}
		}
		return ""
	}

	goos = strVal("kernel", "os")
	switch {
	case strings.Contains(goos, "linux"):
		goos = "linux"
	case strings.Contains(goos, "darwin") || strings.Contains(goos, "macos"):
		goos = "darwin"
	case strings.Contains(goos, "windows"):
		goos = "windows"
	case goos == "":
		goos = "linux"
	}

	goarch = strVal("arch", "cpuarch")
	switch goarch {
	case "x86_64", "amd64":
		goarch = "amd64"
	case "aarch64", "arm64":
		goarch = "arm64"
	case "armv7l", "arm":
		goarch = "arm"
	case "":
		goarch = "amd64"
	}
	return goos, goarch
}

// resolveReleaseBinary locates a staged release binary for (binaryName, targetVersion, goos, goarch)
// under releasesDir and returns its verified path, SHA256 hex digest, and byte size.
func resolveReleaseBinary(releasesDir, binaryName, targetVersion, goos, goarch string) (string, string, int64, error) {
	if strings.TrimSpace(releasesDir) == "" {
		releasesDir = defaultReleasesDir
	}
	cleanVer := strings.TrimPrefix(strings.TrimSpace(targetVersion), "v")
	if cleanVer == "" || strings.Contains(cleanVer, "..") || strings.ContainsAny(cleanVer, `/\`) {
		return "", "", 0, fmt.Errorf("invalid target version %q", targetVersion)
	}

	baseName := fmt.Sprintf("%s-%s-%s", binaryName, goos, goarch)
	candidates := []string{
		filepath.Join(cleanVer, baseName),
		filepath.Join("v"+cleanVer, baseName),
		baseName,
	}
	if goos == "windows" {
		candidates = append([]string{
			filepath.Join(cleanVer, baseName+".exe"),
			filepath.Join("v"+cleanVer, baseName+".exe"),
			baseName + ".exe",
		}, candidates...)
	}

	for _, rel := range candidates {
		fullPath, err := safeJoinUnderRoot(releasesDir, rel)
		if err != nil {
			continue
		}
		info, err := os.Stat(fullPath)
		if err != nil || info.IsDir() {
			continue
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return "", "", 0, fmt.Errorf("failed to open release binary %s: %w", fullPath, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		_ = f.Close()
		if copyErr != nil {
			return "", "", 0, fmt.Errorf("failed to hash release binary %s: %w", fullPath, copyErr)
		}
		return fullPath, hex.EncodeToString(h.Sum(nil)), n, nil
	}

	return "", "", 0, fmt.Errorf("no release binary found for %s (%s/%s v%s) in %s (expected %s)",
		binaryName, goos, goarch, cleanVer, releasesDir, filepath.Join(releasesDir, cleanVer, baseName))
}

// streamBinaryUpgrade transfers a single staged binary to minion m in 256 KiB chunks
// over mTLS 1.3 and triggers SHA256 verification, smoke-testing, and atomic replacement.
func streamBinaryUpgrade(m *MinionSession, binaryName, binPath, shaHex, targetVer string, restart bool) (protocol.CommandResponse, error) {
	beginResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "__pepper.upgrade_begin",
		Args: map[string]string{
			"binary":         binaryName,
			"target_version": targetVer,
			"sha256":         shaHex,
		},
	}, 30*time.Second)
	if err != nil {
		return protocol.CommandResponse{}, err
	}
	if beginResp.Error != "" {
		return beginResp, nil
	}
	transferID := strings.TrimSpace(beginResp.Output)

	abortUpgrade := func() {
		_, _ = sendStepAndWait(m, protocol.CommandRequest{
			Target:   m.ID,
			Function: "__pepper.upgrade_abort",
			Args:     map[string]string{"transfer_id": transferID},
		}, 10*time.Second)
	}

	f, err := os.Open(binPath)
	if err != nil {
		abortUpgrade()
		return protocol.CommandResponse{MinionID: m.ID, Error: fmt.Sprintf("Failed to open staged binary %s: %v", binPath, err)}, nil
	}
	defer f.Close()

	buf := make([]byte, upgradeChunkSize)
	chunkIdx := 0
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			writeResp, err := sendStepAndWait(m, protocol.CommandRequest{
				Target:   m.ID,
				Function: "__pepper.upgrade_chunk",
				Args: map[string]string{
					"transfer_id": transferID,
					"index":       strconv.Itoa(chunkIdx),
					"data":        base64.StdEncoding.EncodeToString(buf[:n]),
				},
			}, 60*time.Second)
			if err != nil {
				abortUpgrade()
				return protocol.CommandResponse{}, err
			}
			if writeResp.Error != "" {
				abortUpgrade()
				return writeResp, nil
			}
			chunkIdx++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			abortUpgrade()
			return protocol.CommandResponse{MinionID: m.ID, Error: fmt.Sprintf("Failed reading staged binary %s: %v", binPath, readErr)}, nil
		}
	}

	commitResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "__pepper.upgrade_commit",
		Args: map[string]string{
			"transfer_id": transferID,
			"restart":     strconv.FormatBool(restart),
		},
	}, 60*time.Second)
	if err != nil {
		abortUpgrade()
		return protocol.CommandResponse{}, err
	}
	return commitResp, nil
}

// executeMinionUpgrade orchestrates a Master-driven self-upgrade for minion m to match
// the Master's version (or an explicitly requested target version in req.Arg).
func executeMinionUpgrade(cfg MasterConfig, m *MinionSession, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	minionGrains := m.GetGrains()
	currentVer := ""
	if v, ok := minionGrains["pepper_version"]; ok && v != nil {
		currentVer = strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(v)), "v")
	}

	targetVer := strings.TrimPrefix(strings.TrimSpace(req.Arg), "v")
	if targetVer == "" {
		targetVer = strings.TrimPrefix(strings.TrimSpace(Version), "v")
	}
	force := strings.EqualFold(req.Args["force"], "true")

	if !force && currentVer != "" && currentVer == targetVer {
		return protocol.CommandResponse{
			MinionID: m.ID,
			Output:   fmt.Sprintf("Minion '%s' is already running Pepper v%s. No upgrade needed.", m.ID, targetVer),
			Changes:  map[string]string{},
		}
	}

	goos, goarch := normalizeUpgradePlatform(minionGrains)
	minionBinPath, minionSHA, minionSize, err := resolveReleaseBinary(cfg.ReleasesDir, "pepper-minion", targetVer, goos, goarch)
	if err != nil {
		metrics.upgradeErrorsTotal.Add(1)
		return protocol.CommandResponse{MinionID: m.ID, Error: err.Error()}
	}

	// Optional companion binary: if pepper-call is staged alongside pepper-minion, upgrade it too.
	callBinPath, callSHA, _, callErr := resolveReleaseBinary(cfg.ReleasesDir, "pepper-call", targetVer, goos, goarch)
	hasCompanionCall := callErr == nil

	// Probe minion readiness (opt-in allow_self_upgrade + writable executable directory).
	checkResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "__pepper.upgrade_check",
	}, 15*time.Second)
	if err != nil {
		metrics.upgradeErrorsTotal.Add(1)
		return protocol.CommandResponse{MinionID: m.ID, Error: fmt.Sprintf("Upgrade readiness check failed: %v", err)}
	}
	if checkResp.Error != "" {
		metrics.upgradeErrorsTotal.Add(1)
		return checkResp
	}

	fromLabel := currentVer
	if fromLabel == "" {
		fromLabel = "unknown"
	}

	if testMode {
		changes := map[string]string{
			"pepper-minion": fmt.Sprintf("would upgrade v%s -> v%s", fromLabel, targetVer),
		}
		extra := ""
		if hasCompanionCall {
			changes["pepper-call"] = fmt.Sprintf("would upgrade -> v%s", targetVer)
			extra = " (+ pepper-call)"
		}
		return protocol.CommandResponse{
			MinionID: m.ID,
			Output: fmt.Sprintf("[TEST] Would upgrade minion '%s' from v%s to v%s (%s/%s, %d bytes, sha256: %s)%s.",
				m.ID, fromLabel, targetVer, goos, goarch, minionSize, minionSHA[:12], extra),
			Changes: changes,
		}
	}

	combinedChanges := make(map[string]string)
	var outputs []string

	if hasCompanionCall {
		callResp, err := streamBinaryUpgrade(m, "pepper-call", callBinPath, callSHA, targetVer, false)
		if err != nil {
			metrics.upgradeErrorsTotal.Add(1)
			return protocol.CommandResponse{MinionID: m.ID, Error: fmt.Sprintf("Failed upgrading pepper-call: %v", err)}
		}
		if callResp.Error != "" {
			metrics.upgradeErrorsTotal.Add(1)
			return callResp
		}
		if callResp.Output != "" {
			outputs = append(outputs, callResp.Output)
		}
		for k, v := range callResp.Changes {
			combinedChanges[k] = v
		}
	}

	minionResp, err := streamBinaryUpgrade(m, "pepper-minion", minionBinPath, minionSHA, targetVer, true)
	if err != nil {
		metrics.upgradeErrorsTotal.Add(1)
		return protocol.CommandResponse{MinionID: m.ID, Error: fmt.Sprintf("Failed upgrading pepper-minion: %v", err)}
	}
	if minionResp.Error != "" {
		metrics.upgradeErrorsTotal.Add(1)
		return minionResp
	}
	if minionResp.Output != "" {
		outputs = append(outputs, minionResp.Output)
	}
	for k, v := range minionResp.Changes {
		combinedChanges[k] = v
	}

	metrics.upgradesTotal.Add(1)
	slog.Info("upgraded minion binary over mTLS", "minion_id", m.ID, "from", fromLabel, "to", targetVer, "platform", goos+"/"+goarch)
	return protocol.CommandResponse{
		MinionID: m.ID,
		Output:   strings.Join(outputs, "\n"),
		Changes:  combinedChanges,
	}
}

// maybeScheduleAutoUpgrade queues a concurrency-limited background self-upgrade when
// auto_upgrade_minions is enabled and a newly registered minion reports a different version.
func maybeScheduleAutoUpgrade(cfg MasterConfig, session *MinionSession) {
	if !cfg.AutoUpgradeMinions {
		return
	}
	minionGrains := session.GetGrains()
	rawVer, ok := minionGrains["pepper_version"]
	if !ok || rawVer == nil {
		return
	}
	minionVer := strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(rawVer)), "v")
	masterVer := strings.TrimPrefix(strings.TrimSpace(Version), "v")
	if minionVer == "" || minionVer == masterVer {
		return
	}

	key := session.ID + ":" + masterVer
	autoUpgradeMu.Lock()
	if last, exists := autoUpgradeLastTry[key]; exists && time.Since(last) < autoUpgradeCooldown {
		autoUpgradeMu.Unlock()
		return
	}
	autoUpgradeLastTry[key] = time.Now()
	autoUpgradeMu.Unlock()

	sem := getAutoUpgradeSemaphore(cfg.MaxConcurrentUpgrades)
	go func() {
		sem <- struct{}{}
		defer func() { <-sem }()

		// Allow registration handshake and initial state to settle briefly.
		time.Sleep(1 * time.Second)

		minionsMutex.Lock()
		active := connectedMinions[session.ID]
		minionsMutex.Unlock()
		if active != session {
			return
		}

		slog.Info("auto-upgrade triggered for mismatched minion version", "minion_id", session.ID, "minion_version", minionVer, "master_version", masterVer)
		resp := executeMinionUpgrade(cfg, session, protocol.CommandRequest{
			Target:   session.ID,
			Function: "minion.upgrade",
		}, false)
		if resp.Error != "" {
			slog.Warn("auto-upgrade failed for minion", "minion_id", session.ID, "err", resp.Error)
		} else {
			slog.Info("auto-upgrade succeeded for minion", "minion_id", session.ID, "output", resp.Output)
		}
	}()
}
