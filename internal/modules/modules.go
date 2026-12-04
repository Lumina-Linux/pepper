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

// Package modules implements local execution modules (test, grains, cmd, pkg,
// service, and file) shared by pepper-minion and pepper-call.
package modules

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"pepper/internal/grains"
	"pepper/internal/protocol"
)

// validPkgPattern restricts package names to safe characters before passing them to package managers.
var validPkgPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:@=_-]*$`)

// Execute runs a Pepper module function locally and returns a CommandResponse.
// binName and version are used for test.version output (e.g., "pepper-minion" or "pepper-call").
func Execute(minionID, binName, version string, req protocol.CommandRequest) protocol.CommandResponse {
	return ExecuteWithGrains(minionID, binName, version, nil, req)
}

// ExecuteWithGrains runs a Pepper module function with pre-collected host grains.
func ExecuteWithGrains(minionID, binName, version string, hostGrains map[string]any, req protocol.CommandRequest) protocol.CommandResponse {
	testMode := req.Args["test"] == "true"

	switch req.Function {
	case "test.ping":
		return protocol.CommandResponse{MinionID: minionID, Output: "True"}

	case "test.version":
		return protocol.CommandResponse{MinionID: minionID, Output: fmt.Sprintf("%s %s", binName, version)}

	case "grains.items":
		g := hostGrains
		if g == nil {
			g = grains.Collect(minionID, version, nil)
		}
		return protocol.CommandResponse{MinionID: minionID, Output: grains.FormatValue(g)}

	case "grains.get":
		key := strings.TrimSpace(req.Arg)
		if key == "" {
			key = strings.TrimSpace(req.Args["key"])
		}
		if key == "" {
			return protocol.CommandResponse{MinionID: minionID, Error: "grains.get requires a grain key argument"}
		}
		g := hostGrains
		if g == nil {
			g = grains.Collect(minionID, version, nil)
		}
		val, ok := grains.Get(g, key)
		if !ok {
			return protocol.CommandResponse{MinionID: minionID, Output: ""}
		}
		return protocol.CommandResponse{MinionID: minionID, Output: grains.FormatValue(val)}

	case "cmd.run":
		return execCmdRun(minionID, req, testMode)

	case "pkg.installed":
		return execPkgInstalled(minionID, req, testMode)

	case "service.running":
		return execServiceRunning(minionID, req, testMode)

	case "file.managed":
		return execFileManaged(minionID, req, testMode)

	default:
		return protocol.CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("Unknown module or function: %s", req.Function),
		}
	}
}

// execCmdRun executes a shell command (via /bin/sh on Unix or PowerShell on Windows)
// and returns its combined stdout/stderr output.
func execCmdRun(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	cmdStr := req.Arg
	if cmdStr == "" {
		cmdStr = req.Args["name"]
	}
	if cmdStr == "" {
		cmdStr = req.Args["command"]
	}
	if cmdStr == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "cmd.run requires a command argument"}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would execute command: %s", cmdStr),
			Changes:  map[string]string{"cmd": "would run"},
		}
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell", "-Command", cmdStr)
	} else {
		cmd = exec.Command("/bin/sh", "-c", cmdStr)
	}

	out, err := cmd.CombinedOutput()
	outputStr := strings.TrimSpace(string(out))
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Output: outputStr, Error: err.Error()}
	}
	return protocol.CommandResponse{MinionID: minionID, Output: outputStr}
}

// execPkgInstalled ensures one or more requested packages are installed using the
// host's available package manager (apt, pacman, dnf, or apk).
func execPkgInstalled(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	var pkgs []string
	rawList := req.Args["pkgs"]
	if rawList == "" {
		rawList = req.Args["name"]
	}
	for _, p := range strings.Split(rawList, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			if !validPkgPattern.MatchString(trimmed) {
				return protocol.CommandResponse{
					MinionID: minionID,
					Error:    fmt.Sprintf("invalid package name: %q", trimmed),
				}
			}
			pkgs = append(pkgs, trimmed)
		}
	}
	if len(pkgs) == 0 {
		return protocol.CommandResponse{MinionID: minionID, Error: "pkg.installed requires 'name' or 'pkgs' argument"}
	}

	pkgMgr := ""
	if _, err := exec.LookPath("apt-get"); err == nil {
		pkgMgr = "apt"
	} else if _, err := exec.LookPath("pacman"); err == nil {
		pkgMgr = "pacman"
	} else if _, err := exec.LookPath("dnf"); err == nil {
		pkgMgr = "dnf"
	} else if _, err := exec.LookPath("apk"); err == nil {
		pkgMgr = "apk"
	} else {
		return protocol.CommandResponse{MinionID: minionID, Error: "No supported package manager found (apt, pacman, dnf, apk)"}
	}

	var missing []string
	for _, p := range pkgs {
		installed := false
		switch pkgMgr {
		case "apt":
			out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", "--", p).CombinedOutput()
			installed = err == nil && strings.Contains(string(out), "install ok installed")
		case "pacman":
			installed = exec.Command("pacman", "-Q", "--", p).Run() == nil
		case "dnf":
			installed = exec.Command("rpm", "-q", "--", p).Run() == nil
		case "apk":
			installed = exec.Command("apk", "info", "-e", "--", p).Run() == nil
		}
		if !installed {
			missing = append(missing, p)
		}
	}

	if len(missing) == 0 {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Packages [%s] are already installed. No changes.", strings.Join(pkgs, ", ")),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		changes := make(map[string]string, len(missing))
		for _, p := range missing {
			changes[p] = "would install"
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would install packages: %s", strings.Join(missing, ", ")),
			Changes:  changes,
		}
	}

	var installCmd *exec.Cmd
	switch pkgMgr {
	case "apt":
		installCmd = exec.Command("apt-get", append([]string{"install", "-y", "--"}, missing...)...)
		installCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "pacman":
		installCmd = exec.Command("pacman", append([]string{"-S", "--noconfirm", "--"}, missing...)...)
	case "dnf":
		installCmd = exec.Command("dnf", append([]string{"install", "-y", "--"}, missing...)...)
	case "apk":
		installCmd = exec.Command("apk", append([]string{"add", "--"}, missing...)...)
	}

	installOut, installErr := installCmd.CombinedOutput()
	if installErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(installOut)),
			Error:    installErr.Error(),
		}
	}

	changes := make(map[string]string, len(missing))
	for _, p := range missing {
		changes[p] = "installed"
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Installed packages: %s", strings.Join(missing, ", ")),
		Changes:  changes,
	}
}

// execServiceRunning ensures a systemd service is active and enabled, and reloads
// or restarts it when triggered by a watched state change.
func execServiceRunning(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	svcName := req.Args["name"]
	if svcName == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "service.running requires the 'name' argument"}
	}

	shouldReload := req.Args["reload"] == "true"

	checkCmd := exec.Command("systemctl", "is-active", "--", svcName)
	out, err := checkCmd.CombinedOutput()
	isRunning := err == nil && strings.TrimSpace(string(out)) == "active"

	enabledCmd := exec.Command("systemctl", "is-enabled", "--", svcName)
	enabledOut, enabledErr := enabledCmd.CombinedOutput()
	enabledState := strings.TrimSpace(string(enabledOut))
	// "static" and "indirect" units cannot be enabled explicitly, so treat them as already ok.
	isEnabled := enabledErr == nil || enabledState == "static" || enabledState == "indirect"

	if isRunning && shouldReload {
		if testMode {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would reload service '%s' due to watched change.", svcName),
				Changes:  map[string]string{svcName: "would reload"},
			}
		}

		if !isEnabled {
			_ = exec.Command("systemctl", "enable", "--", svcName).Run()
		}

		reloadCmd := exec.Command("systemctl", "reload-or-restart", "--", svcName)
		reloadOut, reloadErr := reloadCmd.CombinedOutput()
		if reloadErr != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(reloadOut)),
				Error:    fmt.Sprintf("Failed to reload service %s: %s", svcName, reloadErr.Error()),
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' reloaded due to watched change.", svcName),
			Changes:  map[string]string{svcName: "reloaded"},
		}
	}

	if isRunning && isEnabled {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' is already running. No changes.", svcName),
			Changes:  map[string]string{},
		}
	}

	if isRunning && !isEnabled {
		if testMode {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would enable service '%s'.", svcName),
				Changes:  map[string]string{svcName: "would enable"},
			}
		}
		enCmd := exec.Command("systemctl", "enable", "--", svcName)
		enOut, enErr := enCmd.CombinedOutput()
		if enErr != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(enOut)),
				Error:    fmt.Sprintf("Failed to enable service %s: %s", svcName, enErr.Error()),
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' enabled successfully.", svcName),
			Changes:  map[string]string{svcName: "enabled"},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would start and enable service '%s'.", svcName),
			Changes:  map[string]string{svcName: "would start"},
		}
	}

	startCmd := exec.Command("systemctl", "enable", "--now", "--", svcName)
	startOut, startErr := startCmd.CombinedOutput()
	if startErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(startOut)),
			Error:    fmt.Sprintf("Failed to start service %s: %s", svcName, startErr.Error()),
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Service '%s' started and enabled successfully.", svcName),
		Changes:  map[string]string{svcName: "running"},
	}
}

// execFileManaged ensures a file exists with the desired content, permissions,
// and ownership, writing updates atomically when changes are needed.
func execFileManaged(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	filePath := req.Args["name"]
	rawContent := req.Args["content"]
	encoding := req.Args["encoding"]
	modeStr := req.Args["mode"]
	owner := req.Args["user"]
	group := req.Args["group"]

	if filePath == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.managed requires the 'name' argument"}
	}

	var desiredContent []byte
	if encoding == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(rawContent)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to decode base64 content for %s: %v", filePath, err)}
		}
		desiredContent = decoded
	} else {
		desiredContent = []byte(rawContent)
	}

	existingContent, readErr := os.ReadFile(filePath)
	needsWrite := readErr != nil || !bytes.Equal(existingContent, desiredContent)

	info, statErr := os.Stat(filePath)

	targetPerm := os.FileMode(0644)
	if statErr == nil {
		targetPerm = info.Mode().Perm()
	}

	needsChmod := false
	if modeStr != "" {
		modeVal, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid file mode '%s': %v", modeStr, err)}
		}
		targetPerm = os.FileMode(modeVal) & os.ModePerm
		if statErr != nil || info.Mode().Perm() != targetPerm {
			needsChmod = true
		}
	}

	uid, gid := -1, -1
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown user '%s': %v", owner, err)}
		}
		uid, err = strconv.Atoi(u.Uid)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid UID for user '%s': %v", owner, err)}
		}
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown group '%s': %v", group, err)}
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid GID for group '%s': %v", group, err)}
		}
	}

	needsChown := false
	if owner != "" || group != "" {
		if statErr != nil {
			needsChown = true
		} else if curUID, curGID, ok := fileOwnerIDs(info); ok {
			if (uid != -1 && curUID != uid) || (gid != -1 && curGID != gid) {
				needsChown = true
			}
		} else {
			needsChown = true
		}
	}

	if testMode {
		if !needsWrite && !needsChmod && !needsChown {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
				Changes:  map[string]string{},
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would update file '%s'.", filePath),
			Changes:  map[string]string{filePath: "would update"},
		}
	}

	changed := false
	if needsWrite {
		dir := filepath.Dir(filePath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create parent directories for %s: %v", filePath, err)}
		}
		// Write atomically via a temporary file in the destination directory with the
		// target permissions and ownership set BEFORE renaming into place.
		if err := writeFileAtomic(filePath, desiredContent, targetPerm, uid, gid); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
		}
		changed = true
		needsChmod = false
		needsChown = false
	}

	if needsChmod {
		if err := os.Chmod(filePath, targetPerm); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chmod %s: %v", filePath, err)}
		}
		changed = true
	}

	if needsChown {
		if err := os.Chown(filePath, uid, gid); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chown %s: %v", filePath, err)}
		}
		changed = true
	}

	if !changed {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
			Changes:  map[string]string{},
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("File '%s' managed successfully.", filePath),
		Changes:  map[string]string{filePath: "updated"},
	}
}

// writeFileAtomic writes data to a temporary file in the destination directory,
// applies target permissions and ownership, syncs to disk, and renames it into place.
func writeFileAtomic(filePath string, data []byte, perm os.FileMode, uid, gid int) error {
	dir := filepath.Dir(filePath)
	tmpFile, err := os.CreateTemp(dir, ".pepper-tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file for %s: %v", filePath, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	// CreateTemp creates the file with 0600 (never world-readable). Set target mode and owner before rename.
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to chmod temp file for %s: %v", filePath, err)
	}
	if uid != -1 || gid != -1 {
		if err := tmpFile.Chown(uid, gid); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("failed to chown temp file for %s: %v", filePath, err)
		}
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write temp file for %s: %v", filePath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync temp file for %s: %v", filePath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp file for %s: %v", filePath, err)
	}

	if err := os.Rename(tmpPath, filePath); err != nil {
		return fmt.Errorf("failed to rename temp file into %s: %v", filePath, err)
	}
	cleanup = false
	return nil
}
