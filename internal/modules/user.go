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

package modules

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"pepper/internal/protocol"
)

var validUnixNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// readPasswdShell reads the login shell configured for username in /etc/passwd.
func readPasswdShell(username string) string {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	prefix := username + ":"
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			parts := strings.Split(strings.TrimSpace(line), ":")
			if len(parts) >= 7 {
				return parts[6]
			}
		}
	}
	return ""
}

// execUserPresent ensures a Unix user account exists with the requested home,
// shell, UID/GID, and supplementary groups.
func execUserPresent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	username := strings.TrimSpace(req.Args["name"])
	if username == "" {
		username = strings.TrimSpace(req.Arg)
	}
	if !validUnixNamePattern.MatchString(username) {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("invalid username %q", username)}
	}

	homeDir := strings.TrimSpace(req.Args["home"])
	shell := strings.TrimSpace(req.Args["shell"])
	uidStr := strings.TrimSpace(req.Args["uid"])
	gidStr := strings.TrimSpace(req.Args["gid"])
	rawGroups := strings.TrimSpace(req.Args["groups"])
	systemUser := strings.EqualFold(req.Args["system"], "true")
	createHome := !strings.EqualFold(req.Args["createhome"], "false")

	var suppGroups []string
	if rawGroups != "" {
		for _, g := range strings.Split(rawGroups, ",") {
			if trimmed := strings.TrimSpace(g); trimmed != "" {
				if !validUnixNamePattern.MatchString(trimmed) {
					return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("invalid group name %q", trimmed)}
				}
				suppGroups = append(suppGroups, trimmed)
			}
		}
	}

	existing, lookupErr := user.Lookup(username)
	if lookupErr != nil {
		// Create new user.
		if testMode {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would create user '%s'.", username),
				Changes:  map[string]string{username: "would create"},
			}
		}

		args := []string{}
		if systemUser {
			args = append(args, "-r")
		}
		if createHome && !systemUser {
			args = append(args, "-m")
		}
		if homeDir != "" {
			args = append(args, "-d", homeDir)
		}
		if shell != "" {
			args = append(args, "-s", shell)
		}
		if uidStr != "" {
			args = append(args, "-u", uidStr)
		}
		if gidStr != "" {
			args = append(args, "-g", gidStr)
		}
		if len(suppGroups) > 0 {
			args = append(args, "-G", strings.Join(suppGroups, ","))
		}
		args = append(args, "--", username)

		out, err := exec.Command("useradd", args...).CombinedOutput()
		if err != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(out)),
				Error:    fmt.Sprintf("Failed to create user %s: %v", username, err),
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("User '%s' created successfully.", username),
			Changes:  map[string]string{username: "created"},
		}
	}

	// User already exists — compute only the fields that need modification.
	var modArgs []string
	var changedFields []string

	if homeDir != "" && existing.HomeDir != homeDir {
		modArgs = append(modArgs, "-d", homeDir)
		changedFields = append(changedFields, "home")
	}
	if shell != "" {
		if curShell := readPasswdShell(username); curShell != "" && curShell != shell {
			modArgs = append(modArgs, "-s", shell)
			changedFields = append(changedFields, "shell")
		}
	}
	if uidStr != "" && existing.Uid != uidStr {
		modArgs = append(modArgs, "-u", uidStr)
		changedFields = append(changedFields, "uid")
	}
	if gidStr != "" && existing.Gid != gidStr {
		modArgs = append(modArgs, "-g", gidStr)
		changedFields = append(changedFields, "gid")
	}
	if len(suppGroups) > 0 {
		// Check current supplementary group memberships.
		curGroupIDs, _ := existing.GroupIds()
		curSet := make(map[string]bool, len(curGroupIDs))
		for _, id := range curGroupIDs {
			curSet[id] = true
		}
		missingGroup := false
		for _, gName := range suppGroups {
			if gObj, err := user.LookupGroup(gName); err != nil || !curSet[gObj.Gid] {
				missingGroup = true
				break
			}
		}
		if missingGroup {
			modArgs = append(modArgs, "-a", "-G", strings.Join(suppGroups, ","))
			changedFields = append(changedFields, "groups")
		}
	}

	if len(modArgs) == 0 {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("User '%s' is already in the desired state. No changes.", username),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would update user '%s' (%s).", username, strings.Join(changedFields, ", ")),
			Changes:  map[string]string{username: "would update " + strings.Join(changedFields, ",")},
		}
	}

	modArgs = append(modArgs, "--", username)
	out, err := exec.Command("usermod", modArgs...).CombinedOutput()
	if err != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
			Error:    fmt.Sprintf("Failed to update user %s: %v", username, err),
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("User '%s' updated (%s).", username, strings.Join(changedFields, ", ")),
		Changes:  map[string]string{username: "updated " + strings.Join(changedFields, ",")},
	}
}

// execUserAbsent ensures a Unix user account is removed if present.
func execUserAbsent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	username := strings.TrimSpace(req.Args["name"])
	if username == "" {
		username = strings.TrimSpace(req.Arg)
	}
	if !validUnixNamePattern.MatchString(username) {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("invalid username %q", username)}
	}

	if _, err := user.Lookup(username); err != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("User '%s' is already absent. No changes.", username),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would remove user '%s'.", username),
			Changes:  map[string]string{username: "would remove"},
		}
	}

	args := []string{}
	if strings.EqualFold(req.Args["remove_home"], "true") || strings.EqualFold(req.Args["purge"], "true") {
		args = append(args, "-r")
	}
	args = append(args, "--", username)

	out, err := exec.Command("userdel", args...).CombinedOutput()
	if err != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
			Error:    fmt.Sprintf("Failed to remove user %s: %v", username, err),
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("User '%s' removed successfully.", username),
		Changes:  map[string]string{username: "removed"},
	}
}

// sshKeyIdentity extracts "<type> <base64>" from an OpenSSH authorized_keys line
// so keys are matched accurately even when trailing comments differ.
func sshKeyIdentity(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	for i := 0; i < len(fields)-1; i++ {
		if strings.HasPrefix(fields[i], "ssh-") || strings.HasPrefix(fields[i], "ecdsa-sha2-") || strings.HasPrefix(fields[i], "sk-") {
			return fields[i] + " " + fields[i+1]
		}
	}
	return strings.TrimSpace(line)
}

// resolveAuthorizedKeysPath locates the target authorized_keys file and owning UID/GID.
func resolveAuthorizedKeysPath(req protocol.CommandRequest) (authPath string, uid, gid int, err error) {
	uid, gid = -1, -1
	if override := strings.TrimSpace(req.Args["config"]); override != "" {
		if uName := strings.TrimSpace(req.Args["user"]); uName != "" {
			if u, lErr := user.Lookup(uName); lErr == nil {
				uid, _ = strconv.Atoi(u.Uid)
				gid, _ = strconv.Atoi(u.Gid)
			}
		}
		return override, uid, gid, nil
	}

	uName := strings.TrimSpace(req.Args["user"])
	if uName == "" {
		return "", -1, -1, fmt.Errorf("ssh_auth requires the 'user' argument")
	}
	u, err := user.Lookup(uName)
	if err != nil {
		return "", -1, -1, fmt.Errorf("Unknown user '%s': %v", uName, err)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return filepath.Join(u.HomeDir, ".ssh", "authorized_keys"), uid, gid, nil
}

// execSSHAuthPresent idempotently adds an SSH public key to a user's authorized_keys file.
func execSSHAuthPresent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	pubKey := strings.TrimSpace(req.Args["name"])
	if pubKey == "" {
		pubKey = strings.TrimSpace(req.Args["key"])
	}
	if pubKey == "" || strings.ContainsAny(pubKey, "\r\n") {
		return protocol.CommandResponse{MinionID: minionID, Error: "ssh_auth.present requires a single-line public key in 'name' or 'key'"}
	}

	authPath, uid, gid, err := resolveAuthorizedKeysPath(req)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	targetID := sshKeyIdentity(pubKey)
	existingBytes, _ := os.ReadFile(authPath)
	var lines []string
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(string(existingBytes), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if sshKeyIdentity(trimmed) == targetID {
			found = true
		}
		lines = append(lines, trimmed)
	}

	if found {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("SSH key is already authorized in '%s'. No changes.", authPath),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would add SSH key to '%s'.", authPath),
			Changes:  map[string]string{authPath: "would add key"},
		}
	}

	sshDir := filepath.Dir(authPath)
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create %s: %v", sshDir, err)}
	}
	_ = os.Chmod(sshDir, 0700)
	if uid != -1 || gid != -1 {
		_ = os.Chown(sshDir, uid, gid)
	}

	lines = append(lines, pubKey)
	newContent := strings.Join(lines, "\n") + "\n"
	if err := writeFileAtomic(authPath, []byte(newContent), 0600, uid, gid); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Authorized SSH key added to '%s'.", authPath),
		Changes:  map[string]string{authPath: "key added"},
	}
}

// execSSHAuthAbsent idempotently removes an SSH public key from a user's authorized_keys file.
func execSSHAuthAbsent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	pubKey := strings.TrimSpace(req.Args["name"])
	if pubKey == "" {
		pubKey = strings.TrimSpace(req.Args["key"])
	}
	if pubKey == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "ssh_auth.absent requires a public key in 'name' or 'key'"}
	}

	authPath, uid, gid, err := resolveAuthorizedKeysPath(req)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	existingBytes, readErr := os.ReadFile(authPath)
	if readErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("SSH key is already absent from '%s'. No changes.", authPath),
			Changes:  map[string]string{},
		}
	}

	targetID := sshKeyIdentity(pubKey)
	var kept []string
	removed := false
	for _, line := range strings.Split(strings.ReplaceAll(string(existingBytes), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if sshKeyIdentity(trimmed) == targetID {
			removed = true
			continue
		}
		kept = append(kept, trimmed)
	}

	if !removed {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("SSH key is already absent from '%s'. No changes.", authPath),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would remove SSH key from '%s'.", authPath),
			Changes:  map[string]string{authPath: "would remove key"},
		}
	}

	newContent := ""
	if len(kept) > 0 {
		newContent = strings.Join(kept, "\n") + "\n"
	}
	if err := writeFileAtomic(authPath, []byte(newContent), 0600, uid, gid); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Removed SSH key from '%s'.", authPath),
		Changes:  map[string]string{authPath: "key removed"},
	}
}
