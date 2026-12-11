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
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"pepper/internal/diff"
	"pepper/internal/protocol"
)

// lookupOwnerIDs resolves optional owner and group names into numeric UID/GID pairs.
func lookupOwnerIDs(owner, group string) (uid, gid int, err error) {
	uid, gid = -1, -1
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return -1, -1, fmt.Errorf("Unknown user '%s': %v", owner, err)
		}
		uid, err = strconv.Atoi(u.Uid)
		if err != nil {
			return -1, -1, fmt.Errorf("Invalid UID for user '%s': %v", owner, err)
		}
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return -1, -1, fmt.Errorf("Unknown group '%s': %v", group, err)
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return -1, -1, fmt.Errorf("Invalid GID for group '%s': %v", group, err)
		}
	}
	return uid, gid, nil
}

// execFileManaged atomically writes file content, enforces mode/ownership,
// and emits a unified diff in Changes unless show_changes is set to false.
func execFileManaged(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	filePath := req.Args["name"]
	rawContent := req.Args["content"]
	encoding := req.Args["encoding"]
	modeStr := req.Args["mode"]
	owner := req.Args["user"]
	group := req.Args["group"]
	showChanges := !strings.EqualFold(req.Args["show_changes"], "false")

	if filePath == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.managed requires the 'name' argument"}
	}

	var desiredContent []byte
	isBinary := false
	if encoding == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(rawContent)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to decode base64 content for %s: %v", filePath, err)}
		}
		desiredContent = decoded
		isBinary = !utf8.Valid(desiredContent)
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

	uid, gid, err := lookupOwnerIDs(owner, group)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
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

	buildDiff := func() string {
		if !needsWrite {
			return ""
		}
		if !showChanges {
			return "<suppressed>"
		}
		if isBinary || (readErr == nil && !utf8.Valid(existingContent)) {
			return "<binary content>"
		}
		oldLabel := filePath + " (current)"
		oldStr := string(existingContent)
		if readErr != nil {
			oldLabel = "/dev/null"
			oldStr = ""
		}
		return diff.Unified(oldLabel, filePath+" (new)", oldStr, string(desiredContent))
	}

	if testMode {
		if !needsWrite && !needsChmod && !needsChown {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
				Changes:  map[string]string{},
			}
		}
		changes := map[string]string{filePath: "would update"}
		if d := buildDiff(); d != "" {
			changes["diff"] = d
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would update file '%s'.", filePath),
			Changes:  changes,
		}
	}

	var unifiedDiff string
	if needsWrite {
		unifiedDiff = buildDiff()
	}

	changed := false
	if needsWrite {
		dir := filepath.Dir(filePath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create parent directories for %s: %v", filePath, err)}
		}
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

	changes := map[string]string{filePath: "updated"}
	if unifiedDiff != "" {
		changes["diff"] = unifiedDiff
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("File '%s' managed successfully.", filePath),
		Changes:  changes,
	}
}

// execFileDirectory ensures a directory exists with the desired permissions and ownership.
func execFileDirectory(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	dirPath := req.Args["name"]
	if dirPath == "" {
		dirPath = req.Arg
	}
	if dirPath == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.directory requires the 'name' argument"}
	}

	modeStr := req.Args["mode"]
	owner := req.Args["user"]
	group := req.Args["group"]
	makedirs := !strings.EqualFold(req.Args["makedirs"], "false")

	targetPerm := os.FileMode(0755)
	if modeStr != "" {
		modeVal, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid directory mode '%s': %v", modeStr, err)}
		}
		targetPerm = os.FileMode(modeVal) & os.ModePerm
	}

	uid, gid, err := lookupOwnerIDs(owner, group)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	info, statErr := os.Stat(dirPath)
	needsCreate := false
	if statErr != nil {
		if !os.IsNotExist(statErr) {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to stat %s: %v", dirPath, statErr)}
		}
		needsCreate = true
	} else if !info.IsDir() {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Path '%s' exists and is not a directory", dirPath)}
	}

	needsChmod := modeStr != "" && (needsCreate || info.Mode().Perm() != targetPerm)
	needsChown := false
	if owner != "" || group != "" {
		if needsCreate {
			needsChown = true
		} else if curUID, curGID, ok := fileOwnerIDs(info); ok {
			if (uid != -1 && curUID != uid) || (gid != -1 && curGID != gid) {
				needsChown = true
			}
		} else {
			needsChown = true
		}
	}

	if !needsCreate && !needsChmod && !needsChown {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Directory '%s' is already in the desired state. No changes.", dirPath),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		action := "would update"
		if needsCreate {
			action = "would create"
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would ensure directory '%s' (%s).", dirPath, action),
			Changes:  map[string]string{dirPath: action},
		}
	}

	if needsCreate {
		if makedirs {
			if err := os.MkdirAll(dirPath, targetPerm); err != nil {
				return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create directory %s: %v", dirPath, err)}
			}
		} else {
			if err := os.Mkdir(dirPath, targetPerm); err != nil {
				return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create directory %s: %v", dirPath, err)}
			}
		}
	}
	if needsChmod {
		if err := os.Chmod(dirPath, targetPerm); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chmod directory %s: %v", dirPath, err)}
		}
	}
	if needsChown {
		if err := os.Chown(dirPath, uid, gid); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chown directory %s: %v", dirPath, err)}
		}
	}

	state := "updated"
	if needsCreate {
		state = "created"
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Directory '%s' %s successfully.", dirPath, state),
		Changes:  map[string]string{dirPath: state},
	}
}

// execFileAbsent removes a file, symlink, or directory tree if it exists.
func execFileAbsent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	target := req.Args["name"]
	if target == "" {
		target = req.Arg
	}
	if target == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.absent requires the 'name' argument"}
	}

	if _, err := os.Lstat(target); os.IsNotExist(err) {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Path '%s' is already absent. No changes.", target),
			Changes:  map[string]string{},
		}
	} else if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to inspect %s: %v", target, err)}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would remove '%s'.", target),
			Changes:  map[string]string{target: "would remove"},
		}
	}

	if err := os.RemoveAll(target); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to remove %s: %v", target, err)}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Removed '%s' successfully.", target),
		Changes:  map[string]string{target: "removed"},
	}
}

// execFileSymlink ensures a symbolic link exists pointing to target.
func execFileSymlink(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	linkPath := req.Args["name"]
	target := req.Args["target"]
	force := strings.EqualFold(req.Args["force"], "true")

	if linkPath == "" || target == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.symlink requires 'name' and 'target' arguments"}
	}

	info, statErr := os.Lstat(linkPath)
	if statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if existingTarget, err := os.Readlink(linkPath); err == nil && existingTarget == target {
				return protocol.CommandResponse{
					MinionID: minionID,
					Output:   fmt.Sprintf("Symlink '%s' -> '%s' is already present. No changes.", linkPath, target),
					Changes:  map[string]string{},
				}
			}
		} else if !force {
			return protocol.CommandResponse{
				MinionID: minionID,
				Error:    fmt.Sprintf("Path '%s' already exists and is not a symlink (set force: \"true\" to replace)", linkPath),
			}
		}
	} else if !os.IsNotExist(statErr) {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to inspect %s: %v", linkPath, statErr)}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would create symlink '%s' -> '%s'.", linkPath, target),
			Changes:  map[string]string{linkPath: "would link -> " + target},
		}
	}

	if err := os.MkdirAll(filepath.Dir(linkPath), 0755); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create parent directory for %s: %v", linkPath, err)}
	}

	if statErr == nil {
		if err := os.RemoveAll(linkPath); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to replace existing path %s: %v", linkPath, err)}
		}
	}

	if err := os.Symlink(target, linkPath); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create symlink %s -> %s: %v", linkPath, target, err)}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Symlink '%s' -> '%s' created successfully.", linkPath, target),
		Changes:  map[string]string{linkPath: "-> " + target},
	}
}

// writeFileAtomic writes data to a temporary file in the target directory with
// final permissions and ownership before atomically renaming it into place.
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
