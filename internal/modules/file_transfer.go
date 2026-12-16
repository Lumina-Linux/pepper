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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"pepper/internal/protocol"
)

const (
	// HashMatchPrefix tags file.check_hash responses whose on-disk SHA256 already
	// matches the desired content so the Master skips sending the file payload.
	HashMatchPrefix = "HASH_MATCH|"
	// HashMismatchOutput signals that the file is missing or its digest differs.
	HashMismatchOutput = "HASH_MISMATCH"
	chunkSessionTTL    = 30 * time.Minute
)

// stagedFileTransfer holds state for an in-flight chunked file.managed upload,
// tracking its temp staging file, sequential chunk index, and running SHA256 hash.
type stagedFileTransfer struct {
	mu            sync.Mutex
	id            string
	targetPath    string
	tmpPath       string
	file          *os.File
	hasher        hash.Hash
	expectedIndex int
	bytesWritten  int64
	createdAt     time.Time
}

var (
	chunkTransfersMu sync.Mutex
	chunkTransfers   = make(map[string]*stagedFileTransfer)
)

// computeFileSHA256 streams path through SHA-256 without loading the entire file into RAM.
func computeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// execFileCheckHash compares the on-disk SHA256 digest of req.Args["name"] against
// req.Args["sha256"]. When the digest matches, it also verifies/updates mode and
// ownership so unchanged files require zero content transfer from the Master.
func execFileCheckHash(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	filePath := req.Args["name"]
	expectedHash := strings.ToLower(strings.TrimSpace(req.Args["sha256"]))
	modeStr := req.Args["mode"]
	owner := req.Args["user"]
	group := req.Args["group"]

	if filePath == "" || expectedHash == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.check_hash requires 'name' and 'sha256' arguments"}
	}

	actualHash, err := computeFileSHA256(filePath)
	if err != nil || actualHash != expectedHash {
		return protocol.CommandResponse{MinionID: minionID, Output: HashMismatchOutput}
	}

	info, statErr := os.Stat(filePath)
	if statErr != nil {
		return protocol.CommandResponse{MinionID: minionID, Output: HashMismatchOutput}
	}

	targetPerm := info.Mode().Perm()
	needsChmod := false
	if modeStr != "" {
		modeVal, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid file mode '%s': %v", modeStr, err)}
		}
		targetPerm = os.FileMode(modeVal) & os.ModePerm
		if info.Mode().Perm() != targetPerm {
			needsChmod = true
		}
	}

	uid, gid, err := lookupOwnerIDs(owner, group)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	needsChown := false
	if owner != "" || group != "" {
		if curUID, curGID, ok := fileOwnerIDs(info); ok {
			if (uid != -1 && curUID != uid) || (gid != -1 && curGID != gid) {
				needsChown = true
			}
		} else {
			needsChown = true
		}
	}

	if !needsChmod && !needsChown {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   HashMatchPrefix + fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   HashMatchPrefix + fmt.Sprintf("[TEST] Would update permissions/ownership on file '%s'.", filePath),
			Changes:  map[string]string{filePath: "would update"},
		}
	}

	if needsChmod {
		if err := os.Chmod(filePath, targetPerm); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chmod %s: %v", filePath, err)}
		}
	}
	if needsChown {
		if err := os.Chown(filePath, uid, gid); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chown %s: %v", filePath, err)}
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   HashMatchPrefix + fmt.Sprintf("File '%s' managed successfully.", filePath),
		Changes:  map[string]string{filePath: "updated"},
	}
}

// cleanupStaleChunkTransfersLocked removes abandoned staged file transfers older than chunkSessionTTL.
func cleanupStaleChunkTransfersLocked() {
	cutoff := time.Now().Add(-chunkSessionTTL)
	for id, st := range chunkTransfers {
		if st.createdAt.Before(cutoff) {
			st.mu.Lock()
			if st.file != nil {
				_ = st.file.Close()
				st.file = nil
			}
			_ = os.Remove(st.tmpPath)
			st.mu.Unlock()
			delete(chunkTransfers, id)
		}
	}
}

// execFileChunkBegin opens a temporary staging file in the target's parent directory
// and returns a transfer_id for subsequent file.chunk_write / file.chunk_commit calls.
func execFileChunkBegin(minionID string, req protocol.CommandRequest) protocol.CommandResponse {
	filePath := req.Args["name"]
	if filePath == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.chunk_begin requires the 'name' argument"}
	}

	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create parent directories for %s: %v", filePath, err)}
	}

	tmpFile, err := os.CreateTemp(dir, ".pepper-chunk-*")
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create staging file for %s: %v", filePath, err)}
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	transferID := hex.EncodeToString(rnd[:])

	chunkTransfersMu.Lock()
	cleanupStaleChunkTransfersLocked()
	chunkTransfers[transferID] = &stagedFileTransfer{
		id:         transferID,
		targetPath: filePath,
		tmpPath:    tmpFile.Name(),
		file:       tmpFile,
		hasher:     sha256.New(),
		createdAt:  time.Now(),
	}
	chunkTransfersMu.Unlock()

	return protocol.CommandResponse{MinionID: minionID, Output: transferID}
}

// execFileChunkWrite appends a base64-encoded chunk to an active staged file transfer.
func execFileChunkWrite(minionID string, req protocol.CommandRequest) protocol.CommandResponse {
	transferID := strings.TrimSpace(req.Args["transfer_id"])
	indexStr := strings.TrimSpace(req.Args["index"])
	dataB64 := req.Args["data"]

	if transferID == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.chunk_write requires 'transfer_id'"}
	}
	idx, err := strconv.Atoi(indexStr)
	if err != nil || idx < 0 {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid chunk index %q", indexStr)}
	}

	chunkTransfersMu.Lock()
	st, ok := chunkTransfers[transferID]
	chunkTransfersMu.Unlock()
	if !ok {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown or expired transfer_id '%s'", transferID)}
	}

	raw, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid base64 chunk %d: %v", idx, err)}
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.file == nil {
		return protocol.CommandResponse{MinionID: minionID, Error: "Staging file is already closed"}
	}
	if idx != st.expectedIndex {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Out-of-order chunk: expected %d, got %d", st.expectedIndex, idx)}
	}

	if _, err := st.file.Write(raw); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed writing chunk %d: %v", idx, err)}
	}
	_, _ = st.hasher.Write(raw)
	st.expectedIndex++
	st.bytesWritten += int64(len(raw))

	return protocol.CommandResponse{MinionID: minionID, Output: "OK"}
}

// execFileChunkCommit verifies the staged file's SHA256 digest, applies mode/ownership,
// and atomically renames it into the final target path.
func execFileChunkCommit(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	transferID := strings.TrimSpace(req.Args["transfer_id"])
	expectedHash := strings.ToLower(strings.TrimSpace(req.Args["sha256"]))
	modeStr := req.Args["mode"]
	owner := req.Args["user"]
	group := req.Args["group"]
	showChanges := !strings.EqualFold(req.Args["show_changes"], "false")

	if transferID == "" || expectedHash == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "file.chunk_commit requires 'transfer_id' and 'sha256'"}
	}

	chunkTransfersMu.Lock()
	st, ok := chunkTransfers[transferID]
	if ok {
		delete(chunkTransfers, transferID)
	}
	chunkTransfersMu.Unlock()
	if !ok {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown or expired transfer_id '%s'", transferID)}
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

	actualHash := hex.EncodeToString(st.hasher.Sum(nil))
	if actualHash != expectedHash {
		return protocol.CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("SHA256 mismatch for chunked transfer of %s: expected %s, got %s", st.targetPath, expectedHash, actualHash),
		}
	}

	targetPerm := os.FileMode(0644)
	if info, statErr := os.Stat(st.targetPath); statErr == nil {
		targetPerm = info.Mode().Perm()
	}
	if modeStr != "" {
		modeVal, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid file mode '%s': %v", modeStr, err)}
		}
		targetPerm = os.FileMode(modeVal) & os.ModePerm
	}

	uid, gid, err := lookupOwnerIDs(owner, group)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would update file '%s' (%d bytes).", st.targetPath, st.bytesWritten),
			Changes:  map[string]string{st.targetPath: "would update"},
		}
	}

	if err := st.file.Chmod(targetPerm); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chmod temp file for %s: %v", st.targetPath, err)}
	}
	if uid != -1 || gid != -1 {
		if err := st.file.Chown(uid, gid); err != nil {
			return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chown temp file for %s: %v", st.targetPath, err)}
		}
	}
	if err := st.file.Sync(); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to sync temp file for %s: %v", st.targetPath, err)}
	}
	if err := st.file.Close(); err != nil {
		st.file = nil
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to close temp file for %s: %v", st.targetPath, err)}
	}
	st.file = nil

	if err := os.Rename(st.tmpPath, st.targetPath); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to rename staged file into %s: %v", st.targetPath, err)}
	}
	cleanup = false

	changes := map[string]string{st.targetPath: "updated"}
	if !showChanges {
		changes["diff"] = "<suppressed>"
	} else {
		changes["diff"] = fmt.Sprintf("<chunked transfer: %d bytes, sha256: %s>", st.bytesWritten, actualHash[:12])
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("File '%s' managed successfully (%d bytes).", st.targetPath, st.bytesWritten),
		Changes:  changes,
	}
}

// execFileChunkAbort cancels an active staged file transfer and deletes its temporary file.
func execFileChunkAbort(minionID string, req protocol.CommandRequest) protocol.CommandResponse {
	transferID := strings.TrimSpace(req.Args["transfer_id"])
	if transferID == "" {
		return protocol.CommandResponse{MinionID: minionID, Output: "OK"}
	}

	chunkTransfersMu.Lock()
	st, ok := chunkTransfers[transferID]
	if ok {
		delete(chunkTransfers, transferID)
	}
	chunkTransfersMu.Unlock()

	if ok {
		st.mu.Lock()
		if st.file != nil {
			_ = st.file.Close()
			st.file = nil
		}
		_ = os.Remove(st.tmpPath)
		st.mu.Unlock()
	}

	return protocol.CommandResponse{MinionID: minionID, Output: "aborted"}
}
