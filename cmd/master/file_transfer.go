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
	"strconv"
	"strings"
	"time"

	"pepper/internal/modules"
	"pepper/internal/protocol"
)

// fileChunkThreshold is the byte size above which file.managed streams file content
// in chunks (file.chunk_begin/write/commit) instead of a single inline JSON request.
const fileChunkThreshold = 256 * 1024

// dispatchFileManagedStep optimizes file.managed execution across large fleets by:
//  1. Sending a lightweight SHA256 pre-check (file.check_hash) first so unchanged
//     minions receive zero file bytes.
//  2. Falling back transparently to classic file.managed on legacy v1.4 minions or
//     small files (<= 256 KiB) where inline unified diffs are desirable.
//  3. Streaming payloads larger than 256 KiB in base64 chunks with SHA256 verification.
func dispatchFileManagedStep(m *MinionSession, stepReq protocol.CommandRequest, testMode bool) (protocol.CommandResponse, error) {
	filePath := stepReq.Args["name"]
	rawContent := stepReq.Args["content"]
	encoding := stepReq.Args["encoding"]

	var rawBytes []byte
	if encoding == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(rawContent)
		if err != nil {
			return protocol.CommandResponse{
				MinionID: m.ID,
				Error:    fmt.Sprintf("Failed to decode base64 content for %s: %v", filePath, err),
			}, nil
		}
		rawBytes = decoded
	} else {
		rawBytes = []byte(rawContent)
	}

	sum := sha256.Sum256(rawBytes)
	digest := hex.EncodeToString(sum[:])

	// 1. Lightweight SHA256 pre-check (carries no file body).
	checkArgs := map[string]string{
		"name":   filePath,
		"sha256": digest,
	}
	for _, k := range []string{"mode", "user", "group", "test", "state_run", "queue"} {
		if v := stepReq.Args[k]; v != "" {
			checkArgs[k] = v
		}
	}

	checkResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "file.check_hash",
		Args:     checkArgs,
	}, 30*time.Second)
	if err != nil {
		return protocol.CommandResponse{}, err
	}

	// Backward compatibility with legacy v1.4 minions that do not implement file.check_hash.
	if strings.Contains(checkResp.Error, "Unknown module or function: file.check_hash") {
		metrics.fileTransfersTotal.Add(1)
		return sendStepAndWait(m, stepReq, 120*time.Second)
	}
	if checkResp.Error != "" {
		return checkResp, nil
	}
	if strings.HasPrefix(checkResp.Output, modules.HashMatchPrefix) {
		metrics.fileHashHitsTotal.Add(1)
		checkResp.Output = strings.TrimPrefix(checkResp.Output, modules.HashMatchPrefix)
		return checkResp, nil
	}

	// 2. Content differs or file does not exist: transfer payload.
	metrics.fileTransfersTotal.Add(1)

	if len(rawBytes) <= fileChunkThreshold {
		return sendStepAndWait(m, stepReq, 120*time.Second)
	}

	// For large files in --test mode, avoid shipping megabytes over the wire.
	if testMode {
		return protocol.CommandResponse{
			MinionID: m.ID,
			Output:   fmt.Sprintf("[TEST] Would update file '%s' (%d bytes, sha256: %s).", filePath, len(rawBytes), digest[:12]),
			Changes:  map[string]string{filePath: "would update"},
		}, nil
	}

	// 3. Stream payload in 256 KiB chunks.
	beginArgs := map[string]string{"name": filePath}
	if v := stepReq.Args["state_run"]; v != "" {
		beginArgs["state_run"] = v
	}
	if v := stepReq.Args["queue"]; v != "" {
		beginArgs["queue"] = v
	}
	beginResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "file.chunk_begin",
		Args:     beginArgs,
	}, 30*time.Second)
	if err != nil {
		return protocol.CommandResponse{}, err
	}
	if beginResp.Error != "" {
		return beginResp, nil
	}
	transferID := strings.TrimSpace(beginResp.Output)

	abortTransfer := func() {
		_, _ = sendStepAndWait(m, protocol.CommandRequest{
			Target:   m.ID,
			Function: "file.chunk_abort",
			Args:     map[string]string{"transfer_id": transferID},
		}, 10*time.Second)
	}

	chunkIdx := 0
	for offset := 0; offset < len(rawBytes); offset += fileChunkThreshold {
		end := offset + fileChunkThreshold
		if end > len(rawBytes) {
			end = len(rawBytes)
		}
		writeResp, err := sendStepAndWait(m, protocol.CommandRequest{
			Target:   m.ID,
			Function: "file.chunk_write",
			Args: map[string]string{
				"transfer_id": transferID,
				"index":       strconv.Itoa(chunkIdx),
				"data":        base64.StdEncoding.EncodeToString(rawBytes[offset:end]),
			},
		}, 60*time.Second)
		if err != nil {
			abortTransfer()
			return protocol.CommandResponse{}, err
		}
		if writeResp.Error != "" {
			abortTransfer()
			return writeResp, nil
		}
		chunkIdx++
	}

	commitArgs := map[string]string{
		"transfer_id": transferID,
		"sha256":      digest,
	}
	for _, k := range []string{"mode", "user", "group", "show_changes", "test", "state_run", "queue"} {
		if v := stepReq.Args[k]; v != "" {
			commitArgs[k] = v
		}
	}

	commitResp, err := sendStepAndWait(m, protocol.CommandRequest{
		Target:   m.ID,
		Function: "file.chunk_commit",
		Args:     commitArgs,
	}, 60*time.Second)
	if err != nil {
		abortTransfer()
		return protocol.CommandResponse{}, err
	}
	return commitResp, nil
}
