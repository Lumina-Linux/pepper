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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pepper/internal/protocol"
)

func TestFileCheckHashAndChunkedTransfer(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "payload.bin")

	content := []byte(strings.Repeat("pepper-chunked-data-0123456789\n", 100))
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])

	// 1. Missing file returns HASH_MISMATCH
	resp := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.check_hash",
		Args:     map[string]string{"name": target, "sha256": digest},
	})
	if resp.Error != "" || resp.Output != HashMismatchOutput {
		t.Fatalf("expected HASH_MISMATCH for missing file, got: %+v", resp)
	}

	// 2. Chunked upload (begin -> 2 writes -> commit)
	begin := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_begin",
		Args:     map[string]string{"name": target},
	})
	if begin.Error != "" || begin.Output == "" {
		t.Fatalf("file.chunk_begin failed: %+v", begin)
	}
	tid := begin.Output

	mid := len(content) / 2
	w0 := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_write",
		Args:     map[string]string{"transfer_id": tid, "index": "0", "data": base64.StdEncoding.EncodeToString(content[:mid])},
	})
	if w0.Error != "" {
		t.Fatalf("chunk 0 write failed: %+v", w0)
	}

	// Out-of-order chunk must fail cleanly without corrupting state
	badOrder := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_write",
		Args:     map[string]string{"transfer_id": tid, "index": "5", "data": base64.StdEncoding.EncodeToString(content[mid:])},
	})
	if !strings.Contains(badOrder.Error, "Out-of-order") {
		t.Fatalf("expected out-of-order error, got: %+v", badOrder)
	}

	w1 := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_write",
		Args:     map[string]string{"transfer_id": tid, "index": "1", "data": base64.StdEncoding.EncodeToString(content[mid:])},
	})
	if w1.Error != "" {
		t.Fatalf("chunk 1 write failed: %+v", w1)
	}

	commit := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_commit",
		Args:     map[string]string{"transfer_id": tid, "sha256": digest, "mode": "0644"},
	})
	if commit.Error != "" || commit.Changes[target] != "updated" {
		t.Fatalf("file.chunk_commit failed: %+v", commit)
	}

	gotBytes, err := os.ReadFile(target)
	if err != nil || string(gotBytes) != string(content) {
		t.Fatalf("committed file content mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 3. Subsequent file.check_hash returns HASH_MATCH with zero changes
	matchResp := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.check_hash",
		Args:     map[string]string{"name": target, "sha256": digest},
	})
	if matchResp.Error != "" || !strings.HasPrefix(matchResp.Output, HashMatchPrefix) || len(matchResp.Changes) != 0 {
		t.Fatalf("expected HASH_MATCH with no changes, got: %+v", matchResp)
	}

	// 4. Abort cleans up temp file
	abBegin := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_begin",
		Args:     map[string]string{"name": target},
	})
	abResp := Execute("m1", "pepper-minion", "1.5.0", protocol.CommandRequest{
		Function: "file.chunk_abort",
		Args:     map[string]string{"transfer_id": abBegin.Output},
	})
	if abResp.Error != "" || abResp.Output != "aborted" {
		t.Fatalf("expected aborted response, got: %+v", abResp)
	}
}
