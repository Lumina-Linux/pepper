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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pepper/internal/protocol"
)

func TestPingAndVersion(t *testing.T) {
	ping := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{Function: "test.ping"})
	if ping.Error != "" || ping.Output != "True" {
		t.Fatalf("unexpected ping response: %+v", ping)
	}

	ver := Execute("web-01", "pepper-call", "1.1.0", protocol.CommandRequest{Function: "test.version"})
	if ver.Error != "" || ver.Output != "pepper-call 1.1.0" {
		t.Fatalf("unexpected version response: %+v", ver)
	}
}

func TestGrainsModules(t *testing.T) {
	hostGrains := map[string]any{
		"id":        "web-01",
		"os":        "debian",
		"os_family": "Debian",
		"role":      "frontend",
	}

	items := ExecuteWithGrains("web-01", "pepper-minion", "1.1.0", hostGrains, protocol.CommandRequest{Function: "grains.items"})
	if items.Error != "" || !strings.Contains(items.Output, "os: debian") || !strings.Contains(items.Output, "role: frontend") {
		t.Fatalf("unexpected grains.items response: %+v", items)
	}

	get := ExecuteWithGrains("web-01", "pepper-minion", "1.1.0", hostGrains, protocol.CommandRequest{Function: "grains.get", Arg: "os"})
	if get.Error != "" || get.Output != "debian" {
		t.Fatalf("unexpected grains.get response: %+v", get)
	}

	missingArg := ExecuteWithGrains("web-01", "pepper-minion", "1.1.0", hostGrains, protocol.CommandRequest{Function: "grains.get"})
	if missingArg.Error == "" {
		t.Fatal("expected error when grains.get is called without a key")
	}
}

func TestCmdRunDryRun(t *testing.T) {
	resp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "cmd.run",
		Arg:      "echo hello",
		Args:     map[string]string{"test": "true"},
	})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if !strings.Contains(resp.Output, "[TEST]") || resp.Changes["cmd"] != "would run" {
		t.Fatalf("unexpected dry-run response: %+v", resp)
	}
}

func TestPkgInstalledRejectsInvalidNames(t *testing.T) {
	badInputs := []string{
		"nginx; id",
		"$(whoami)",
		"--option-injection",
		"nginx && rm -rf /",
		"pkg`id`",
	}
	for _, bad := range badInputs {
		resp := Execute("web-01", "pepper-call", "1.1.0", protocol.CommandRequest{
			Function: "pkg.installed",
			Args:     map[string]string{"pkgs": bad},
		})
		if resp.Error == "" {
			t.Errorf("expected error for invalid package name %q, got none", bad)
		}
	}
}

func TestFileManagedAtomicDryRunIdempotentAndBinary(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "sub", "app.conf")

	// 1. Dry-run should not create file
	dryResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":    target,
			"content": "workers = 4\n",
			"mode":    "0600",
			"test":    "true",
		},
	})
	if dryResp.Error != "" || dryResp.Changes[target] != "would update" {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not have created %s", target)
	}

	// 2. Real apply creates file atomically
	applyResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":    target,
			"content": "workers = 4\n",
			"mode":    "0600",
		},
	})
	if applyResp.Error != "" || applyResp.Changes[target] != "updated" {
		t.Fatalf("unexpected apply response: %+v", applyResp)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "workers = 4\n" {
		t.Fatalf("unexpected file content: %q (err=%v)", string(got), err)
	}

	// 3. Re-running with same content is idempotent
	idemResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":    target,
			"content": "workers = 4\n",
		},
	})
	if idemResp.Error != "" || len(idemResp.Changes) != 0 {
		t.Fatalf("expected no changes on second apply, got: %+v", idemResp)
	}

	// 4. Binary file via base64 encoding
	binTarget := filepath.Join(tmpDir, "blob.bin")
	binPayload := []byte{0x00, 0xff, 0xfe, 0x01, 0x89, 0x50, 0x4e, 0x47}
	binResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":     binTarget,
			"content":  base64.StdEncoding.EncodeToString(binPayload),
			"encoding": "base64",
		},
	})
	if binResp.Error != "" || binResp.Changes[binTarget] != "updated" {
		t.Fatalf("unexpected binary apply response: %+v", binResp)
	}
	gotBin, err := os.ReadFile(binTarget)
	if err != nil || !bytes.Equal(gotBin, binPayload) {
		t.Fatalf("binary content mismatch: got %x want %x (err=%v)", gotBin, binPayload, err)
	}
}
