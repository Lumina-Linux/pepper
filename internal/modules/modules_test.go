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

	// 5. Updating text file emits unified diff, and show_changes=false suppresses it
	updResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":    target,
			"content": "workers = 8\n",
		},
	})
	if updResp.Error != "" || !strings.Contains(updResp.Changes["diff"], "-workers = 4") || !strings.Contains(updResp.Changes["diff"], "+workers = 8") {
		t.Fatalf("expected unified diff in Changes, got: %+v", updResp.Changes)
	}

	secretTarget := filepath.Join(tmpDir, "secret.env")
	secretResp := Execute("web-01", "pepper-minion", "1.1.0", protocol.CommandRequest{
		Function: "file.managed",
		Args: map[string]string{
			"name":         secretTarget,
			"content":      "API_KEY=supersecret\n",
			"show_changes": "false",
			"test":         "true",
		},
	})
	if secretResp.Error != "" || secretResp.Changes["diff"] != "<suppressed>" {
		t.Fatalf("expected suppressed diff for show_changes=false, got: %+v", secretResp.Changes)
	}
}

func TestCmdRunIdempotencyGuards(t *testing.T) {
	tmpDir := t.TempDir()
	existingFile := filepath.Join(tmpDir, "marker.txt")
	if err := os.WriteFile(existingFile, []byte("done"), 0644); err != nil {
		t.Fatal(err)
	}

	// creates: skips when marker file exists (even in --test)
	skipCreates := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "cmd.run",
		Args: map[string]string{
			"name":    "echo should-not-run",
			"creates": existingFile,
		},
	})
	if skipCreates.Error != "" || len(skipCreates.Changes) != 0 || !strings.Contains(skipCreates.Output, "already exists") {
		t.Fatalf("expected creates guard to skip command, got: %+v", skipCreates)
	}

	// creates: would run in --test when marker file does not exist
	missingFile := filepath.Join(tmpDir, "not-there.txt")
	wouldRun := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "cmd.run",
		Args: map[string]string{
			"name":    "echo run",
			"creates": missingFile,
			"test":    "true",
		},
	})
	if wouldRun.Error != "" || wouldRun.Changes["cmd"] != "would run" {
		t.Fatalf("expected creates guard to allow dry-run when missing, got: %+v", wouldRun)
	}

	// unless: exits 0 -> skips
	skipUnless := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "cmd.run",
		Args: map[string]string{
			"name":   "echo should-not-run",
			"unless": "exit 0",
		},
	})
	if skipUnless.Error != "" || len(skipUnless.Changes) != 0 {
		t.Fatalf("expected unless=exit 0 to skip, got: %+v", skipUnless)
	}

	// onlyif: exits 1 -> skips
	skipOnlyIf := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "cmd.run",
		Args: map[string]string{
			"name":   "echo should-not-run",
			"onlyif": "exit 1",
		},
	})
	if skipOnlyIf.Error != "" || len(skipOnlyIf.Changes) != 0 {
		t.Fatalf("expected onlyif=exit 1 to skip, got: %+v", skipOnlyIf)
	}
}

func TestFileDirectoryAbsentAndSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	dirPath := filepath.Join(tmpDir, "nested", "data")

	// file.directory dry-run + create + idempotency
	dryDir := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.directory",
		Args:     map[string]string{"name": dirPath, "test": "true"},
	})
	if dryDir.Error != "" || dryDir.Changes[dirPath] != "would create" {
		t.Fatalf("unexpected file.directory dry-run: %+v", dryDir)
	}

	createDir := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.directory",
		Args:     map[string]string{"name": dirPath},
	})
	if createDir.Error != "" || createDir.Changes[dirPath] != "created" {
		t.Fatalf("unexpected file.directory create: %+v", createDir)
	}

	idemDir := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.directory",
		Args:     map[string]string{"name": dirPath},
	})
	if idemDir.Error != "" || len(idemDir.Changes) != 0 {
		t.Fatalf("expected idempotent file.directory, got: %+v", idemDir)
	}

	// file.absent removes directory + idempotent second call
	rmResp := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.absent",
		Args:     map[string]string{"name": dirPath},
	})
	if rmResp.Error != "" || rmResp.Changes[dirPath] != "removed" {
		t.Fatalf("unexpected file.absent: %+v", rmResp)
	}

	idemRm := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.absent",
		Args:     map[string]string{"name": dirPath},
	})
	if idemRm.Error != "" || len(idemRm.Changes) != 0 {
		t.Fatalf("expected idempotent file.absent, got: %+v", idemRm)
	}

	// file.symlink dry-run validation
	linkPath := filepath.Join(tmpDir, "current")
	symDry := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "file.symlink",
		Args:     map[string]string{"name": linkPath, "target": tmpDir, "test": "true"},
	})
	if symDry.Error != "" || symDry.Changes[linkPath] != "would link -> "+tmpDir {
		t.Fatalf("unexpected file.symlink dry-run: %+v", symDry)
	}
}

func TestSSHAuthPresentAndAbsent(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	keyA := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBlobOne alice@laptop"
	keyASameBlobDiffComment := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBlobOne alice@workstation"

	addResp := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "ssh_auth.present",
		Args:     map[string]string{"name": keyA, "config": authFile},
	})
	if addResp.Error != "" || addResp.Changes[authFile] != "key added" {
		t.Fatalf("unexpected ssh_auth.present: %+v", addResp)
	}

	// Same key blob with different comment must be treated as already present (no duplicate)
	idemResp := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "ssh_auth.present",
		Args:     map[string]string{"name": keyASameBlobDiffComment, "config": authFile},
	})
	if idemResp.Error != "" || len(idemResp.Changes) != 0 {
		t.Fatalf("expected ssh_auth.present idempotency by key blob, got: %+v", idemResp)
	}

	// Remove key
	rmResp := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "ssh_auth.absent",
		Args:     map[string]string{"name": keyA, "config": authFile},
	})
	if rmResp.Error != "" || rmResp.Changes[authFile] != "key removed" {
		t.Fatalf("unexpected ssh_auth.absent: %+v", rmResp)
	}
}

func TestCronHelpersAndUserValidation(t *testing.T) {
	sched := buildCronSchedule(map[string]string{"minute": "0", "hour": "3"})
	if sched != "0 3 * * *" {
		t.Fatalf("unexpected schedule: %q", sched)
	}

	tab, changed := upsertCronEntry("", "backup", sched, "/usr/local/bin/backup.sh")
	if !changed || !strings.Contains(tab, "# PEPPER_ID: backup\n0 3 * * * /usr/local/bin/backup.sh\n") {
		t.Fatalf("unexpected cron insert: changed=%v tab=%q", changed, tab)
	}

	// Idempotent second upsert
	tab2, changed2 := upsertCronEntry(tab, "backup", sched, "/usr/local/bin/backup.sh")
	if changed2 || tab2 != tab {
		t.Fatalf("expected idempotent cron upsert, got changed=%v tab=%q", changed2, tab2)
	}

	// Update schedule
	tab3, changed3 := upsertCronEntry(tab, "backup", "30 4 * * *", "/usr/local/bin/backup.sh")
	if !changed3 || !strings.Contains(tab3, "30 4 * * * /usr/local/bin/backup.sh") {
		t.Fatalf("expected updated cron schedule, got changed=%v tab=%q", changed3, tab3)
	}

	// Remove entry
	tab4, removed := removeCronEntry(tab3, "backup", "")
	if !removed || tab4 != "" {
		t.Fatalf("expected cron removal to leave empty crontab, got removed=%v tab=%q", removed, tab4)
	}

	// Invalid username must be rejected
	badUser := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
		Function: "user.present",
		Args:     map[string]string{"name": "root; rm -rf /"},
	})
	if badUser.Error == "" {
		t.Fatal("expected error for invalid username")
	}

	// Invalid package name rejected on pkg.removed and pkg.latest too
	for _, fn := range []string{"pkg.removed", "pkg.latest"} {
		badPkg := Execute("web-01", "pepper-minion", "1.3.0", protocol.CommandRequest{
			Function: fn,
			Args:     map[string]string{"pkgs": "--bad-flag"},
		})
		if badPkg.Error == "" {
			t.Errorf("expected error for invalid package name in %s", fn)
		}
	}
}
