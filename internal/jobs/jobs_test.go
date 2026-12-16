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

package jobs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pepper/internal/protocol"
)

func TestStorePersistenceAndLookup(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	jid := GenerateJID()
	if !IsValidJID(jid) {
		t.Fatalf("generated JID %q failed validation", jid)
	}
	if IsValidJID("../etc/passwd") {
		t.Fatal("path traversal must fail IsValidJID")
	}

	store.Create(JobRecord{
		JID:       jid,
		Target:    "*",
		Function:  "test.ping",
		Async:     true,
		Status:    "running",
		StartedAt: time.Now().UTC(),
		Targets:   []string{"web-01", "web-02"},
	})
	if store.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount=1, got %d", store.ActiveCount())
	}

	store.RecordResult(jid, protocol.CommandResponse{MinionID: "web-01", Output: "True"})
	store.Complete(jid, []protocol.CommandResponse{
		{MinionID: "web-01", Output: "True"},
		{MinionID: "web-02", Output: "True"},
	})
	if store.ActiveCount() != 0 {
		t.Fatalf("expected ActiveCount=0 after Complete, got %d", store.ActiveCount())
	}

	// Verify per-minion directory layout on disk.
	for _, expected := range []string{"meta.json", "web-01.json", "web-02.json"} {
		if _, err := os.Stat(filepath.Join(dir, jid, expected)); err != nil {
			t.Fatalf("expected per-minion job file %s to exist: %v", expected, err)
		}
	}

	// Also drop a legacy v1.4 flat JSON job file to verify backward-compatible loading.
	legacyJID := "20260101000000-abcdef"
	legacyRec := JobRecord{
		JID:       legacyJID,
		Target:    "legacy-01",
		Function:  "test.ping",
		Status:    "completed",
		StartedAt: time.Now().UTC().Add(-time.Hour),
		Results:   []protocol.CommandResponse{{MinionID: "legacy-01", Output: "True"}},
	}
	legacyBytes, _ := json.Marshal(legacyRec)
	if err := os.WriteFile(filepath.Join(dir, legacyJID+".json"), legacyBytes, 0640); err != nil {
		t.Fatal(err)
	}

	// Reload from disk in a fresh Store instance to verify persistence + legacy support.
	reloaded := NewStore(dir)
	rec, ok := reloaded.Get(jid)
	if !ok {
		t.Fatalf("expected persisted job %s to be found after reload", jid)
	}
	if rec.Status != "completed" || len(rec.Results) != 2 || rec.Results[0].Output != "True" {
		t.Fatalf("unexpected reloaded job record: %+v", rec)
	}

	legacyLoaded, ok := reloaded.Get(legacyJID)
	if !ok || len(legacyLoaded.Results) != 1 || legacyLoaded.Results[0].MinionID != "legacy-01" {
		t.Fatalf("expected legacy v1.4 flat job to load cleanly, got ok=%v rec=%+v", ok, legacyLoaded)
	}

	list := reloaded.List(10)
	if len(list) != 2 || list[0].JID != jid {
		t.Fatalf("unexpected List output: %+v", list)
	}
}

func TestStoreConfigurableRetentionPruning(t *testing.T) {
	dir := t.TempDir()
	store := NewStoreWithRetention(dir, 2)

	base := time.Now().UTC().Add(-10 * time.Minute)
	jids := []string{"20260101000001-aaaa11", "20260101000002-bbbb22", "20260101000003-cccc33"}
	for i, jid := range jids {
		store.Create(JobRecord{
			JID:       jid,
			Target:    "*",
			Function:  "test.ping",
			Status:    "completed",
			StartedAt: base.Add(time.Duration(i) * time.Minute),
		})
	}

	if _, ok := store.Get(jids[0]); ok {
		t.Fatalf("oldest job %s should have been pruned when retention=2", jids[0])
	}
	if _, err := os.Stat(filepath.Join(dir, jids[0])); !os.IsNotExist(err) {
		t.Fatalf("oldest job directory %s should be removed from disk", jids[0])
	}
	if _, ok := store.Get(jids[1]); !ok {
		t.Fatalf("expected job %s to remain", jids[1])
	}
	if _, ok := store.Get(jids[2]); !ok {
		t.Fatalf("expected newest job %s to remain", jids[2])
	}
}
