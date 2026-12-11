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
		Targets:   []string{"web-01"},
	})

	store.Complete(jid, []protocol.CommandResponse{
		{MinionID: "web-01", Output: "True"},
	})

	// Reload from disk in a fresh Store instance to verify persistence.
	reloaded := NewStore(dir)
	rec, ok := reloaded.Get(jid)
	if !ok {
		t.Fatalf("expected persisted job %s to be found after reload", jid)
	}
	if rec.Status != "completed" || len(rec.Results) != 1 || rec.Results[0].Output != "True" {
		t.Fatalf("unexpected reloaded job record: %+v", rec)
	}

	list := reloaded.List(10)
	if len(list) != 1 || list[0].JID != jid {
		t.Fatalf("unexpected List output: %+v", list)
	}
}
