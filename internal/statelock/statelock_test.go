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

package statelock

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireNonQueuedAndQueued(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "state.lock")

	first, err := Acquire(lockPath, false)
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}

	// Non-queued second acquire must fail immediately with ErrStateLocked.
	if _, err := Acquire(lockPath, false); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("expected ErrStateLocked for non-queued second acquire, got: %v", err)
	}

	// Queued second acquire must block until first is released, then succeed.
	acquiredCh := make(chan *Lock, 1)
	errCh := make(chan error, 1)
	go func() {
		l, err := Acquire(lockPath, true)
		if err != nil {
			errCh <- err
			return
		}
		acquiredCh <- l
	}()

	select {
	case <-acquiredCh:
		t.Fatal("queued acquire should still be waiting while first lock is held")
	case err := <-errCh:
		t.Fatalf("queued acquire returned unexpected error: %v", err)
	case <-time.After(100 * time.Millisecond):
		// Expected: still waiting
	}

	first.Release()

	select {
	case second := <-acquiredCh:
		defer second.Release()
	case err := <-errCh:
		t.Fatalf("queued acquire failed after release: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for queued acquire after first lock released")
	}
}
