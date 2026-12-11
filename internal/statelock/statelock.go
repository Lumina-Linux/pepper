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

// Package statelock provides cross-process state execution locking and queueing
// shared between pepper-minion and pepper-call.
package statelock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// DefaultLockPath is the preferred location for the minion-side state lock file on Linux.
const DefaultLockPath = "/run/pepper/state.lock"

// ErrStateLocked is returned when another state run is already active and queue=true was not set.
var ErrStateLocked = errors.New("another state run is already in progress on this minion (pass queue=true or --queue to wait)")

// ResolvePath chooses the state lock file path, checking PEPPER_STATE_LOCK,
// an optional configured path, DefaultLockPath, and falling back to os.TempDir()
// when /run/pepper is not writable.
func ResolvePath(configured string) string {
	if env := strings.TrimSpace(os.Getenv("PEPPER_STATE_LOCK")); env != "" {
		return env
	}
	if p := strings.TrimSpace(configured); p != "" {
		return p
	}
	dir := filepath.Dir(DefaultLockPath)
	if err := os.MkdirAll(dir, 0750); err == nil {
		// Verify we can open/create inside /run/pepper
		if f, err := os.OpenFile(DefaultLockPath, os.O_CREATE|os.O_RDWR, 0600); err == nil {
			_ = f.Close()
			return DefaultLockPath
		}
	}
	return filepath.Join(os.TempDir(), "pepper-state.lock")
}
