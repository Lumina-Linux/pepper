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

//go:build !unix

package statelock

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Lock holds an exclusive lockfile on non-Unix platforms (e.g. Windows).
type Lock struct {
	file *os.File
	path string
}

// Acquire creates an exclusive lockfile. If queue is false and the lock already exists,
// Acquire returns ErrStateLocked immediately. If queue is true, Acquire waits until available.
func Acquire(path string, queue bool) (*Lock, error) {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return nil, fmt.Errorf("failed to create lock directory %s: %w", dir, err)
		}
	}

	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			return &Lock{file: f, path: path}, nil
		}
		if !os.IsExist(err) {
			return nil, fmt.Errorf("failed to acquire state lock %s: %w", path, err)
		}
		if !queue {
			return nil, ErrStateLocked
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Release closes and removes the lockfile.
func (l *Lock) Release() {
	if l == nil || l.file == nil {
		return
	}
	_ = l.file.Close()
	_ = os.Remove(l.path)
	l.file = nil
}
