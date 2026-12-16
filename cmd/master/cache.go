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
	"os"
	"sync"
	"time"
)

// cachedFileEntry stores a file's cached bytes along with its mtime and byte size
// so stale entries are refreshed automatically on disk edits.
type cachedFileEntry struct {
	modTime time.Time
	size    int64
	data    []byte
}

// fileCache caches frequently read Master files (.pps manifests, groups.yaml,
// pillar YAML files, and state tree sources) in memory, automatically validating
// entries against file mtime and size and supporting full invalidation on SIGHUP.
type fileCache struct {
	mu      sync.RWMutex
	entries map[string]cachedFileEntry
}

// newFileCache initializes an empty in-memory fileCache.
func newFileCache() *fileCache {
	return &fileCache{
		entries: make(map[string]cachedFileEntry),
	}
}

// ReadFile returns the contents of path, serving from memory when the file's
// modification time and size match the cached entry.
func (c *fileCache) ReadFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		c.mu.Lock()
		delete(c.entries, path)
		c.mu.Unlock()
		return nil, err
	}

	c.mu.RLock()
	entry, ok := c.entries[path]
	c.mu.RUnlock()

	if ok && entry.modTime.Equal(info.ModTime()) && entry.size == info.Size() {
		return entry.data, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.entries[path] = cachedFileEntry{
		modTime: info.ModTime(),
		size:    info.Size(),
		data:    data,
	}
	c.mu.Unlock()

	return data, nil
}

// InvalidateAll clears every cached entry (called on SIGHUP or in tests).
func (c *fileCache) InvalidateAll() {
	c.mu.Lock()
	c.entries = make(map[string]cachedFileEntry)
	c.mu.Unlock()
}

// Len returns the number of currently cached files.
func (c *fileCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

var masterFileCache = newFileCache()
