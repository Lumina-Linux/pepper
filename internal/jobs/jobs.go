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

// Package jobs implements a persistent, thread-safe job history cache on the
// Pepper Master supporting both synchronous and --async executions.
package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"pepper/internal/protocol"
)

const (
	DefaultJobsDir = "/var/cache/pepper/jobs"
	maxStoredJobs  = 200
)

var validJIDPattern = regexp.MustCompile(`^[0-9]{14}-[0-9a-f]{4,12}$`)

// JobRecord represents a single Pepper execution job tracked by the Master.
type JobRecord struct {
	JID       string                     `json:"jid"`
	Target    string                     `json:"target"`
	Function  string                     `json:"function"`
	Arg       string                     `json:"arg,omitempty"`
	Args      map[string]string          `json:"args,omitempty"`
	Async     bool                       `json:"async,omitempty"`
	Status    string                     `json:"status"` // "running", "completed", "failed"
	StartedAt time.Time                  `json:"started_at"`
	EndedAt   *time.Time                 `json:"ended_at,omitempty"`
	Targets   []string                   `json:"targets,omitempty"`
	Results   []protocol.CommandResponse `json:"results,omitempty"`
}

// Store persists JobRecords as JSON files on disk and caches them in memory.
type Store struct {
	mu      sync.RWMutex
	dir     string
	persist bool
	records map[string]*JobRecord
}

// NewStore creates a job Store backed by dir. If dir is empty, it defaults to
// DefaultJobsDir (falling back to in-memory if the directory cannot be created).
func NewStore(dir string) *Store {
	s := &Store{
		dir:     strings.TrimSpace(dir),
		records: make(map[string]*JobRecord),
	}
	if s.dir == "" {
		s.dir = DefaultJobsDir
	}
	if err := os.MkdirAll(s.dir, 0750); err == nil {
		s.persist = true
		s.loadExisting()
	}
	return s
}

// GenerateJID creates a unique, sortable Job ID (YYYYMMDDHHMMSS-<6-hex>).
func GenerateJID() string {
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102150405"), hex.EncodeToString(rnd[:]))
}

// IsValidJID reports whether jid matches the safe JID format.
func IsValidJID(jid string) bool {
	return validJIDPattern.MatchString(strings.TrimSpace(jid))
}

// loadExisting hydrates the in-memory job cache from JSON files stored on disk,
// marking any previously unfinished jobs as interrupted.
func (s *Store) loadExisting() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var rec JobRecord
		if err := json.Unmarshal(data, &rec); err != nil || rec.JID == "" {
			continue
		}
		// Any job still marked "running" from before a Master restart is now interrupted.
		if rec.Status == "running" {
			rec.Status = "interrupted"
		}
		s.records[rec.JID] = &rec
	}
}

// Create inserts a new JobRecord and persists it to disk.
func (s *Store) Create(rec JobRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rec
	s.records[cp.JID] = &cp
	s.saveLocked(&cp)
	s.pruneLocked()
}

// Complete marks a job as completed (or failed if any minion returned an error)
// and stores all minion results.
func (s *Store) Complete(jid string, results []protocol.CommandResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[jid]
	if !ok {
		return
	}
	now := time.Now().UTC()
	rec.EndedAt = &now
	rec.Results = results
	rec.Status = "completed"
	for _, r := range results {
		if r.Error != "" {
			rec.Status = "failed"
			break
		}
	}
	s.saveLocked(rec)
}

// Get returns a copy of a JobRecord by JID.
func (s *Store) Get(jid string) (*JobRecord, bool) {
	clean := strings.TrimSpace(jid)
	if !IsValidJID(clean) {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[clean]
	if !ok {
		return nil, false
	}
	cp := *rec
	if rec.Results != nil {
		cp.Results = make([]protocol.CommandResponse, len(rec.Results))
		copy(cp.Results, rec.Results)
	}
	return &cp, true
}

// List returns up to limit most recent JobRecords sorted newest-first.
func (s *Store) List(limit int) []JobRecord {
	if limit <= 0 {
		limit = 20
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	all := make([]JobRecord, 0, len(s.records))
	for _, rec := range s.records {
		all = append(all, *rec)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].StartedAt.Equal(all[j].StartedAt) {
			return all[i].JID > all[j].JID
		}
		return all[i].StartedAt.After(all[j].StartedAt)
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

// saveLocked atomically writes rec as indented JSON to disk. Caller must hold s.mu.
func (s *Store) saveLocked(rec *JobRecord) {
	if !s.persist {
		return
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	target := filepath.Join(s.dir, rec.JID+".json")
	tmp, err := os.CreateTemp(s.dir, ".job-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	_ = tmp.Close()
	_ = os.Chmod(tmpName, 0640)
	_ = os.Rename(tmpName, target)
}

// pruneLocked removes the oldest job records once the store exceeds maxStoredJobs.
// Caller must hold s.mu.
func (s *Store) pruneLocked() {
	if len(s.records) <= maxStoredJobs {
		return
	}
	all := make([]*JobRecord, 0, len(s.records))
	for _, rec := range s.records {
		all = append(all, rec)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].StartedAt.After(all[j].StartedAt)
	})
	for _, old := range all[maxStoredJobs:] {
		delete(s.records, old.JID)
		if s.persist {
			_ = os.Remove(filepath.Join(s.dir, old.JID+".json"))
		}
	}
}
