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
//
// Jobs are stored using a per-minion directory layout (<jobs_dir>/<jid>/meta.json
// plus <jobs_dir>/<jid>/<minion_id>.json) so large fleet runs do not serialize
// monolithic multi-megabyte files, while retaining backward compatibility when
// reading legacy v1.4 flat <jid>.json records.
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
	DefaultJobsDir       = "/var/cache/pepper/jobs"
	DefaultMaxStoredJobs = 200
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
	Status    string                     `json:"status"` // "running", "completed", "failed", "interrupted"
	StartedAt time.Time                  `json:"started_at"`
	EndedAt   *time.Time                 `json:"ended_at,omitempty"`
	Targets   []string                   `json:"targets,omitempty"`
	Results   []protocol.CommandResponse `json:"results,omitempty"`
}

// jobMetadata stores job header information in <jid>/meta.json without duplicating
// per-minion CommandResponse payloads.
type jobMetadata struct {
	JID       string            `json:"jid"`
	Target    string            `json:"target"`
	Function  string            `json:"function"`
	Arg       string            `json:"arg,omitempty"`
	Args      map[string]string `json:"args,omitempty"`
	Async     bool              `json:"async,omitempty"`
	Status    string            `json:"status"`
	StartedAt time.Time         `json:"started_at"`
	EndedAt   *time.Time        `json:"ended_at,omitempty"`
	Targets   []string          `json:"targets,omitempty"`
}

// Store persists JobRecords on disk and caches metadata in memory.
type Store struct {
	mu          sync.RWMutex
	dir         string
	maxJobs     int
	persist     bool
	records     map[string]*JobRecord
	savedMinion map[string]map[string]bool
}

// NewStore creates a job Store backed by dir with the default retention limit.
func NewStore(dir string) *Store {
	return NewStoreWithRetention(dir, DefaultMaxStoredJobs)
}

// NewStoreWithRetention creates a job Store backed by dir retaining up to maxJobs
// most recent jobs. If maxJobs <= 0, DefaultMaxStoredJobs is used.
func NewStoreWithRetention(dir string, maxJobs int) *Store {
	if maxJobs <= 0 {
		maxJobs = DefaultMaxStoredJobs
	}
	s := &Store{
		dir:         strings.TrimSpace(dir),
		maxJobs:     maxJobs,
		records:     make(map[string]*JobRecord),
		savedMinion: make(map[string]map[string]bool),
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

// safeResultFilename converts a MinionID into a safe filename under a JID directory.
func safeResultFilename(minionID string) string {
	trimmed := strings.TrimSpace(minionID)
	if valid := protocol.ValidateMinionID(trimmed); valid != "" {
		return valid + ".json"
	}
	if trimmed == "master" {
		return "master.json"
	}
	// Fallback: strip path separators and unsafe characters into a deterministic hex suffix.
	return "host-" + hex.EncodeToString([]byte(trimmed)) + ".json"
}

// loadExisting hydrates the in-memory job cache from both per-minion directory jobs
// (<jid>/meta.json) and legacy v1.4 flat <jid>.json files, marking unfinished jobs interrupted.
func (s *Store) loadExisting() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			if !IsValidJID(name) {
				continue
			}
			metaPath := filepath.Join(s.dir, name, "meta.json")
			data, err := os.ReadFile(metaPath)
			if err != nil {
				continue
			}
			var meta jobMetadata
			if err := json.Unmarshal(data, &meta); err != nil || meta.JID == "" {
				continue
			}
			if meta.Status == "running" {
				meta.Status = "interrupted"
			}
			s.records[meta.JID] = &JobRecord{
				JID:       meta.JID,
				Target:    meta.Target,
				Function:  meta.Function,
				Arg:       meta.Arg,
				Args:      meta.Args,
				Async:     meta.Async,
				Status:    meta.Status,
				StartedAt: meta.StartedAt,
				EndedAt:   meta.EndedAt,
				Targets:   meta.Targets,
			}
			continue
		}

		if !strings.HasSuffix(name, ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		var rec JobRecord
		if err := json.Unmarshal(data, &rec); err != nil || rec.JID == "" {
			continue
		}
		if rec.Status == "running" {
			rec.Status = "interrupted"
		}
		if _, exists := s.records[rec.JID]; !exists {
			s.records[rec.JID] = &rec
		}
	}
}

// Create inserts a new JobRecord and persists its metadata to disk.
func (s *Store) Create(rec JobRecord) {
	s.mu.Lock()
	cp := rec
	s.records[cp.JID] = &cp
	s.savedMinion[cp.JID] = make(map[string]bool)
	s.saveMetaLocked(&cp)
	s.pruneLocked()
	s.mu.Unlock()
}

// RecordResult persists a single minion's CommandResponse incrementally under
// <jobs_dir>/<jid>/<minion_id>.json without holding the store mutex during disk I/O.
func (s *Store) RecordResult(jid string, res protocol.CommandResponse) {
	s.mu.Lock()
	rec, ok := s.records[jid]
	if !ok {
		s.mu.Unlock()
		return
	}
	replaced := false
	for i := range rec.Results {
		if rec.Results[i].MinionID == res.MinionID {
			rec.Results[i] = res
			replaced = true
			break
		}
	}
	if !replaced {
		rec.Results = append(rec.Results, res)
	}
	if s.savedMinion[jid] == nil {
		s.savedMinion[jid] = make(map[string]bool)
	}
	s.savedMinion[jid][res.MinionID] = true
	persist := s.persist
	dir := s.dir
	s.mu.Unlock()

	if persist {
		saveMinionResultFile(dir, jid, res)
	}
}

// Complete marks a job as completed (or failed if any minion returned an error),
// persists any minion results not already written via RecordResult, and updates meta.json.
func (s *Store) Complete(jid string, results []protocol.CommandResponse) {
	s.mu.Lock()
	rec, ok := s.records[jid]
	if !ok {
		s.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	rec.EndedAt = &now
	rec.Results = make([]protocol.CommandResponse, len(results))
	copy(rec.Results, results)
	rec.Status = "completed"
	saved := s.savedMinion[jid]
	var missing []protocol.CommandResponse
	for _, r := range results {
		if r.Error != "" {
			rec.Status = "failed"
		}
		if saved == nil || !saved[r.MinionID] {
			missing = append(missing, r)
		}
	}
	delete(s.savedMinion, jid)
	persist := s.persist
	dir := s.dir
	s.saveMetaLocked(rec)
	s.mu.Unlock()

	if persist {
		for _, r := range missing {
			saveMinionResultFile(dir, jid, r)
		}
	}
}

// ActiveCount returns the number of jobs currently in the "running" state.
func (s *Store) ActiveCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, rec := range s.records {
		if rec.Status == "running" {
			count++
		}
	}
	return count
}

// Get returns a copy of a JobRecord by JID, hydrating per-minion results from disk
// when they are not yet cached in memory (e.g., after a Master restart).
func (s *Store) Get(jid string) (*JobRecord, bool) {
	clean := strings.TrimSpace(jid)
	if !IsValidJID(clean) {
		return nil, false
	}
	s.mu.RLock()
	rec, ok := s.records[clean]
	if !ok {
		s.mu.RUnlock()
		return nil, false
	}
	cp := *rec
	if rec.Results != nil {
		cp.Results = make([]protocol.CommandResponse, len(rec.Results))
		copy(cp.Results, rec.Results)
	}
	persist := s.persist
	dir := s.dir
	s.mu.RUnlock()

	if len(cp.Results) == 0 && persist {
		cp.Results = loadPerMinionResults(filepath.Join(dir, clean))
	}
	sort.Slice(cp.Results, func(i, j int) bool {
		return cp.Results[i].MinionID < cp.Results[j].MinionID
	})
	return &cp, true
}

// loadPerMinionResults reads all per-minion result JSON files inside a job directory.
func loadPerMinionResults(jobDir string) []protocol.CommandResponse {
	entries, err := os.ReadDir(jobDir)
	if err != nil {
		return nil
	}
	var results []protocol.CommandResponse
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == "meta.json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(jobDir, e.Name()))
		if err != nil {
			continue
		}
		var res protocol.CommandResponse
		if err := json.Unmarshal(data, &res); err == nil && (res.MinionID != "" || res.Output != "" || res.Error != "") {
			results = append(results, res)
		}
	}
	return results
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

// writeAtomicJSON writes data to target via a temporary file in the same directory.
func writeAtomicJSON(dir, target string, data []byte) {
	tmp, err := os.CreateTemp(dir, ".job-*")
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

// saveMetaLocked writes job metadata to <jobs_dir>/<jid>/meta.json. Caller must hold s.mu.
func (s *Store) saveMetaLocked(rec *JobRecord) {
	if !s.persist {
		return
	}
	jobDir := filepath.Join(s.dir, rec.JID)
	if err := os.MkdirAll(jobDir, 0750); err != nil {
		return
	}
	meta := jobMetadata{
		JID:       rec.JID,
		Target:    rec.Target,
		Function:  rec.Function,
		Arg:       rec.Arg,
		Args:      rec.Args,
		Async:     rec.Async,
		Status:    rec.Status,
		StartedAt: rec.StartedAt,
		EndedAt:   rec.EndedAt,
		Targets:   rec.Targets,
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return
	}
	writeAtomicJSON(jobDir, filepath.Join(jobDir, "meta.json"), data)
}

// saveMinionResultFile writes a single minion's result to <dir>/<jid>/<minion_id>.json.
func saveMinionResultFile(dir, jid string, res protocol.CommandResponse) {
	jobDir := filepath.Join(dir, jid)
	if err := os.MkdirAll(jobDir, 0750); err != nil {
		return
	}
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return
	}
	writeAtomicJSON(jobDir, filepath.Join(jobDir, safeResultFilename(res.MinionID)), data)
}

// pruneLocked removes the oldest job records once the store exceeds maxJobs.
// Caller must hold s.mu.
func (s *Store) pruneLocked() {
	if len(s.records) <= s.maxJobs {
		return
	}
	all := make([]*JobRecord, 0, len(s.records))
	for _, rec := range s.records {
		all = append(all, rec)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].StartedAt.Equal(all[j].StartedAt) {
			return all[i].JID > all[j].JID
		}
		return all[i].StartedAt.After(all[j].StartedAt)
	})
	for _, old := range all[s.maxJobs:] {
		delete(s.records, old.JID)
		delete(s.savedMinion, old.JID)
		if s.persist {
			_ = os.RemoveAll(filepath.Join(s.dir, old.JID))
			_ = os.Remove(filepath.Join(s.dir, old.JID+".json"))
		}
	}
}
