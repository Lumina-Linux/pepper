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

// Package protocol defines wire payloads, ID validation, and certificate
// fingerprint helpers shared across Pepper components.
package protocol

import (
	"regexp"
	"strings"
)

// CommandRequest is the wire payload sent from CLI -> Master -> Minion.
type CommandRequest struct {
	RequestID string            `json:"request_id,omitempty"`
	Target    string            `json:"target"`
	Function  string            `json:"function"`
	Arg       string            `json:"arg,omitempty"`
	Args      map[string]string `json:"args,omitempty"`
	Stream    bool              `json:"stream,omitempty"`
}

// CommandResponse is the wire payload returned from Minion -> Master -> CLI.
type CommandResponse struct {
	RequestID string            `json:"request_id,omitempty"`
	MinionID  string            `json:"minion_id"`
	Output    string            `json:"output,omitempty"`
	Changes   map[string]string `json:"changes,omitempty"`
	States    []StateResult     `json:"states,omitempty"`
	Grains    map[string]any    `json:"grains,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// StateStep represents a single rendered module invocation in a state plan.
type StateStep struct {
	ID        string            `json:"id,omitempty"`
	Function  string            `json:"function"`
	Arg       string            `json:"arg,omitempty"`
	Args      map[string]string `json:"args,omitempty"`
	Watch     []string          `json:"watch,omitempty"`
	Require   []string          `json:"require,omitempty"`
	OnChanges []string          `json:"onchanges,omitempty"`
}

// StepTargetName returns the primary target identifier for a state step (name, pkgs, arg, or command).
func StepTargetName(step StateStep) string {
	if v := strings.TrimSpace(step.Args["name"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(step.Args["pkgs"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(step.Arg); v != "" {
		return v
	}
	return strings.TrimSpace(step.Args["command"])
}

// StateResult holds a concise, structured summary for a single executed state step.
type StateResult struct {
	ID         string            `json:"id,omitempty"`
	Function   string            `json:"function"`
	Name       string            `json:"name,omitempty"`
	Result     bool              `json:"result"`
	Changed    bool              `json:"changed,omitempty"`
	Test       bool              `json:"test,omitempty"`
	Comment    string            `json:"comment,omitempty"`
	Changes    map[string]string `json:"changes,omitempty"`
	Detail     string            `json:"detail,omitempty"`
	DurationMs int64             `json:"duration_ms,omitempty"`
}

// MatchesWatch reports whether any target listed in step.Watch (or legacy step.Args["watch"])
// is present in combinedChanges.
func MatchesWatch(step StateStep, combinedChanges map[string]string) bool {
	if len(combinedChanges) == 0 {
		return false
	}
	for _, target := range step.Watch {
		if t := strings.TrimSpace(target); t != "" {
			if _, changed := combinedChanges[t]; changed {
				return true
			}
		}
	}
	if rawWatch := strings.TrimSpace(step.Args["watch"]); rawWatch != "" {
		// Exact lookup first so filenames containing commas still match.
		if _, changed := combinedChanges[rawWatch]; changed {
			return true
		}
		// Fallback for comma-separated inline lists or legacy serialized plans.
		for _, part := range strings.Split(rawWatch, ",") {
			if t := strings.TrimSpace(part); t != "" {
				if _, changed := combinedChanges[t]; changed {
					return true
				}
			}
		}
	}
	return false
}

// FailedRequirement returns the first prerequisite in step.Require that is marked
// as failed in failedRefs, or an empty string if all prerequisites succeeded.
func FailedRequirement(step StateStep, failedRefs map[string]bool) string {
	if len(step.Require) == 0 || len(failedRefs) == 0 {
		return ""
	}
	for _, req := range step.Require {
		if r := strings.TrimSpace(req); r != "" && failedRefs[r] {
			return r
		}
	}
	return ""
}

// ShouldRunOnChanges reports whether step should execute given its onchanges list.
// Steps without onchanges always return true; steps with onchanges return true only
// if at least one referenced state ID or changed target is present in changedRefs.
func ShouldRunOnChanges(step StateStep, changedRefs map[string]string) bool {
	if len(step.OnChanges) == 0 {
		return true
	}
	if len(changedRefs) == 0 {
		return false
	}
	for _, ref := range step.OnChanges {
		if r := strings.TrimSpace(ref); r != "" {
			if _, ok := changedRefs[r]; ok {
				return true
			}
		}
	}
	return false
}

// PlanFetchResponse is returned by the Master in response to a FETCH_PLAN request.
type PlanFetchResponse struct {
	Steps []StateStep `json:"steps,omitempty"`
	Error string      `json:"error,omitempty"`
}

// EnrollResponse is returned by the Master's HTTP CSR enrollment endpoint.
type EnrollResponse struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
}

// validIDPattern restricts minion IDs and group names to alphanumeric characters,
// dots, underscores, and hyphens (up to 64 characters).
var validIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ValidateMinionID checks that a minion ID is safe for filenames, targeting,
// certificates, and line-based protocol framing.
func ValidateMinionID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed == "master" || strings.Contains(trimmed, "..") {
		return ""
	}
	if !validIDPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

// ValidateGroupName checks that a group name is safe for pillar filenames and targeting.
func ValidateGroupName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return ""
	}
	if !validIDPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}
