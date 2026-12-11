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
	"fmt"
	"os/exec"
	"strings"

	"pepper/internal/protocol"
)

const cronMarkerPrefix = "# PEPPER_ID: "

// buildCronSchedule constructs a 5-field cron schedule string from explicit
// `schedule` or individual minute/hour/daymonth/month/dayweek arguments.
func buildCronSchedule(args map[string]string) string {
	if sched := strings.TrimSpace(args["schedule"]); sched != "" {
		return sched
	}
	field := func(k string) string {
		if v := strings.TrimSpace(args[k]); v != "" {
			return v
		}
		return "*"
	}
	return fmt.Sprintf("%s %s %s %s %s",
		field("minute"),
		field("hour"),
		field("daymonth"),
		field("month"),
		field("dayweek"),
	)
}

// upsertCronEntry inserts or updates a Pepper-managed cron entry identified by
// a `# PEPPER_ID:` marker comment, returning the updated crontab and whether it changed.
func upsertCronEntry(existing, identifier, schedule, command string) (string, bool) {
	marker := cronMarkerPrefix + identifier
	desiredLine := fmt.Sprintf("%s %s", schedule, command)

	rawLines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	// Trim trailing blank line caused by final newline.
	for len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var out []string
	found := false
	changed := false

	for i := 0; i < len(rawLines); i++ {
		if strings.TrimSpace(rawLines[i]) == marker {
			found = true
			out = append(out, marker)
			if i+1 < len(rawLines) {
				if strings.TrimSpace(rawLines[i+1]) != desiredLine {
					changed = true
				}
				out = append(out, desiredLine)
				i++
			} else {
				out = append(out, desiredLine)
				changed = true
			}
			continue
		}
		out = append(out, rawLines[i])
	}

	if !found {
		out = append(out, marker, desiredLine)
		changed = true
	}

	return strings.Join(out, "\n") + "\n", changed
}

// removeCronEntry removes a cron entry matching identifier (preferred) or command
// from a crontab, returning the updated text and whether any entry was removed.
func removeCronEntry(existing, identifier, command string) (string, bool) {
	marker := cronMarkerPrefix + identifier
	rawLines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	for len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var out []string
	removed := false

	for i := 0; i < len(rawLines); i++ {
		trimmed := strings.TrimSpace(rawLines[i])
		if identifier != "" && trimmed == marker {
			removed = true
			if i+1 < len(rawLines) {
				i++ // Skip the cron entry line right after the marker.
			}
			continue
		}
		if identifier == "" && command != "" && !strings.HasPrefix(trimmed, "#") && strings.HasSuffix(trimmed, " "+command) {
			removed = true
			continue
		}
		out = append(out, rawLines[i])
	}

	if len(out) == 0 {
		return "", removed
	}
	return strings.Join(out, "\n") + "\n", removed
}

// readUserCrontab retrieves the current crontab text for cronUser (or the current user).
func readUserCrontab(cronUser string) (string, error) {
	args := []string{"-l"}
	if cronUser != "" {
		if !validUnixNamePattern.MatchString(cronUser) {
			return "", fmt.Errorf("invalid cron user %q", cronUser)
		}
		args = []string{"-u", cronUser, "-l"}
	}
	out, err := exec.Command("crontab", args...).CombinedOutput()
	if err != nil {
		lower := strings.ToLower(string(out))
		if strings.Contains(lower, "no crontab for") {
			return "", nil
		}
		return "", fmt.Errorf("failed to read crontab: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	return string(out), nil
}

// writeUserCrontab installs content as the crontab for cronUser (or the current user).
func writeUserCrontab(cronUser, content string) error {
	args := []string{"-"}
	if cronUser != "" {
		args = []string{"-u", cronUser, "-"}
	}
	cmd := exec.Command("crontab", args...)
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to install crontab: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// execCronPresent ensures a managed crontab entry exists with the desired schedule.
func execCronPresent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	command := strings.TrimSpace(req.Args["name"])
	if command == "" {
		command = strings.TrimSpace(req.Args["command"])
	}
	if command == "" || strings.ContainsAny(command, "\r\n") {
		return protocol.CommandResponse{MinionID: minionID, Error: "cron.present requires a single-line command in 'name'"}
	}

	cronUser := strings.TrimSpace(req.Args["user"])
	identifier := strings.TrimSpace(req.Args["identifier"])
	if identifier == "" {
		identifier = command
	}
	schedule := buildCronSchedule(req.Args)

	existing, err := readUserCrontab(cronUser)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	updated, changed := upsertCronEntry(existing, identifier, schedule, command)
	if !changed {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Cron job '%s' is already up to date. No changes.", identifier),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would install/update cron job '%s' (%s %s).", identifier, schedule, command),
			Changes:  map[string]string{identifier: fmt.Sprintf("would set (%s %s)", schedule, command)},
		}
	}

	if err := writeUserCrontab(cronUser, updated); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Cron job '%s' configured (%s %s).", identifier, schedule, command),
		Changes:  map[string]string{identifier: fmt.Sprintf("%s %s", schedule, command)},
	}
}

// execCronAbsent ensures a managed crontab entry is removed if present.
func execCronAbsent(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	command := strings.TrimSpace(req.Args["name"])
	if command == "" {
		command = strings.TrimSpace(req.Args["command"])
	}
	identifier := strings.TrimSpace(req.Args["identifier"])
	if identifier == "" && command == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "cron.absent requires 'identifier' or 'name' argument"}
	}

	cronUser := strings.TrimSpace(req.Args["user"])
	existing, err := readUserCrontab(cronUser)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	targetID := identifier
	if targetID == "" {
		targetID = command
	}

	updated, removed := removeCronEntry(existing, targetID, command)
	if !removed {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Cron job '%s' is already absent. No changes.", targetID),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would remove cron job '%s'.", targetID),
			Changes:  map[string]string{targetID: "would remove"},
		}
	}

	if err := writeUserCrontab(cronUser, updated); err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Cron job '%s' removed successfully.", targetID),
		Changes:  map[string]string{targetID: "removed"},
	}
}
