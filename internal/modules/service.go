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

// serviceState queries systemd for a unit's active and enabled status.
func serviceState(svcName string) (isRunning bool, isEnabled bool, enabledRaw string) {
	checkCmd := exec.Command("systemctl", "is-active", "--", svcName)
	out, err := checkCmd.CombinedOutput()
	isRunning = err == nil && strings.TrimSpace(string(out)) == "active"

	enabledCmd := exec.Command("systemctl", "is-enabled", "--", svcName)
	enabledOut, enabledErr := enabledCmd.CombinedOutput()
	enabledRaw = strings.TrimSpace(string(enabledOut))
	isEnabled = enabledErr == nil || enabledRaw == "static" || enabledRaw == "indirect"
	return isRunning, isEnabled, enabledRaw
}

// execServiceRunning ensures a systemd service is active, enabled at boot, and
// reloaded when triggered by a watched state change.
func execServiceRunning(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	svcName := req.Args["name"]
	if svcName == "" {
		svcName = req.Arg
	}
	if svcName == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "service.running requires the 'name' argument"}
	}

	shouldReload := req.Args["reload"] == "true"
	isRunning, isEnabled, _ := serviceState(svcName)

	if isRunning && shouldReload {
		if testMode {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would reload service '%s' due to watched change.", svcName),
				Changes:  map[string]string{svcName: "would reload"},
			}
		}

		if !isEnabled {
			_ = exec.Command("systemctl", "enable", "--", svcName).Run()
		}

		reloadCmd := exec.Command("systemctl", "reload-or-restart", "--", svcName)
		reloadOut, reloadErr := reloadCmd.CombinedOutput()
		if reloadErr != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(reloadOut)),
				Error:    fmt.Sprintf("Failed to reload service %s: %s", svcName, reloadErr.Error()),
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' reloaded due to watched change.", svcName),
			Changes:  map[string]string{svcName: "reloaded"},
		}
	}

	if isRunning && isEnabled {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' is already running. No changes.", svcName),
			Changes:  map[string]string{},
		}
	}

	if isRunning && !isEnabled {
		if testMode {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would enable service '%s'.", svcName),
				Changes:  map[string]string{svcName: "would enable"},
			}
		}
		enCmd := exec.Command("systemctl", "enable", "--", svcName)
		enOut, enErr := enCmd.CombinedOutput()
		if enErr != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(enOut)),
				Error:    fmt.Sprintf("Failed to enable service %s: %s", svcName, enErr.Error()),
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' enabled successfully.", svcName),
			Changes:  map[string]string{svcName: "enabled"},
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would start and enable service '%s'.", svcName),
			Changes:  map[string]string{svcName: "would start"},
		}
	}

	startCmd := exec.Command("systemctl", "enable", "--now", "--", svcName)
	startOut, startErr := startCmd.CombinedOutput()
	if startErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(startOut)),
			Error:    fmt.Sprintf("Failed to start service %s: %s", svcName, startErr.Error()),
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Service '%s' started and enabled successfully.", svcName),
		Changes:  map[string]string{svcName: "running"},
	}
}

// execServiceDead ensures a systemd service is stopped and disabled at boot.
func execServiceDead(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	svcName := req.Args["name"]
	if svcName == "" {
		svcName = req.Arg
	}
	if svcName == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "service.dead requires the 'name' argument"}
	}

	disableRequested := !strings.EqualFold(req.Args["enable"], "true")
	isRunning, _, enabledRaw := serviceState(svcName)
	isExplicitlyEnabled := enabledRaw == "enabled" || enabledRaw == "enabled-runtime"

	needsStop := isRunning
	needsDisable := disableRequested && isExplicitlyEnabled

	if !needsStop && !needsDisable {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' is already stopped. No changes.", svcName),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		action := "would stop"
		if needsDisable {
			action = "would stop and disable"
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] %s service '%s'.", strings.ToUpper(action[:1])+action[1:], svcName),
			Changes:  map[string]string{svcName: action},
		}
	}

	var cmd *exec.Cmd
	if needsDisable {
		cmd = exec.Command("systemctl", "disable", "--now", "--", svcName)
	} else {
		cmd = exec.Command("systemctl", "stop", "--", svcName)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
			Error:    fmt.Sprintf("Failed to stop service %s: %s", svcName, err.Error()),
		}
	}

	state := "stopped"
	if needsDisable {
		state = "stopped and disabled"
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Service '%s' %s successfully.", svcName, state),
		Changes:  map[string]string{svcName: state},
	}
}
