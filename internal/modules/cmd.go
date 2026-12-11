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
	"os"
	"os/exec"
	"runtime"
	"strings"

	"pepper/internal/protocol"
)

// buildShellCommand prepares a platform-appropriate shell invocation (sh or powershell)
// with an optional working directory.
func buildShellCommand(cmdStr, cwd string) *exec.Cmd {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell", "-Command", cmdStr)
	} else {
		cmd = exec.Command("/bin/sh", "-c", cmdStr)
	}
	if strings.TrimSpace(cwd) != "" {
		cmd.Dir = strings.TrimSpace(cwd)
	}
	return cmd
}

// execCmdRun runs a shell command after evaluating creates, unless, and onlyif
// idempotency guards (supporting --test dry-run mode).
func execCmdRun(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	cmdStr := req.Arg
	if cmdStr == "" {
		cmdStr = req.Args["name"]
	}
	if cmdStr == "" {
		cmdStr = req.Args["command"]
	}
	if cmdStr == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "cmd.run requires a command argument"}
	}

	cwd := strings.TrimSpace(req.Args["cwd"])

	// Idempotency guard 1: `creates` skips execution if the specified path already exists.
	if creates := strings.TrimSpace(req.Args["creates"]); creates != "" {
		if _, err := os.Stat(creates); err == nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("Path '%s' already exists. Skipping command.", creates),
				Changes:  map[string]string{},
			}
		}
	}

	// Idempotency guard 2: `unless` skips execution when the guard command exits 0.
	if unlessCmd := strings.TrimSpace(req.Args["unless"]); unlessCmd != "" {
		if err := buildShellCommand(unlessCmd, cwd).Run(); err == nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   "'unless' condition succeeded. Skipping command.",
				Changes:  map[string]string{},
			}
		}
	}

	// Idempotency guard 3: `onlyif` skips execution when the guard command exits non-zero.
	if onlyifCmd := strings.TrimSpace(req.Args["onlyif"]); onlyifCmd != "" {
		if err := buildShellCommand(onlyifCmd, cwd).Run(); err != nil {
			return protocol.CommandResponse{
				MinionID: minionID,
				Output:   "'onlyif' condition failed. Skipping command.",
				Changes:  map[string]string{},
			}
		}
	}

	if testMode {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would execute command: %s", cmdStr),
			Changes:  map[string]string{"cmd": "would run"},
		}
	}

	cmd := buildShellCommand(cmdStr, cwd)
	out, err := cmd.CombinedOutput()
	outputStr := strings.TrimSpace(string(out))
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Output: outputStr, Error: err.Error()}
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   outputStr,
		Changes:  map[string]string{"cmd": "executed"},
	}
}
