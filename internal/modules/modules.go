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

// Package modules implements all local execution and state modules shared
// between pepper-minion and pepper-call.
package modules

import (
	"fmt"
	"strings"

	"pepper/internal/grains"
	"pepper/internal/protocol"
)

// Execute runs a Pepper module function locally and returns a CommandResponse.
// binName and version are used for test.version output (e.g., "pepper-minion" or "pepper-call").
func Execute(minionID, binName, version string, req protocol.CommandRequest) protocol.CommandResponse {
	return ExecuteWithGrains(minionID, binName, version, nil, req)
}

// ExecuteWithGrains runs a Pepper module function with pre-collected host grains.
func ExecuteWithGrains(minionID, binName, version string, hostGrains map[string]any, req protocol.CommandRequest) protocol.CommandResponse {
	testMode := strings.EqualFold(req.Args["test"], "true")

	switch req.Function {
	case "test.ping":
		return protocol.CommandResponse{MinionID: minionID, Output: "True"}

	case "test.version":
		return protocol.CommandResponse{MinionID: minionID, Output: fmt.Sprintf("%s %s", binName, version)}

	case "grains.items":
		g := hostGrains
		if g == nil {
			g = grains.Collect(minionID, version, nil)
		}
		return protocol.CommandResponse{MinionID: minionID, Output: grains.FormatValue(g)}

	case "grains.get":
		key := strings.TrimSpace(req.Arg)
		if key == "" {
			key = strings.TrimSpace(req.Args["key"])
		}
		if key == "" {
			return protocol.CommandResponse{MinionID: minionID, Error: "grains.get requires a grain key argument"}
		}
		g := hostGrains
		if g == nil {
			g = grains.Collect(minionID, version, nil)
		}
		val, ok := grains.Get(g, key)
		if !ok {
			return protocol.CommandResponse{MinionID: minionID, Output: ""}
		}
		return protocol.CommandResponse{MinionID: minionID, Output: grains.FormatValue(val)}

	case "cmd.run":
		return execCmdRun(minionID, req, testMode)

	case "pkg.installed":
		return execPkgInstalled(minionID, req, testMode)

	case "pkg.removed":
		return execPkgRemoved(minionID, req, testMode)

	case "pkg.latest":
		return execPkgLatest(minionID, req, testMode)

	case "service.running":
		return execServiceRunning(minionID, req, testMode)

	case "service.dead":
		return execServiceDead(minionID, req, testMode)

	case "file.managed":
		return execFileManaged(minionID, req, testMode)

	case "file.check_hash":
		return execFileCheckHash(minionID, req, testMode)

	case "file.chunk_begin":
		return execFileChunkBegin(minionID, req)

	case "file.chunk_write":
		return execFileChunkWrite(minionID, req)

	case "file.chunk_commit":
		return execFileChunkCommit(minionID, req, testMode)

	case "file.chunk_abort":
		return execFileChunkAbort(minionID, req)

	case "file.directory":
		return execFileDirectory(minionID, req, testMode)

	case "file.absent":
		return execFileAbsent(minionID, req, testMode)

	case "file.symlink":
		return execFileSymlink(minionID, req, testMode)

	case "user.present":
		return execUserPresent(minionID, req, testMode)

	case "user.absent":
		return execUserAbsent(minionID, req, testMode)

	case "ssh_auth.present":
		return execSSHAuthPresent(minionID, req, testMode)

	case "ssh_auth.absent":
		return execSSHAuthAbsent(minionID, req, testMode)

	case "cron.present":
		return execCronPresent(minionID, req, testMode)

	case "cron.absent":
		return execCronAbsent(minionID, req, testMode)

	default:
		return protocol.CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("Unknown module or function: %s", req.Function),
		}
	}
}
