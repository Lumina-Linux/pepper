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

//go:build unix

package modules

import (
	"os"
	"syscall"
)

// fileOwnerIDs extracts the numeric UID and GID from a Unix os.FileInfo.
func fileOwnerIDs(info os.FileInfo) (uid, gid int, ok bool) {
	if stat, isStat := info.Sys().(*syscall.Stat_t); isStat {
		return int(stat.Uid), int(stat.Gid), true
	}
	return -1, -1, false
}
