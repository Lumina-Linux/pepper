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

//go:build windows

package main

import (
	"fmt"
	"log/slog"
	"os"
)

// atomicReplaceBinary moves targetPath to targetPath+".prev" and renames tmpPath into
// targetPath, rolling back if the final rename fails.
func atomicReplaceBinary(tmpPath, targetPath string) error {
	backupPath := targetPath + ".prev"
	hadExisting := false
	if _, err := os.Stat(targetPath); err == nil {
		hadExisting = true
		_ = os.Remove(backupPath)
		if err := os.Rename(targetPath, backupPath); err != nil {
			return fmt.Errorf("failed to move current binary %s to backup: %w", targetPath, err)
		}
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, targetPath)
		}
		return fmt.Errorf("failed to rename upgraded binary into %s: %w", targetPath, err)
	}
	return nil
}

// restartSelf exits cleanly so the Windows service manager or supervisor restarts the upgraded binary.
func restartSelf(exePath string) {
	slog.Info("exiting cleanly after binary upgrade", "path", exePath)
	os.Exit(0)
}
