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

//go:build !windows

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"syscall"
)

// backupCurrentBinary copies targetPath to targetPath+".prev" before atomic replacement.
func backupCurrentBinary(targetPath string) error {
	src, err := os.Open(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer src.Close()

	backupPath := targetPath + ".prev"
	tmpBackup := backupPath + ".tmp"
	dst, err := os.OpenFile(tmpBackup, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpBackup)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpBackup)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpBackup)
		return err
	}
	return os.Rename(tmpBackup, backupPath)
}

// atomicReplaceBinary backs up targetPath to targetPath+".prev" and atomically
// renames tmpPath into targetPath (safe on running Linux/Unix binaries without ETXTBSY).
func atomicReplaceBinary(tmpPath, targetPath string) error {
	if err := backupCurrentBinary(targetPath); err != nil {
		slog.Warn("failed to create .prev binary backup before upgrade", "target", targetPath, "err", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("failed to atomically replace %s: %w", targetPath, err)
	}
	return nil
}

// restartSelf exits cleanly when supervised by systemd (INVOCATION_ID present) so
// Restart=always spawns the new binary, or re-executes exePath directly via syscall.Exec.
func restartSelf(exePath string) {
	if os.Getenv("INVOCATION_ID") != "" {
		slog.Info("exiting cleanly for systemd restart into upgraded binary", "path", exePath)
		os.Exit(0)
	}
	slog.Info("re-executing upgraded minion binary", "path", exePath)
	if err := syscall.Exec(exePath, os.Args, os.Environ()); err != nil {
		slog.Error("syscall.Exec failed after upgrade; exiting for supervisor restart", "err", err)
		os.Exit(0)
	}
}
