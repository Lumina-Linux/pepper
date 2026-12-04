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

package logging

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupFileLoggingAndLevels(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "logs", "pepper.log")

	cleanup := Setup(logPath, "warn")
	slog.Info("should-be-filtered")
	slog.Warn("important-warning", "component", "test")
	slog.Error("critical-error", "code", 500)
	cleanup()

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "should-be-filtered") {
		t.Fatalf("INFO message should have been filtered at warn level:\n%s", content)
	}
	if !strings.Contains(content, "important-warning") || !strings.Contains(content, "critical-error") {
		t.Fatalf("expected warn and error entries in log file, got:\n%s", content)
	}
}

func TestParseLevel(t *testing.T) {
	if ParseLevel("debug") != slog.LevelDebug {
		t.Fatal("expected debug level")
	}
	if ParseLevel("WARN") != slog.LevelWarn {
		t.Fatal("expected warn level")
	}
	if ParseLevel("error") != slog.LevelError {
		t.Fatal("expected error level")
	}
	if ParseLevel("") != slog.LevelInfo {
		t.Fatal("expected default info level")
	}
}
