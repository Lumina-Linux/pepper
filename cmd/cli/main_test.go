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

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSocketPath(t *testing.T) {
	t.Setenv("PEPPER_SOCKET", "")

	// 1. Falls back to default /run/pepper/pepper.sock when no config exists
	if got := resolveSocketPath(filepath.Join(t.TempDir(), "missing.yaml")); got != defaultSocketPath {
		t.Fatalf("expected %s, got %s", defaultSocketPath, got)
	}

	// 2. Reads socket_path from pepper-master.yaml when present
	cfgPath := filepath.Join(t.TempDir(), "pepper-master.yaml")
	if err := os.WriteFile(cfgPath, []byte("socket_path: /custom/pepper.sock\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := resolveSocketPath(cfgPath); got != "/custom/pepper.sock" {
		t.Fatalf("expected /custom/pepper.sock, got %s", got)
	}

	// 3. PEPPER_SOCKET env var overrides config
	t.Setenv("PEPPER_SOCKET", "/env/pepper.sock")
	if got := resolveSocketPath(cfgPath); got != "/env/pepper.sock" {
		t.Fatalf("expected /env/pepper.sock, got %s", got)
	}
}
