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

package diff

import (
	"strings"
	"testing"
)

func TestUnifiedDiff(t *testing.T) {
	if got := Unified("a", "b", "same\n", "same\n"); got != "" {
		t.Fatalf("expected empty diff for identical inputs, got:\n%s", got)
	}

	oldText := "worker_processes 2;\nlisten 80;\nserver_name old.local;\n"
	newText := "worker_processes 4;\nlisten 80;\nserver_name new.local;\n"

	got := Unified("/etc/nginx.conf (old)", "/etc/nginx.conf (new)", oldText, newText)
	for _, want := range []string{
		"--- /etc/nginx.conf (old)",
		"+++ /etc/nginx.conf (new)",
		"@@ -1,3 +1,3 @@",
		"-worker_processes 2;",
		"+worker_processes 4;",
		" listen 80;",
		"-server_name old.local;",
		"+server_name new.local;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("diff missing %q:\n%s", want, got)
		}
	}
}

func TestUnifiedDiffNewFile(t *testing.T) {
	got := Unified("/dev/null", "/etc/app.conf", "", "line1\nline2\n")
	if !strings.Contains(got, "+line1") || !strings.Contains(got, "+line2") {
		t.Fatalf("expected inserted lines in new-file diff:\n%s", got)
	}
}
