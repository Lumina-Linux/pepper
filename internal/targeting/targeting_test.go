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

package targeting

import "testing"

func TestMatchSimpleAndCompound(t *testing.T) {
	web1 := MinionView{
		ID:     "web-01",
		Groups: []string{"webservers", "critical"},
		Grains: map[string]any{"os": "debian", "arch": "amd64"},
	}
	web2 := MinionView{
		ID:     "web-02",
		Groups: []string{"webservers"},
		Grains: map[string]any{"os": "alpine", "arch": "arm64"},
	}
	infra := MinionView{
		ID:     "infra",
		Groups: []string{"infra", "critical"},
		Grains: map[string]any{"os": "debian", "arch": "amd64"},
	}

	cases := []struct {
		expr   string
		minion MinionView
		want   bool
	}{
		{"*", web1, true},
		{"web-01", web1, true},
		{"web-01", web2, false},
		{"web-*", web2, true},
		{"web-*", infra, false},
		{"@critical", web1, true},
		{"@critical", web2, false},
		{"G@os:debian", infra, true},
		{"G@os:debian", web2, false},
		{"@critical and G@os:debian and not infra", web1, true},
		{"@critical and G@os:debian and not infra", infra, false},
		{"(@webservers or @infra) and G@arch:arm64", web2, true},
		{"(@webservers or @infra) and G@arch:arm64", web1, false},
		{"web-* and not web-02", web1, true},
		{"web-* and not web-02", web2, false},
	}

	for _, tc := range cases {
		got, err := Match(tc.expr, tc.minion)
		if err != nil {
			t.Fatalf("Match(%q, %s) returned unexpected error: %v", tc.expr, tc.minion.ID, err)
		}
		if got != tc.want {
			t.Errorf("Match(%q, %s) = %v, want %v", tc.expr, tc.minion.ID, got, tc.want)
		}
	}
}

func TestMatchSyntaxErrors(t *testing.T) {
	bad := []string{
		"",
		"(@webservers and G@os:debian",
		"@webservers and",
		"or @webservers",
		"'unclosed",
	}
	for _, expr := range bad {
		if _, err := Match(expr, MinionView{ID: "web-01"}); err == nil {
			t.Errorf("expected error for invalid expression %q", expr)
		}
	}
}
