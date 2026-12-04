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

package protocol

import "testing"

func TestValidateMinionID(t *testing.T) {
	valid := []string{"web-01", "infra", "db_prod.internal", "node123"}
	for _, id := range valid {
		if got := ValidateMinionID(id); got != id {
			t.Errorf("ValidateMinionID(%q) = %q, want %q", id, got, id)
		}
	}

	invalid := []string{
		"",
		"   ",
		"master",
		"*",
		"@webservers",
		"../etc/passwd",
		"../../web-01",
		"web/01",
		`web\01`,
		"web|admin",
		"web,other",
		"web\nREGISTER:evil",
		"-leading-dash",
		".hidden",
		"a..b",
	}
	for _, id := range invalid {
		if got := ValidateMinionID(id); got != "" {
			t.Errorf("ValidateMinionID(%q) = %q, want empty string", id, got)
		}
	}
}

func TestValidateGroupName(t *testing.T) {
	if got := ValidateGroupName("webservers"); got != "webservers" {
		t.Fatalf("expected webservers, got %q", got)
	}
	if got := ValidateGroupName("../certs/ca"); got != "" {
		t.Fatalf("expected path traversal group to be rejected, got %q", got)
	}
	if got := ValidateGroupName("@webservers"); got != "" {
		t.Fatalf("expected @-prefixed group to be rejected, got %q", got)
	}
}

func TestMatchesWatch(t *testing.T) {
	changes := map[string]string{
		"/etc/nginx/conf.d/app.conf": "updated",
		"/etc/special,name.conf":     "updated",
	}

	// Multiple files in step.Watch (second file matches)
	stepMulti := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/app.conf"},
	}
	if !MatchesWatch(stepMulti, changes) {
		t.Fatal("expected multi-file Watch to match changed second file")
	}

	// Filename containing a comma preserved via step.Watch
	stepComma := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/special,name.conf"},
	}
	if !MatchesWatch(stepComma, changes) {
		t.Fatal("expected Watch with comma in filename to match")
	}

	// Legacy comma-separated Args["watch"]
	stepLegacy := StateStep{
		Function: "service.running",
		Args:     map[string]string{"watch": "/etc/other.conf, /etc/nginx/conf.d/app.conf"},
	}
	if !MatchesWatch(stepLegacy, changes) {
		t.Fatal("expected legacy comma-separated watch arg to match")
	}

	// Unrelated watched files must not match
	stepNone := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/nginx/nginx.conf", "/etc/unrelated.conf"},
	}
	if MatchesWatch(stepNone, changes) {
		t.Fatal("expected no match when none of the watched files changed")
	}
}
