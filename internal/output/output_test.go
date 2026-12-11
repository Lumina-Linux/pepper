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

package output

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"pepper/internal/protocol"
)

func TestBuildStateResultConciseAndFailureTrim(t *testing.T) {
	// Verbose successful cmd.run output should be summarized concisely
	step := protocol.StateStep{
		ID:       "run_script",
		Function: "cmd.run",
		Args:     map[string]string{"name": "ls -la"},
	}
	resp := protocol.CommandResponse{
		MinionID: "web-01",
		Output:   "line1\nline2\nline3\nline4\n",
	}
	sr := BuildStateResult(step, resp, false, 45*time.Millisecond)
	if !sr.Result || sr.DurationMs != 45 || !strings.Contains(sr.Comment, "4 lines of output") {
		t.Fatalf("unexpected concise state result: %+v", sr)
	}
	if sr.Detail != "" {
		t.Fatalf("expected no Detail on success, got %q", sr.Detail)
	}

	// Failed step with many lines should keep only the last 8 lines in Detail
	var many []string
	for i := 1; i <= 15; i++ {
		many = append(many, "apt line")
	}
	failResp := protocol.CommandResponse{
		MinionID: "web-01",
		Output:   strings.Join(many, "\n"),
		Error:    "exit status 100",
	}
	failSR := BuildStateResult(step, failResp, false, 1200*time.Millisecond)
	if failSR.Result || failSR.Comment != "exit status 100" {
		t.Fatalf("unexpected failure result: %+v", failSR)
	}
	if !strings.Contains(failSR.Detail, "7 earlier lines omitted") {
		t.Fatalf("expected trimmed detail tail, got:\n%s", failSR.Detail)
	}
}

func TestRenderStateRunPlainAndColored(t *testing.T) {
	states := []protocol.StateResult{
		{
			ID:         "install_nginx",
			Function:   "pkg.installed",
			Result:     true,
			Changed:    false,
			Comment:    "Packages [nginx] are already installed. No changes.",
			DurationMs: 18,
		},
		{
			ID:         "deploy_conf",
			Function:   "file.managed",
			Result:     true,
			Changed:    true,
			Comment:    "File '/etc/nginx/app.conf' managed successfully.",
			Changes:    map[string]string{"/etc/nginx/app.conf": "updated"},
			DurationMs: 6,
		},
		{
			ID:         "start_svc",
			Function:   "service.running",
			Result:     false,
			Comment:    "Failed to start service nginx",
			Detail:     "Job for nginx.service failed",
			DurationMs: 120,
		},
	}

	// Plain (no ANSI codes)
	var plainBuf bytes.Buffer
	plainRenderer := NewRenderer(false)
	hadErr := plainRenderer.RenderStateRun(&plainBuf, "web-01", states, "Failed to start service nginx")
	if !hadErr {
		t.Fatal("expected hadErr=true when a state failed")
	}
	plainOut := plainBuf.String()
	if strings.Contains(plainOut, "\033[") {
		t.Fatalf("plain output must not contain ANSI escapes:\n%s", plainOut)
	}
	for _, want := range []string{
		"web-01:",
		"install_nginx",
		"deploy_conf",
		"start_svc",
		"Summary for web-01",
		"Succeeded: 2 (changed=1)",
		"Failed:    1",
		"Total states run: 3",
		"Total run time:   144ms",
	} {
		if !strings.Contains(plainOut, want) {
			t.Fatalf("plain output missing %q:\n%s", want, plainOut)
		}
	}

	// Colored (contains ANSI escape codes)
	var colorBuf bytes.Buffer
	colorRenderer := NewRenderer(true)
	colorRenderer.RenderStateRun(&colorBuf, "web-01", states, "")
	colorOut := colorBuf.String()
	if !strings.Contains(colorOut, ansiBoldCyan) || !strings.Contains(colorOut, ansiGreen) || !strings.Contains(colorOut, ansiBoldRed) {
		t.Fatalf("expected ANSI color codes in colored output:\n%q", colorOut)
	}

	// Verify inline diff rendering colorizes + (green), - (red), @@ (cyan)
	var diffBuf bytes.Buffer
	colorRenderer.RenderStateRun(&diffBuf, "web-01", []protocol.StateResult{{
		ID:       "conf",
		Function: "file.managed",
		Result:   true,
		Changed:  true,
		Comment:  "File updated",
		Changes: map[string]string{
			"/etc/app.conf": "updated",
			"diff":          "--- old\n+++ new\n@@ -1,1 +1,1 @@\n-old=1\n+new=2",
		},
	}}, "")
	diffOut := diffBuf.String()
	if !strings.Contains(diffOut, ansiGreen+"+new=2") || !strings.Contains(diffOut, ansiBoldRed+"-old=1") {
		t.Fatalf("expected colorized diff lines, got:\n%q", diffOut)
	}
}

func TestRenderJSON(t *testing.T) {
	var buf bytes.Buffer
	err := RenderJSON(&buf, []protocol.CommandResponse{
		{MinionID: "web-01", Output: "True"},
	})
	if err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"minion_id": "web-01"`) || !strings.Contains(buf.String(), `"output": "True"`) {
		t.Fatalf("unexpected JSON output:\n%s", buf.String())
	}
}
