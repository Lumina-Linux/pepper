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
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pepper/internal/protocol"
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

func TestParseCommandArgs(t *testing.T) {
	arg, opts, noColor, outFmt := parseCommandArgs([]string{"highstate", "queue=True", "test=True"})
	if arg != "highstate" || opts["queue"] != "true" || opts["test"] != "true" || noColor || outFmt != "text" {
		t.Fatalf("unexpected parse: arg=%q opts=%v noColor=%v out=%q", arg, opts, noColor, outFmt)
	}

	arg2, opts2, noColor2, outFmt2 := parseCommandArgs([]string{"--queue", "webserver", "--test", "--async", "--batch", "25%", "--out", "json", "--no-color"})
	if arg2 != "webserver" || opts2["queue"] != "true" || opts2["test"] != "true" || opts2["async"] != "true" || opts2["batch"] != "25%" || !noColor2 || outFmt2 != "json" {
		t.Fatalf("unexpected parse2: arg=%q opts=%v noColor=%v out=%q", arg2, opts2, noColor2, outFmt2)
	}

	arg3, opts3, _, outFmt3 := parseCommandArgs([]string{"-b", "2", "-o", "JSON", "highstate"})
	if arg3 != "highstate" || opts3["batch"] != "2" || outFmt3 != "json" {
		t.Fatalf("unexpected parse3: arg=%q opts=%v out=%q", arg3, opts3, outFmt3)
	}

	argLit, optsLit, noColorLit, outFmtLit := parseCommandArgs([]string{"--", "mycmd", "--queue", "--test", "--async", "--batch", "2", "--out", "json", "--no-color"})
	if argLit != "mycmd --queue --test --async --batch 2 --out json --no-color" || len(optsLit) != 0 || noColorLit || outFmtLit != "text" {
		t.Fatalf("literal args after -- should not be parsed as flags: arg=%q opts=%v noColor=%v out=%q", argLit, optsLit, noColorLit, outFmtLit)
	}
}

func TestConsumeCLIResponsesStreamingAndLegacy(t *testing.T) {
	// 1. NDJSON stream in text mode
	ndjsonInput := "{\"minion_id\":\"web-01\",\"output\":\"True\"}\n{\"minion_id\":\"web-02\",\"error\":\"failed\"}\n"
	var out bytes.Buffer
	hadErr, err := consumeCLIResponses(strings.NewReader(ndjsonInput), "text", true, &out)
	if err != nil {
		t.Fatalf("unexpected NDJSON text error: %v", err)
	}
	if !hadErr {
		t.Fatal("expected hadErr=true when a streamed response contains an error")
	}
	if !strings.Contains(out.String(), "web-01:") || !strings.Contains(out.String(), "web-02:") {
		t.Fatalf("expected both minions rendered, got: %s", out.String())
	}

	// 2. NDJSON stream collected into pretty JSON array (--out json)
	out.Reset()
	hadErr, err = consumeCLIResponses(strings.NewReader(ndjsonInput), "json", true, &out)
	if err != nil || !hadErr {
		t.Fatalf("unexpected JSON mode result: hadErr=%v err=%v", hadErr, err)
	}
	var parsed []protocol.CommandResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || len(parsed) != 2 {
		t.Fatalf("expected valid 2-element JSON array, got err=%v raw=%s", err, out.String())
	}

	// 3. NDJSON stream passthrough (--out ndjson)
	out.Reset()
	hadErr, err = consumeCLIResponses(strings.NewReader("{\"minion_id\":\"web-01\",\"output\":\"True\"}\n"), "ndjson", true, &out)
	if err != nil || hadErr {
		t.Fatalf("unexpected ndjson mode result: hadErr=%v err=%v", hadErr, err)
	}
	if !strings.Contains(out.String(), `"minion_id":"web-01"`) {
		t.Fatalf("unexpected ndjson output: %s", out.String())
	}

	// 4. Legacy v1.4 JSON array backward compatibility
	legacyInput := `[{"minion_id":"legacy-01","output":"True"}]`
	out.Reset()
	hadErr, err = consumeCLIResponses(strings.NewReader(legacyInput), "text", true, &out)
	if err != nil || hadErr || !strings.Contains(out.String(), "legacy-01:") {
		t.Fatalf("legacy array compatibility failed: hadErr=%v err=%v out=%s", hadErr, err, out.String())
	}
}
