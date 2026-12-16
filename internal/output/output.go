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

// Package output renders compact, SaltStack-inspired colorized CLI summaries
// for Pepper state runs and remote execution commands.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"pepper/internal/protocol"
)

// RenderJSON encodes v as pretty-printed JSON to w (used for --out json).
func RenderJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

const (
	ansiReset    = "\033[0m"
	ansiDim      = "\033[2m"
	ansiGreen    = "\033[32m"
	ansiYellow   = "\033[33m"
	ansiCyan     = "\033[36m"
	ansiBoldCyan = "\033[1;36m"
	ansiBoldRed  = "\033[1;31m"
)

// ShouldUseColor determines whether ANSI colors should be enabled for stdout.
// Honors --no-color, NO_COLOR (https://no-color.org/), FORCE_COLOR, and TTY detection.
func ShouldUseColor(noColorFlag bool) bool {
	if noColorFlag {
		return false
	}
	if _, exists := os.LookupEnv("NO_COLOR"); exists {
		return false
	}
	if force := strings.TrimSpace(os.Getenv("FORCE_COLOR")); force != "" && force != "0" {
		return true
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// Renderer formats Pepper CLI and pepper-call responses with optional ANSI colors.
type Renderer struct {
	Color bool
}

// NewRenderer creates a Renderer with the requested color setting.
func NewRenderer(color bool) *Renderer {
	return &Renderer{Color: color}
}

// paint wraps text in an ANSI escape code when color output is enabled.
func (r *Renderer) paint(code, text string) string {
	if !r.Color || text == "" {
		return text
	}
	return code + text + ansiReset
}

// BuildStateResult converts a single module response from a state run into a
// concise, structured StateResult (keeping verbose stdout out of normal summaries).
func BuildStateResult(step protocol.StateStep, resp protocol.CommandResponse, testMode bool, elapsed time.Duration) protocol.StateResult {
	targetName := step.Args["name"]
	if targetName == "" {
		targetName = step.Args["pkgs"]
	}
	if targetName == "" {
		targetName = step.Arg
	}
	if targetName == "" {
		targetName = step.Args["command"]
	}

	res := protocol.StateResult{
		ID:         step.ID,
		Function:   step.Function,
		Name:       targetName,
		Result:     resp.Error == "",
		Changed:    len(resp.Changes) > 0,
		Test:       testMode,
		Changes:    resp.Changes,
		DurationMs: elapsed.Milliseconds(),
	}

	if resp.Error != "" {
		res.Comment = strings.TrimSpace(resp.Error)
		res.Detail = trimTailLines(resp.Output, 8)
		return res
	}

	res.Comment = summarizeSuccessOutput(step.Function, resp.Output)
	return res
}

// summarizeSuccessOutput condenses raw module output into a concise single-line
// summary suitable for state run reports.
func summarizeSuccessOutput(fn, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if fn == "cmd.run" {
			return "Command executed successfully"
		}
		return "OK"
	}

	lines := nonEmptyLines(trimmed)
	if len(lines) == 1 && len(lines[0]) <= 120 {
		return lines[0]
	}

	if fn == "cmd.run" {
		return fmt.Sprintf("Command executed successfully (%d lines of output)", len(lines))
	}

	first := lines[0]
	if len(first) > 120 {
		first = first[:117] + "..."
	}
	return first
}

// nonEmptyLines splits s into trimmed non-empty lines across LF and CRLF endings.
func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// trimTailLines returns at most the last maxLines non-empty lines of raw,
// prepending an omission notice when earlier lines were dropped.
func trimTailLines(raw string, maxLines int) string {
	lines := nonEmptyLines(raw)
	if len(lines) == 0 {
		return ""
	}
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	omitted := len(lines) - maxLines
	kept := append([]string{fmt.Sprintf("... (%d earlier lines omitted)", omitted)}, lines[len(lines)-maxLines:]...)
	return strings.Join(kept, "\n")
}

// formatDuration formats milliseconds as compact "Xms" or "X.XXs" text.
func formatDuration(ms int64) string {
	if ms >= 1000 {
		return fmt.Sprintf("%.2fs", float64(ms)/1000.0)
	}
	return fmt.Sprintf("%dms", ms)
}

// RenderCommandResponse renders a single CommandResponse (either a state run or
// a regular execution command) and returns true if the response reported an error.
func (r *Renderer) RenderCommandResponse(w io.Writer, res protocol.CommandResponse) bool {
	if len(res.States) > 0 {
		return r.RenderStateRun(w, res.MinionID, res.States, res.Error)
	}
	return r.RenderStandardResponse(w, res)
}

// RenderCommandResponses renders a list of CommandResponses (both state runs and
// regular execution commands) and returns true if any minion reported an error.
func (r *Renderer) RenderCommandResponses(w io.Writer, results []protocol.CommandResponse) bool {
	hadError := false
	for i, res := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if r.RenderCommandResponse(w, res) {
			hadError = true
		}
	}
	return hadError
}

// RenderStandardResponse renders non-state command output (test.ping, cmd.run, grains.items, key.*).
func (r *Renderer) RenderStandardResponse(w io.Writer, res protocol.CommandResponse) bool {
	fmt.Fprintf(w, "%s\n", r.paint(ansiBoldCyan, res.MinionID+":"))

	if res.Output != "" {
		for _, line := range strings.Split(res.Output, "\n") {
			styled := line
			trimmed := strings.TrimSpace(line)
			switch {
			case trimmed == "True" || strings.HasPrefix(trimmed, "Up ("):
				styled = r.paint(ansiGreen, line)
			case strings.HasPrefix(trimmed, "Down ("):
				styled = r.paint(ansiBoldRed, line)
			case strings.HasPrefix(trimmed, "[TEST]") || strings.HasPrefix(trimmed, "[WARN]"):
				styled = r.paint(ansiYellow, line)
			case strings.HasPrefix(trimmed, "[ERROR]"):
				styled = r.paint(ansiBoldRed, line)
			}
			fmt.Fprintf(w, "  %s\n", styled)
		}
	}

	if len(res.Changes) > 0 {
		fmt.Fprintf(w, "  %s\n", r.paint(ansiCyan, "Changes:"))
		keys := sortedMapKeys(res.Changes)
		for _, k := range keys {
			val := res.Changes[k]
			valColor := ansiCyan
			if strings.HasPrefix(val, "would ") {
				valColor = ansiYellow
			}
			fmt.Fprintf(w, "    %s: %s\n", k, r.paint(valColor, val))
		}
	}

	if res.Error != "" {
		fmt.Fprintf(w, "  %s %s\n", r.paint(ansiBoldRed, "[ERROR]"), r.paint(ansiBoldRed, res.Error))
		return true
	}
	return false
}

// RenderStateRun renders a concise, SaltStack-inspired colorized summary for a state run.
// Returns true if any state step failed or topErr is non-empty.
func (r *Renderer) RenderStateRun(w io.Writer, minionID string, states []protocol.StateResult, topErr string) bool {
	fmt.Fprintf(w, "%s\n", r.paint(ansiBoldCyan, minionID+":"))
	fmt.Fprintf(w, "%s\n", r.paint(ansiDim, "----------"))

	succeeded := 0
	failed := 0
	changed := 0
	testRun := false
	var totalMs int64

	for _, st := range states {
		totalMs += st.DurationMs
		if st.Test {
			testRun = true
		}

		label := st.ID
		if label == "" {
			label = st.Name
		}
		header := st.Function
		if label != "" {
			header = fmt.Sprintf("[%s] %s", label, st.Function)
		}

		var icon, colorCode string
		switch {
		case !st.Result:
			failed++
			icon = "✗"
			colorCode = ansiBoldRed
		case st.Changed && st.Test:
			succeeded++
			changed++
			icon = "~"
			colorCode = ansiYellow
		case st.Changed:
			succeeded++
			changed++
			icon = "●"
			colorCode = ansiCyan
		default:
			succeeded++
			icon = "✓"
			colorCode = ansiGreen
		}

		durText := r.paint(ansiDim, fmt.Sprintf("(%s)", formatDuration(st.DurationMs)))
		comment := st.Comment
		if comment == "" {
			comment = "OK"
		}
		fmt.Fprintf(w, "  %s %s %s\n",
			r.paint(colorCode, icon+" "+header),
			r.paint(colorCode, "— "+comment),
			durText,
		)

		if len(st.Changes) > 0 {
			keys := sortedMapKeys(st.Changes)
			for _, k := range keys {
				v := st.Changes[k]
				if k == "diff" && strings.Contains(v, "\n") {
					fmt.Fprintf(w, "      %s %s\n", r.paint(ansiDim, "↳"), r.paint(ansiDim, "diff:"))
					for _, dline := range strings.Split(v, "\n") {
						fmt.Fprintf(w, "          %s\n", r.colorizeDiffLine(dline))
					}
					continue
				}
				vColor := ansiCyan
				if st.Test || strings.HasPrefix(v, "would ") {
					vColor = ansiYellow
				}
				fmt.Fprintf(w, "      %s %s: %s\n", r.paint(ansiDim, "↳"), k, r.paint(vColor, v))
			}
		}

		if !st.Result && st.Detail != "" {
			for _, line := range strings.Split(st.Detail, "\n") {
				fmt.Fprintf(w, "      %s %s\n", r.paint(ansiDim, "|"), r.paint(ansiBoldRed, line))
			}
		}
	}

	if topErr != "" && failed == 0 {
		failed++
		fmt.Fprintf(w, "  %s %s\n", r.paint(ansiBoldRed, "[ERROR]"), r.paint(ansiBoldRed, topErr))
	}

	summaryTitle := fmt.Sprintf("Summary for %s", minionID)
	if testRun {
		summaryTitle += " " + r.paint(ansiYellow, "(TEST MODE)")
	}

	fmt.Fprintf(w, "\n%s\n", r.paint(ansiBoldCyan, summaryTitle))
	fmt.Fprintf(w, "%s\n", r.paint(ansiDim, "------------"))

	changeLabel := "changed"
	changeColor := ansiCyan
	if testRun {
		changeLabel = "would change"
		changeColor = ansiYellow
	}

	if changed > 0 {
		fmt.Fprintf(w, "%s %s\n",
			r.paint(ansiGreen, fmt.Sprintf("Succeeded: %d", succeeded)),
			r.paint(changeColor, fmt.Sprintf("(%s=%d)", changeLabel, changed)),
		)
	} else {
		fmt.Fprintf(w, "%s\n", r.paint(ansiGreen, fmt.Sprintf("Succeeded: %d", succeeded)))
	}

	failColor := ansiGreen
	if failed > 0 {
		failColor = ansiBoldRed
	}
	fmt.Fprintf(w, "%s\n", r.paint(failColor, fmt.Sprintf("Failed:    %d", failed)))
	fmt.Fprintf(w, "%s\n", r.paint(ansiDim, "------------"))
	fmt.Fprintf(w, "Total states run: %d\n", len(states))
	fmt.Fprintf(w, "Total run time:   %s\n", formatDuration(totalMs))

	return failed > 0 || topErr != ""
}

// colorizeDiffLine applies standard unified-diff ANSI colors to a single line.
func (r *Renderer) colorizeDiffLine(line string) string {
	switch {
	case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---"):
		return r.paint(ansiDim, line)
	case strings.HasPrefix(line, "@@"):
		return r.paint(ansiCyan, line)
	case strings.HasPrefix(line, "+"):
		return r.paint(ansiGreen, line)
	case strings.HasPrefix(line, "-"):
		return r.paint(ansiBoldRed, line)
	default:
		return r.paint(ansiDim, line)
	}
}

// sortedMapKeys returns the keys of m in deterministic ascending order.
func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
