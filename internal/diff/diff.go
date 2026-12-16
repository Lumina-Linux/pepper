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

// Package diff implements a lightweight, dependency-free unified diff generator
// for Pepper's file.managed module.
package diff

import (
	"fmt"
	"strings"
)

const (
	defaultContextLines = 3
	maxDiffLines        = 2000 // Guard against O(N*M) memory blowup on huge files
	maxOutputLines      = 80   // Keep terminal output readable
)

// opKind identifies whether a diff line was unchanged, deleted, or inserted.
type opKind byte

const (
	opEqual  opKind = ' '
	opDelete opKind = '-'
	opInsert opKind = '+'
)

// editOp represents a single line-level diff operation produced by LCS backtracking.
type editOp struct {
	kind opKind
	line string
}

// Unified generates a standard unified diff between oldText and newText.
// Returns an empty string when both texts are identical.
func Unified(oldLabel, newLabel, oldText, newText string) string {
	if oldText == newText {
		return ""
	}

	oldLines := splitLines(oldText)
	newLines := splitLines(newText)

	// Guard against quadratic DP allocation on very large files.
	if len(oldLines) > maxDiffLines || len(newLines) > maxDiffLines {
		return fmt.Sprintf("--- %s (%d lines)\n+++ %s (%d lines)\n@@ file too large for inline diff @@",
			oldLabel, len(oldLines), newLabel, len(newLines))
	}

	ops := computeLCSDiff(oldLines, newLines)
	return formatUnifiedHunks(oldLabel, newLabel, ops, defaultContextLines)
}

// splitLines normalizes line endings and splits s into individual lines,
// dropping the trailing empty element produced by a final newline.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	// Avoid spurious trailing empty line when content ends with '\n'.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// computeLCSDiff computes a line-level edit script between a and b using
// prefix/suffix trimming and longest common subsequence dynamic programming.
func computeLCSDiff(a, b []string) []editOp {
	// Trim common prefix and suffix to keep the DP table tiny in common edits.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	n, m := len(midA), len(midB)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}

	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if midA[i] == midB[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	ops := make([]editOp, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		ops = append(ops, editOp{kind: opEqual, line: a[i]})
	}

	i, j := 0, 0
	for i < n && j < m {
		if midA[i] == midB[j] {
			ops = append(ops, editOp{kind: opEqual, line: midA[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, editOp{kind: opDelete, line: midA[i]})
			i++
		} else {
			ops = append(ops, editOp{kind: opInsert, line: midB[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, editOp{kind: opDelete, line: midA[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, editOp{kind: opInsert, line: midB[j]})
	}

	for k := len(a) - suffix; k < len(a); k++ {
		ops = append(ops, editOp{kind: opEqual, line: a[k]})
	}

	return ops
}

// hunk marks an inclusive range of editOp indices grouped into one unified diff hunk.
type hunk struct {
	startIdx int
	endIdx   int
}

// formatUnifiedHunks groups edits into unified diff hunks with ctx surrounding
// context lines and caps output length to keep terminal summaries readable.
func formatUnifiedHunks(oldLabel, newLabel string, ops []editOp, ctx int) string {
	var hunks []hunk
	for i, op := range ops {
		if op.kind == opEqual {
			continue
		}
		start := i - ctx
		if start < 0 {
			start = 0
		}
		end := i + ctx + 1
		if end > len(ops) {
			end = len(ops)
		}
		if len(hunks) > 0 && start <= hunks[len(hunks)-1].endIdx {
			hunks[len(hunks)-1].endIdx = end
		} else {
			hunks = append(hunks, hunk{startIdx: start, endIdx: end})
		}
	}
	if len(hunks) == 0 {
		return ""
	}

	// Precompute 1-based line numbers before each op index.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	oLine, nLine := 1, 1
	for i, op := range ops {
		oldPos[i] = oLine
		newPos[i] = nLine
		if op.kind != opInsert {
			oLine++
		}
		if op.kind != opDelete {
			nLine++
		}
	}
	oldPos[len(ops)] = oLine
	newPos[len(ops)] = nLine

	var lines []string
	lines = append(lines, fmt.Sprintf("--- %s", oldLabel))
	lines = append(lines, fmt.Sprintf("+++ %s", newLabel))

	for _, h := range hunks {
		oldCount, newCount := 0, 0
		for k := h.startIdx; k < h.endIdx; k++ {
			if ops[k].kind != opInsert {
				oldCount++
			}
			if ops[k].kind != opDelete {
				newCount++
			}
		}
		oldStart := oldPos[h.startIdx]
		if oldCount == 0 {
			oldStart--
		}
		newStart := newPos[h.startIdx]
		if newCount == 0 {
			newStart--
		}
		lines = append(lines, fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount))
		for k := h.startIdx; k < h.endIdx; k++ {
			lines = append(lines, fmt.Sprintf("%c%s", ops[k].kind, ops[k].line))
		}
	}

	if len(lines) > maxOutputLines {
		omitted := len(lines) - maxOutputLines
		lines = append(lines[:maxOutputLines], fmt.Sprintf("... (%d more diff lines omitted)", omitted))
	}

	return strings.Join(lines, "\n")
}
