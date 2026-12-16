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

// Package targeting implements SaltStack-style simple and compound target
// matching supporting minion IDs, globs, @group, G@grain:pattern, parentheses,
// and boolean operators (and, or, not).
package targeting

import (
	"fmt"
	"path"
	"strings"

	"pepper/internal/grains"
)

// MinionView provides the attributes evaluated when matching a target expression.
type MinionView struct {
	ID     string
	Groups []string
	Grains map[string]any
}

// Match evaluates a target expression (simple or compound) against a minion.
// Supported terms:
//   - "*"               matches every minion
//   - "@<group>"        matches a Master-authoritative group
//   - "G@<key>:<glob>"  matches a host grain expression
//   - "<id-or-glob>"    matches minion ID (exact or path.Match glob like "web-*")
//
// Supported operators (precedence: parentheses > not > and > or):
//   - "and", "or", "not", "(", ")"
func Match(expr string, m MinionView) (bool, error) {
	tokens, err := tokenize(expr)
	if err != nil {
		return false, err
	}
	if len(tokens) == 0 {
		return false, fmt.Errorf("empty target expression")
	}

	p := &parser{tokens: tokens, minion: m}
	res, err := p.parseOr()
	if err != nil {
		return false, err
	}
	if p.pos < len(p.tokens) {
		return false, fmt.Errorf("unexpected token %q in target expression", p.tokens[p.pos])
	}
	return res, nil
}

// tokenize splits a compound target expression into words, quoted literals,
// and parenthesis tokens.
func tokenize(expr string) ([]string, error) {
	var tokens []string
	var cur strings.Builder

	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}

	inQuote := byte(0)
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}

		switch ch {
		case '\'', '"':
			inQuote = ch
		case ' ', '\t', '\n', '\r':
			flush()
		case '(', ')':
			flush()
			tokens = append(tokens, string(ch))
		default:
			cur.WriteByte(ch)
		}
	}
	if inQuote != 0 {
		return nil, fmt.Errorf("unclosed quote in target expression")
	}
	flush()
	return tokens, nil
}

// parser evaluates tokenized compound targeting expressions (and/or/not/parentheses)
// against a single MinionView using recursive descent.
type parser struct {
	tokens []string
	pos    int
	minion MinionView
}

// peek returns the current token without advancing the parser cursor.
func (p *parser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

// parseOr parses lowest-precedence boolean OR expressions.
func (p *parser) parseOr() (bool, error) {
	left, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
	return left, nil
}

// parseAnd parses boolean AND expressions.
func (p *parser) parseAnd() (bool, error) {
	left, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.pos++
		right, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
	return left, nil
}

// parseUnary parses prefix boolean NOT expressions.
func (p *parser) parseUnary() (bool, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.pos++
		val, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		return !val, nil
	}
	return p.parsePrimary()
}

// parsePrimary parses parenthesized sub-expressions and leaf target terms.
func (p *parser) parsePrimary() (bool, error) {
	tok := p.peek()
	if tok == "" {
		return false, fmt.Errorf("unexpected end of target expression")
	}
	if tok == "(" {
		p.pos++
		val, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.peek() != ")" {
			return false, fmt.Errorf("missing closing ')' in target expression")
		}
		p.pos++
		return val, nil
	}
	if tok == ")" || strings.EqualFold(tok, "and") || strings.EqualFold(tok, "or") {
		return false, fmt.Errorf("unexpected operator %q in target expression", tok)
	}
	p.pos++
	return evalTerm(tok, p.minion), nil
}

// evalTerm matches a single target token (*, @group, G@grain, exact ID, or glob) against m.
func evalTerm(term string, m MinionView) bool {
	if term == "*" {
		return true
	}
	if strings.HasPrefix(term, "@") {
		targetGroup := strings.TrimPrefix(term, "@")
		for _, g := range m.Groups {
			if g == targetGroup {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(term, "G@") {
		return grains.Match(m.Grains, term)
	}
	if term == m.ID {
		return true
	}
	matched, err := path.Match(term, m.ID)
	return err == nil && matched
}
