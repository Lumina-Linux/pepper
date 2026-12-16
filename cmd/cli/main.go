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

// Command pepper is the Master control CLI that sends target commands and key
// management operations to pepper-master over its local Unix domain socket.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"pepper/internal/output"
	"pepper/internal/protocol"
)

var Version = "1.5.0"

const defaultSocketPath = "/run/pepper/pepper.sock"

// printHelp prints CLI usage instructions, targeting syntax, and examples.
func printHelp() {
	fmt.Printf("Pepper CLI v%s - Master Control Utility\n\n", Version)
	fmt.Println("Usage:")
	fmt.Println("  pepper [-C] <target> <function> [argument] [--test] [--queue] [--async] [--batch N|N%] [--out json] [--no-color]")
	fmt.Println("  pepper key <list|accept|reject|finger> [minion_id]")
	fmt.Println("  pepper manage <status|up|down>")
	fmt.Println("  pepper jobs <list|lookup> [limit|jid]")
	fmt.Println("\nTargets:")
	fmt.Println("  '*'                  All connected minions")
	fmt.Println("  '<minion_id|glob>'   Specific minion ID or glob (e.g. 'web-*')")
	fmt.Println("  '@<group>'           All minions in a Master-defined group")
	fmt.Println("  'G@<key:value>'      All minions matching a host grain")
	fmt.Println("  Compound expressions using 'and', 'or', 'not', and '(...)'")
	fmt.Println("\nOptions:")
	fmt.Println("  --test, test=True    Dry-run mode (report changes without modifying target)")
	fmt.Println("  --queue, queue=True  Wait in queue if another state run is already active")
	fmt.Println("  --async              Run asynchronously and return a Job ID (JID) immediately")
	fmt.Println("  -b, --batch <N|N%>   Execute in rolling batches (e.g. --batch 2 or --batch 25%)")
	fmt.Println("  -o, --out <text|json|ndjson> Output format (default: text)")
	fmt.Println("  --no-color           Disable ANSI colors in output")
	fmt.Println("  -v, --version        Show version and exit")
	fmt.Println("  -h, --help           Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper manage status")
	fmt.Println("  pepper jobs list")
	fmt.Println("  pepper jobs lookup <jid>")
	fmt.Println("  pepper key list")
	fmt.Println("  pepper key finger")
	fmt.Println("  pepper key accept web-01")
	fmt.Println("  pepper '*' test.ping --out json")
	fmt.Println("  pepper '*' minion.upgrade --batch 10% --test")
	fmt.Println("  pepper '*' grains.items")
	fmt.Println("  pepper '*' grains.refresh")
	fmt.Println("  pepper 'web-01' pillar.items")
	fmt.Println("  pepper 'web-01' state.show_pps webserver")
	fmt.Println("  pepper '@critical and G@os:debian and not infra' state.apply highstate --batch 2 --test")
	fmt.Println("  pepper '*' state.apply highstate --async")
	fmt.Println("  pepper '*' state.apply highstate queue=True")
}

// resolveSocketPath determines the Master Unix socket path by checking
// PEPPER_SOCKET first, then the given YAML config files, and finally the default path.
func resolveSocketPath(configPaths ...string) string {
	if envSock := strings.TrimSpace(os.Getenv("PEPPER_SOCKET")); envSock != "" {
		return envSock
	}
	for _, path := range configPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var cfg struct {
			SocketPath string `yaml:"socket_path"`
		}
		if err := yaml.Unmarshal(data, &cfg); err == nil && strings.TrimSpace(cfg.SocketPath) != "" {
			return strings.TrimSpace(cfg.SocketPath)
		}
	}
	return defaultSocketPath
}

// parseCommandArgs extracts --test/test=True, --queue/queue=True, --async,
// -b/--batch, -o/--out, and --no-color flags while respecting -- as a literal separator.
func parseCommandArgs(rawArgs []string) (string, map[string]string, bool, string) {
	var argParts []string
	reqArgs := make(map[string]string)
	noColor := false
	outFormat := "text"
	literalMode := false

	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if !literalMode && a == "--" {
			literalMode = true
			continue
		}
		if !literalMode {
			lower := strings.ToLower(a)
			if lower == "--test" || lower == "test=true" {
				reqArgs["test"] = "true"
				continue
			}
			if lower == "--queue" || lower == "queue=true" {
				reqArgs["queue"] = "true"
				continue
			}
			if lower == "--async" || lower == "async=true" {
				reqArgs["async"] = "true"
				continue
			}
			if lower == "--force" || lower == "force=true" {
				reqArgs["force"] = "true"
				continue
			}
			if lower == "--no-color" {
				noColor = true
				continue
			}
			if lower == "-b" || lower == "--batch" {
				if i+1 < len(rawArgs) {
					i++
					reqArgs["batch"] = strings.TrimSpace(rawArgs[i])
				}
				continue
			}
			if strings.HasPrefix(lower, "--batch=") {
				reqArgs["batch"] = strings.TrimSpace(a[len("--batch="):])
				continue
			}
			if strings.HasPrefix(lower, "batch=") {
				reqArgs["batch"] = strings.TrimSpace(a[len("batch="):])
				continue
			}
			if lower == "-o" || lower == "--out" {
				if i+1 < len(rawArgs) {
					i++
					outFormat = strings.ToLower(strings.TrimSpace(rawArgs[i]))
				}
				continue
			}
			if strings.HasPrefix(lower, "--out=") {
				outFormat = strings.ToLower(strings.TrimSpace(a[len("--out="):]))
				continue
			}
		}
		argParts = append(argParts, a)
	}

	return strings.Join(argParts, " "), reqArgs, noColor, outFormat
}

// consumeCLIResponses reads either an NDJSON stream of CommandResponse objects
// (v1.5+ Master) or a legacy JSON array of CommandResponses (v1.4 Master) from r,
// rendering output according to outFormat ("text", "json", or "ndjson") and returning
// true if any minion reported an error.
func consumeCLIResponses(r io.Reader, outFormat string, noColor bool, out io.Writer) (bool, error) {
	br := bufio.NewReader(r)

	// Peek past leading whitespace to detect whether the Master sent a legacy JSON array or NDJSON stream.
	var firstByte byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return false, err
		}
		if !unicode.IsSpace(rune(b)) {
			firstByte = b
			if err := br.UnreadByte(); err != nil {
				return false, err
			}
			break
		}
	}

	renderer := output.NewRenderer(output.ShouldUseColor(noColor))
	hadError := false
	renderedCount := 0
	var collected []protocol.CommandResponse

	emitOne := func(res protocol.CommandResponse) error {
		if res.Error != "" {
			hadError = true
		}
		switch outFormat {
		case "json":
			collected = append(collected, res)
		case "ndjson":
			if err := json.NewEncoder(out).Encode(res); err != nil {
				return err
			}
		default:
			if renderedCount > 0 {
				fmt.Fprintln(out)
			}
			if renderer.RenderCommandResponse(out, res) {
				hadError = true
			}
		}
		renderedCount++
		return nil
	}

	dec := json.NewDecoder(br)
	if firstByte == '[' {
		var legacy []protocol.CommandResponse
		if err := dec.Decode(&legacy); err != nil {
			return false, err
		}
		for _, res := range legacy {
			if err := emitOne(res); err != nil {
				return hadError, err
			}
		}
	} else {
		for {
			var res protocol.CommandResponse
			if err := dec.Decode(&res); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return hadError, err
			}
			if err := emitOne(res); err != nil {
				return hadError, err
			}
		}
	}

	if outFormat == "json" {
		if collected == nil {
			collected = []protocol.CommandResponse{}
		}
		if err := output.RenderJSON(out, collected); err != nil {
			return hadError, err
		}
	}

	return hadError, nil
}

// main parses CLI arguments, sends the CommandRequest to pepper-master over the
// Unix control socket, and prints the streamed minion responses.
func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "-v", "--version":
		fmt.Printf("pepper %s\n", Version)
		return
	case "-h", "--help":
		printHelp()
		return
	}

	args := os.Args[1:]
	// Accept optional SaltStack-style -C flag before compound target expressions.
	if len(args) > 0 && args[0] == "-C" {
		args = args[1:]
		if len(args) == 0 {
			printHelp()
			os.Exit(1)
		}
	}

	var req protocol.CommandRequest
	noColor := false
	outFormat := "text"
	if args[0] == "key" || args[0] == "manage" || args[0] == "jobs" {
		if len(args) < 2 {
			printHelp()
			os.Exit(1)
		}
		argStr, _, nc, fmtOut := parseCommandArgs(args[2:])
		noColor = nc
		outFormat = fmtOut
		req = protocol.CommandRequest{
			Target:   "master",
			Function: args[0] + "." + args[1],
			Arg:      argStr,
		}
	} else {
		if len(args) < 2 {
			printHelp()
			os.Exit(1)
		}

		argStr, reqArgs, nc, fmtOut := parseCommandArgs(args[2:])
		noColor = nc
		outFormat = fmtOut

		req = protocol.CommandRequest{
			Target:   args[0],
			Function: args[1],
			Arg:      argStr,
			Args:     reqArgs,
		}
	}

	req.Stream = true

	socketPath := resolveSocketPath("pepper-master.yaml", "/opt/pepper/pepper-master.yaml")

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Could not connect to Pepper Master at %s: %v\n", socketPath, err)
		os.Exit(1)
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to send command: %v\n", err)
		os.Exit(1)
	}

	hadError, err := consumeCLIResponses(conn, outFormat, noColor, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to read response from Master: %v\n", err)
		os.Exit(1)
	}
	if hadError {
		os.Exit(1)
	}
}
