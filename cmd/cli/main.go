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
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"pepper/internal/protocol"
)

var Version = "1.2.0"

const defaultSocketPath = "/run/pepper/pepper.sock"

// printHelp prints CLI usage instructions, targeting syntax, and examples.
func printHelp() {
	fmt.Printf("Pepper CLI v%s - Master Control Utility\n\n", Version)
	fmt.Println("Usage:")
	fmt.Println("  pepper <target> <function> [argument] [--test]")
	fmt.Println("  pepper key <list|accept|reject|finger> [minion_id]")
	fmt.Println("\nTargets:")
	fmt.Println("  '*'             All connected minions")
	fmt.Println("  '<'minion_id'>' Specific minion ID")
	fmt.Println("  '@<group>'      All minions in a Master-defined group")
	fmt.Println("  'G@<key:value>' All minions matching a host grain")
	fmt.Println("\nOptions:")
	fmt.Println("  --test, test=true   Dry-run mode (report changes without modifying target)")
	fmt.Println("  -v, --version       Show version and exit")
	fmt.Println("  -h, --help          Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper key list")
	fmt.Println("  pepper key finger")
	fmt.Println("  pepper key accept backend")
	fmt.Println("  pepper '*' test.ping")
	fmt.Println("  pepper '*' grains.items")
	fmt.Println("  pepper 'G@<key:value>' cmd.run \"uptime\"")
	fmt.Println("  pepper '*' state.apply highstate --test")
	fmt.Println("  pepper '*' state.highstate")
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

// main parses CLI arguments, sends the CommandRequest to pepper-master over the
// Unix control socket, and prints the aggregated minion responses.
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

	var req protocol.CommandRequest
	if os.Args[1] == "key" {
		if len(os.Args) < 3 {
			printHelp()
			os.Exit(1)
		}
		req = protocol.CommandRequest{
			Target:   "master",
			Function: "key." + os.Args[2],
		}
		if len(os.Args) > 3 {
			req.Arg = os.Args[3]
		}
	} else {
		if len(os.Args) < 3 {
			printHelp()
			os.Exit(1)
		}

		var argParts []string
		reqArgs := make(map[string]string)
		literalMode := false

		for _, a := range os.Args[3:] {
			if !literalMode && a == "--" {
				literalMode = true
				continue
			}
			if !literalMode && (a == "--test" || a == "test=true") {
				reqArgs["test"] = "true"
			} else {
				argParts = append(argParts, a)
			}
		}

		req = protocol.CommandRequest{
			Target:   os.Args[1],
			Function: os.Args[2],
			Arg:      strings.Join(argParts, " "),
			Args:     reqArgs,
		}
	}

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

	var results []protocol.CommandResponse
	if err := json.NewDecoder(conn).Decode(&results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to read response from Master: %v\n", err)
		os.Exit(1)
	}

	hadError := false
	for _, res := range results {
		fmt.Printf("%s:\n", res.MinionID)
		if res.Output != "" {
			for _, line := range strings.Split(res.Output, "\n") {
				fmt.Printf("  %s\n", line)
			}
		}
		if len(res.Changes) > 0 {
			fmt.Println("  Changes:")
			for k, v := range res.Changes {
				fmt.Printf("    %s: %s\n", k, v)
			}
		}
		if res.Error != "" {
			fmt.Printf("  [ERROR] %s\n", res.Error)
			hadError = true
		}
	}

	if hadError {
		os.Exit(1)
	}
}
