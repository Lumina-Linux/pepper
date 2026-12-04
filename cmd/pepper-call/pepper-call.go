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

// Command pepper-call executes Pepper modules locally on a minion host, fetching
// rendered state plans from pepper-master over mTLS 1.3 when applying states.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pepper/internal/config"
	"pepper/internal/grains"
	"pepper/internal/modules"
	"pepper/internal/protocol"
)

var Version = "1.2.0"

// printHelp prints usage instructions, supported flags, and example invocations.
func printHelp() {
	fmt.Printf("Pepper Call v%s - Local/On-Demand Minion Execution Utility\n\n", Version)
	fmt.Println("Usage: pepper-call <function> [argument] [--test]")
	fmt.Println("\nOptions:")
	fmt.Println("  --test, test=true           Dry-run mode (report changes without modifying system)")
	fmt.Println("  -v, --version               Show version and exit")
	fmt.Println("  -h, --help                  Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper-call test.ping")
	fmt.Println("  pepper-call test.version")
	fmt.Println("  pepper-call grains.items")
	fmt.Println("  pepper-call grains.get os")
	fmt.Println("  pepper-call cmd.run \"uname -a\"")
	fmt.Println("  pepper-call state.apply <state>")
	fmt.Println("  pepper-call state.apply highstate --test")
	fmt.Println("  pepper-call state.highstate")
}

// main parses CLI arguments and executes either a Master-fetched state plan
// (for state.apply / state.highstate) or a single local module function.
func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "-v", "--version":
		fmt.Printf("pepper-call %s\n", Version)
		return
	case "-h", "--help":
		printHelp()
		return
	}

	cfg := config.LoadMinionConfig(config.DefaultMinionConfigPath)
	hostGrains := grains.Collect(cfg.MinionID, Version, cfg.Grains)
	function := os.Args[1]

	var argParts []string
	reqArgs := make(map[string]string)
	literalMode := false
	for _, a := range os.Args[2:] {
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
	arg := strings.Join(argParts, " ")

	if function == "state.apply" || function == "state.highstate" {
		stateArg := arg
		if function == "state.highstate" || stateArg == "" {
			stateArg = "highstate"
		}

		steps, err := fetchPlanFromMaster(cfg, hostGrains, stateArg)
		if err != nil {
			fmt.Printf("%s:\n  [ERROR] %v\n", cfg.MinionID, err)
			os.Exit(1)
		}

		if len(steps) == 0 {
			fmt.Printf("%s:\n  No states matched in top.pps. Nothing to do.\n", cfg.MinionID)
			return
		}

		fmt.Printf("%s:\n", cfg.MinionID)
		combinedChanges := make(map[string]string)

		for _, step := range steps {
			if step.Args == nil {
				step.Args = make(map[string]string)
			}
			if reqArgs["test"] == "true" {
				step.Args["test"] = "true"
			}
			if step.Function == "service.running" && protocol.MatchesWatch(step, combinedChanges) {
				step.Args["reload"] = "true"
			}

			resp := modules.ExecuteWithGrains(cfg.MinionID, "pepper-call", Version, hostGrains, protocol.CommandRequest{
				Target:   cfg.MinionID,
				Function: step.Function,
				Arg:      step.Arg,
				Args:     step.Args,
			})

			if resp.Output != "" {
				for _, line := range strings.Split(resp.Output, "\n") {
					fmt.Printf("  %s\n", line)
				}
			}
			for k, v := range resp.Changes {
				combinedChanges[k] = v
			}
			if resp.Error != "" {
				fmt.Printf("  [ERROR] %s\n", resp.Error)
				os.Exit(1)
			}
		}

		if len(combinedChanges) > 0 {
			fmt.Println("  Changes:")
			for k, v := range combinedChanges {
				fmt.Printf("    %s: %s\n", k, v)
			}
		}
		return
	}

	resp := modules.ExecuteWithGrains(cfg.MinionID, "pepper-call", Version, hostGrains, protocol.CommandRequest{
		Target:   cfg.MinionID,
		Function: function,
		Arg:      arg,
		Args:     reqArgs,
	})

	fmt.Printf("%s:\n", cfg.MinionID)
	if resp.Output != "" {
		for _, line := range strings.Split(resp.Output, "\n") {
			fmt.Printf("  %s\n", line)
		}
	}
	if len(resp.Changes) > 0 {
		fmt.Println("  Changes:")
		for k, v := range resp.Changes {
			fmt.Printf("    %s: %s\n", k, v)
		}
	}
	if resp.Error != "" {
		fmt.Printf("  [ERROR] %s\n", resp.Error)
		os.Exit(1)
	}
}

// fetchPlanFromMaster connects to pepper-master over mTLS 1.3, sends a FETCH_PLAN
// request with the host's grains, and returns the rendered state steps to execute.
func fetchPlanFromMaster(cfg config.MinionConfig, hostGrains map[string]any, stateArg string) ([]protocol.StateStep, error) {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "client.crt"),
		filepath.Join(cfg.CertDir, "client.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("error loading client certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("error reading ca.crt: %v", err)
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCertBytes) {
		return nil, fmt.Errorf("failed to parse CA certificate from ca.crt")
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS13,
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config:    tlsConfig,
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	conn, err := dialer.Dial("tcp", masterAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Master at %s: %v", masterAddr, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	grainsB64 := ""
	if grainsJSON, err := json.Marshal(hostGrains); err == nil {
		grainsB64 = base64.StdEncoding.EncodeToString(grainsJSON)
	}

	reqLine := fmt.Sprintf("FETCH_PLAN:%s|%s|%s|%s\n", cfg.MinionID, strings.Join(cfg.Groups, ","), stateArg, grainsB64)
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		return nil, fmt.Errorf("error sending FETCH_PLAN: %v", err)
	}

	reader := bufio.NewReader(conn)
	respLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("error reading plan from Master: %v", err)
	}

	var planResp protocol.PlanFetchResponse
	if err := json.Unmarshal([]byte(respLine), &planResp); err != nil {
		return nil, fmt.Errorf("invalid plan response from Master: %v", err)
	}
	if planResp.Error != "" {
		return nil, fmt.Errorf("%s", planResp.Error)
	}

	return planResp.Steps, nil
}
