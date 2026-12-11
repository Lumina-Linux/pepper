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
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"pepper/internal/config"
	"pepper/internal/grains"
	"pepper/internal/modules"
	"pepper/internal/output"
	"pepper/internal/protocol"
	"pepper/internal/statelock"
)

var Version = "1.4.0"

// printHelp prints usage instructions, supported flags, and example invocations.
func printHelp() {
	fmt.Printf("Pepper Call v%s - Local/On-Demand Minion Execution Utility\n\n", Version)
	fmt.Println("Usage: pepper-call <function> [argument] [--test] [--queue] [--out json] [--no-color]")
	fmt.Println("\nOptions:")
	fmt.Println("  --test, test=True           Dry-run mode (report changes without modifying system)")
	fmt.Println("  --queue, queue=True         Wait in queue if another state run is already active")
	fmt.Println("  -o, --out <text|json>       Output format (default: text)")
	fmt.Println("  --no-color                  Disable ANSI colors in output")
	fmt.Println("  -v, --version               Show version and exit")
	fmt.Println("  -h, --help                  Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper-call test.ping")
	fmt.Println("  pepper-call test.version")
	fmt.Println("  pepper-call grains.items")
	fmt.Println("  pepper-call grains.get os")
	fmt.Println("  pepper-call cmd.run \"uname -a\"")
	fmt.Println("  pepper-call state.apply <state>")
	fmt.Println("  pepper-call state.show_pps <state>")
	fmt.Println("  pepper-call state.apply highstate --test")
	fmt.Println("  pepper-call state.apply highstate queue=True")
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
	noColor := false
	outFormat := "text"
	literalMode := false
	for i := 2; i < len(os.Args); i++ {
		a := os.Args[i]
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
			if lower == "--no-color" {
				noColor = true
				continue
			}
			if lower == "-o" || lower == "--out" {
				if i+1 < len(os.Args) {
					i++
					outFormat = strings.ToLower(strings.TrimSpace(os.Args[i]))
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
	arg := strings.Join(argParts, " ")
	renderer := output.NewRenderer(output.ShouldUseColor(noColor))

	renderSingle := func(resp protocol.CommandResponse) {
		if outFormat == "json" {
			_ = output.RenderJSON(os.Stdout, resp)
			if resp.Error != "" {
				os.Exit(1)
			}
			return
		}
		if len(resp.States) > 0 {
			if renderer.RenderStateRun(os.Stdout, resp.MinionID, resp.States, resp.Error) {
				os.Exit(1)
			}
			return
		}
		if renderer.RenderStandardResponse(os.Stdout, resp) {
			os.Exit(1)
		}
	}

	if function == "state.show_pps" {
		stateArg := arg
		if stateArg == "" {
			stateArg = "highstate"
		}
		steps, err := fetchPlanFromMaster(cfg, hostGrains, stateArg)
		if err != nil {
			renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
				MinionID: cfg.MinionID,
				Error:    err.Error(),
			})
			os.Exit(1)
		}
		if len(steps) == 0 {
			renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
				MinionID: cfg.MinionID,
				Output:   "No states matched in top.pps. Nothing to do.",
			})
			return
		}
		b, _ := yaml.Marshal(steps)
		renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
			MinionID: cfg.MinionID,
			Output:   strings.TrimSpace(string(b)),
		})
		return
	}

	if function == "grains.refresh" || function == "saltutil.refresh_grains" {
		renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
			MinionID: cfg.MinionID,
			Output:   "Grains refreshed locally.",
		})
		return
	}

	if function == "state.apply" || function == "state.highstate" {
		queueMode := reqArgs["queue"] == "true"
		testMode := reqArgs["test"] == "true"
		lockPath := statelock.ResolvePath(cfg.StateLockPath)

		stateLock, err := statelock.Acquire(lockPath, false)
		if err != nil {
			if errors.Is(err, statelock.ErrStateLocked) && queueMode {
				fmt.Fprintf(os.Stderr, "[*] Another state run is active on %s; waiting in queue...\n", cfg.MinionID)
				stateLock, err = statelock.Acquire(lockPath, true)
			}
			if err != nil {
				renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
					MinionID: cfg.MinionID,
					Error:    err.Error(),
				})
				os.Exit(1)
			}
		}
		defer stateLock.Release()

		stateArg := arg
		if function == "state.highstate" || stateArg == "" {
			stateArg = "highstate"
		}

		steps, err := fetchPlanFromMaster(cfg, hostGrains, stateArg)
		if err != nil {
			renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
				MinionID: cfg.MinionID,
				Error:    err.Error(),
			})
			os.Exit(1)
		}

		if len(steps) == 0 {
			renderer.RenderStandardResponse(os.Stdout, protocol.CommandResponse{
				MinionID: cfg.MinionID,
				Output:   "No states matched in top.pps. Nothing to do.",
			})
			return
		}

		combinedChanges := make(map[string]string)
		failedRefs := make(map[string]bool)
		var stateResults []protocol.StateResult
		var stepErr string

		for _, step := range steps {
			if failedReq := protocol.FailedRequirement(step, failedRefs); failedReq != "" {
				skipMsg := fmt.Sprintf("Prerequisite '%s' failed — skipped", failedReq)
				stateResults = append(stateResults, protocol.StateResult{
					ID:       step.ID,
					Function: step.Function,
					Name:     protocol.StepTargetName(step),
					Result:   false,
					Test:     testMode,
					Comment:  skipMsg,
				})
				if step.ID != "" {
					failedRefs[step.ID] = true
				}
				if tgt := protocol.StepTargetName(step); tgt != "" {
					failedRefs[tgt] = true
				}
				if stepErr == "" {
					stepErr = skipMsg
				}
				continue
			}

			if !protocol.ShouldRunOnChanges(step, combinedChanges) {
				stateResults = append(stateResults, protocol.StateResult{
					ID:       step.ID,
					Function: step.Function,
					Name:     protocol.StepTargetName(step),
					Result:   true,
					Changed:  false,
					Test:     testMode,
					Comment:  "No watched prerequisites changed. Skipping.",
				})
				continue
			}

			if step.Args == nil {
				step.Args = make(map[string]string)
			}
			if testMode {
				step.Args["test"] = "true"
			}
			if step.Function == "service.running" && protocol.MatchesWatch(step, combinedChanges) {
				step.Args["reload"] = "true"
			}

			stepStart := time.Now()
			resp := modules.ExecuteWithGrains(cfg.MinionID, "pepper-call", Version, hostGrains, protocol.CommandRequest{
				Target:   cfg.MinionID,
				Function: step.Function,
				Arg:      step.Arg,
				Args:     step.Args,
			})
			elapsed := time.Since(stepStart)

			stateResults = append(stateResults, output.BuildStateResult(step, resp, testMode, elapsed))
			if len(resp.Changes) > 0 {
				for k, v := range resp.Changes {
					if k != "diff" {
						combinedChanges[k] = v
					}
				}
				if step.ID != "" {
					combinedChanges[step.ID] = "changed"
				}
			}
			if resp.Error != "" {
				if stepErr == "" {
					stepErr = resp.Error
				}
				if step.ID != "" {
					failedRefs[step.ID] = true
				}
				if tgt := protocol.StepTargetName(step); tgt != "" {
					failedRefs[tgt] = true
				}
			}
		}

		renderSingle(protocol.CommandResponse{
			MinionID: cfg.MinionID,
			Changes:  combinedChanges,
			States:   stateResults,
			Error:    stepErr,
		})
		return
	}

	resp := modules.ExecuteWithGrains(cfg.MinionID, "pepper-call", Version, hostGrains, protocol.CommandRequest{
		Target:   cfg.MinionID,
		Function: function,
		Arg:      arg,
		Args:     reqArgs,
	})

	renderSingle(resp)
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
