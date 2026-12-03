package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

var Version = "1.0.0"

const socketPath = "/tmp/pepper.sock"

type CommandRequest struct {
	Target   string            `json:"target"`
	Function string            `json:"function"`
	Arg      string            `json:"arg,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
}

type CommandResponse struct {
	MinionID string            `json:"minion_id"`
	Output   string            `json:"output,omitempty"`
	Changes  map[string]string `json:"changes,omitempty"`
	Error    string            `json:"error,omitempty"`
}

func printHelp() {
	fmt.Printf("Pepper CLI v%s - Master Control Utility\n\n", Version)
	fmt.Println("Usage: pepper <target> <function> [argument]")
	fmt.Println("\nTargets:")
	fmt.Println("  '*'          All connected minions")
	fmt.Println("  'infra'      Specific minion ID")
	fmt.Println("  '@homelab'   All minions in a group")
	fmt.Println("\nOptions:")
	fmt.Println("  -v, --version    Show version and exit")
	fmt.Println("  -h, --help       Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper '*' test.ping")
	fmt.Println("  pepper '*' test.version")
	fmt.Println("  pepper '@homelab' cmd.run \"uptime\"")
	fmt.Println("  pepper 'infra' state.apply base")
	fmt.Println("  pepper '*' state.apply highstate")
}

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

	if len(os.Args) < 3 {
		printHelp()
		os.Exit(1)
	}

	target := os.Args[1]
	function := os.Args[2]
	arg := ""
	if len(os.Args) > 3 {
		arg = strings.Join(os.Args[3:], " ")
	}

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Could not connect to Pepper Master at %s: %v\n", socketPath, err)
		os.Exit(1)
	}
	defer conn.Close()

	req := CommandRequest{
		Target:   target,
		Function: function,
		Arg:      arg,
	}

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to send command: %v\n", err)
		os.Exit(1)
	}

	var results []CommandResponse
	if err := json.NewDecoder(conn).Decode(&results); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to read response from Master: %v\n", err)
		os.Exit(1)
	}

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
		}
	}
}
