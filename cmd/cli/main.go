package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

var Version = "1.1.0"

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
	fmt.Println("Usage:")
	fmt.Println("  pepper <target> <function> [argument]")
	fmt.Println("  pepper key <list|accept|reject> [minion_id]")
	fmt.Println("\nTargets:")
	fmt.Println("  '*'          All connected minions")
	fmt.Println("  'infra'      Specific minion ID")
	fmt.Println("  '@homelab'   All minions in a group")
	fmt.Println("\nOptions:")
	fmt.Println("  -v, --version    Show version and exit")
	fmt.Println("  -h, --help       Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper key list")
	fmt.Println("  pepper key accept backend")
	fmt.Println("  pepper '*' test.ping")
	fmt.Println("  pepper '*' test.version")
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

	var req CommandRequest
	if os.Args[1] == "key" {
		if len(os.Args) < 3 {
			printHelp()
			os.Exit(1)
		}
		req = CommandRequest{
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

		for _, a := range os.Args[3:] {
			if a == "--test" || a == "test=true" {
				reqArgs["test"] = "true"
			} else {
				argParts = append(argParts, a)
			}
		}

		req = CommandRequest{
			Target:   os.Args[1],
			Function: os.Args[2],
			Arg:      strings.Join(argParts, " "),
			Args:     reqArgs,
		}
	}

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
