package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

type CommandRequest struct {
	Target   string `json:"target"`
	Function string `json:"function"`
	Arg      string `json:"arg"`
}

type CommandResponse struct {
	MinionID string `json:"minion_id"`
	Output   string `json:"output"`
	Error    string `json:"error,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Uso: pepper-call <funcion> [argumentos]")
		fmt.Println("Ejemplos:")
		fmt.Println("  pepper-call test.ping")
		fmt.Println("  pepper-call cmd.run 'uname -a'")
		os.Exit(1)
	}

	function := os.Args[1]
	arg := ""
	if len(os.Args) > 2 {
		arg = strings.Join(os.Args[2:], " ")
	}

	req := CommandRequest{
		Target:   "local",
		Function: function,
		Arg:      arg,
	}

	// Reutilizamos exactamente el mismo motor de ejecución del minion
	resp := executeModule("local-execution", req)

	// Imprimir salida limpia y estructurada
	if resp.Error != "" {
		fmt.Printf("\033[1;31m[ERROR]\033[0m %s\n", resp.Error)
		if resp.Output != "" {
			fmt.Println(resp.Output)
		}
		os.Exit(1)
	}

	fmt.Println(resp.Output)
}

// Mismo motor de módulos que usa el minion
func executeModule(minionID string, req CommandRequest) CommandResponse {
	switch req.Function {
	case "test.ping":
		return CommandResponse{
			MinionID: minionID,
			Output:   "True",
		}

	case "cmd.run":
		if req.Arg == "" {
			return CommandResponse{
				MinionID: minionID,
				Error:    "cmd.run requiere un comando como argumento",
			}
		}

		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.Command("powershell", "-Command", req.Arg)
		} else {
			cmd = exec.Command("/bin/sh", "-c", req.Arg)
		}

		out, err := cmd.CombinedOutput()
		if err != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(out)),
				Error:    err.Error(),
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
		}

	default:
		return CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("Módulo o función desconocida: %s", req.Function),
		}
	}
}
