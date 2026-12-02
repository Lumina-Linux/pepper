package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const socketPath = "/tmp/pepper.sock"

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
	if len(os.Args) < 3 {
		fmt.Println("Uso: pepper <target> <funcion> [argumentos]")
		fmt.Println("Ejemplos:")
		fmt.Println("  pepper '*' test.ping")
		fmt.Println("  pepper infra cmd.run 'uname -a'")
		os.Exit(1)
	}

	target := os.Args[1]
	function := os.Args[2]
	arg := ""
	if len(os.Args) > 3 {
		arg = strings.Join(os.Args[3:], " ")
	}

	conn, err := net.DialTimeout("unix", socketPath, 3*time.Second)
	if err != nil {
		fmt.Printf("[!] No se pudo conectar al demonio pepper-master (%s): %v\n", socketPath, err)
		fmt.Println("    ¿Está corriendo el servicio 'pepper-master'?")
		os.Exit(1)
	}
	defer conn.Close()

	req := CommandRequest{
		Target:   target,
		Function: function,
		Arg:      arg,
	}

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		fmt.Printf("[!] Error enviando orden al Master: %v\n", err)
		os.Exit(1)
	}

	var results []CommandResponse
	if err := json.NewDecoder(conn).Decode(&results); err != nil {
		fmt.Printf("[!] Error leyendo respuesta del Master: %v\n", err)
		os.Exit(1)
	}

	for _, res := range results {
		fmt.Printf("\033[1;36m%s:\033[0m\n", res.MinionID)
		if res.Error != "" {
			fmt.Printf("  \033[1;31m[ERROR]\033[0m %s\n", res.Error)
			if res.Output != "" {
				fmt.Printf("  %s\n", strings.ReplaceAll(res.Output, "\n", "\n  "))
			}
		} else {
			fmt.Printf("  \033[1;32m%s\033[0m\n", strings.ReplaceAll(res.Output, "\n", "\n  "))
		}
	}
}
