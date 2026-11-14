package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type MasterConfig struct {
	BindHost string `yaml:"bind_host"`
	BindPort int    `yaml:"bind_port"`
}

type MinionConnection struct {
	Conn     net.Conn
	Hostname string
	Groups   []string
	Grains   map[string]string
}

type MasterServer struct {
	config    MasterConfig
	minions   map[string]*MinionConnection
	mu        sync.Mutex
	statesDir string
}

type AgentHandshake struct {
	Hostname string            `json:"hostname"`
	Groups   []string          `json:"groups"`
	Grains   map[string]string `json:"grains"`
}

type Message struct {
	JID     string            `json:"jid"`
	Action  string            `json:"action"`
	State   string            `json:"state"`
	Payload string            `json:"payload"`
	Pillars map[string]string `json:"pillars"`
}

type Response struct {
	JID      string `json:"JID"`
	Hostname string `json:"hostname"`
	Output   string `json:"output"`
	Success  bool   `json:"success"`
}

func main() {
	configPathDefault := "pepper-master.yaml"
	if _, err := os.Stat("/etc/pepper/pepper-master.yaml"); err == nil {
		configPathDefault = "/etc/pepper/pepper-master.yaml"
	}

	configFlag := flag.String("config", configPathDefault, "Ruta al archivo de configuración YAML del Master")
	flag.Parse()

	cfg := MasterConfig{
		BindHost: "0.0.0.0",
		BindPort: 9090,
	}

	if fileData, err := os.ReadFile(*configFlag); err == nil {
		yaml.Unmarshal(fileData, &cfg)
	}

	server := &MasterServer{
		config:    cfg,
		minions:   make(map[string]*MinionConnection),
		statesDir: "srv/states",
	}

	addr := fmt.Sprintf("%s:%d", cfg.BindHost, cfg.BindPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("[!] Error al iniciar el Master en %s: %v\n", addr, err)
		return
	}
	defer listener.Close()

	fmt.Printf("[*] Master de Pepper rugiendo en %s\n", addr)

	// Iniciar la CLI en una goroutine independiente
	go server.startCLI()

	// Aceptar conexiones entrantes de los minions
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go server.handleMinion(conn)
	}
}

func (m *MasterServer) handleMinion(conn net.Conn) {
	defer conn.Close()

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}

	var hs AgentHandshake
	if err := json.Unmarshal(scanner.Bytes(), &hs); err != nil {
		fmt.Printf("[!] Handshake inválido: %v\n", err)
		return
	}

	hostname := hs.Hostname
	if hostname == "" {
		hostname = "unknown"
	}

	m.mu.Lock()
	m.minions[hostname] = &MinionConnection{
		Conn:     conn,
		Hostname: hostname,
		Groups:   hs.Groups,
		Grains:   hs.Grains,
	}
	m.mu.Unlock()

	fmt.Printf("\n[+] Minion conectado: [%s] (Grupos: %v)\n> ", hostname, hs.Groups)

	// Mantener la conexión abierta escuchando respuestas o latidos
	for scanner.Scan() {
		// Las respuestas asíncronas de los minions se pueden procesar aquí si es necesario
	}

	m.mu.Lock()
	delete(m.minions, hostname)
	m.mu.Unlock()
	fmt.Printf("\n[-] Minion desconectado: [%s]\n> ", hostname)
}

func (m *MasterServer) startCLI() {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Print("> ")
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			fmt.Print("> ")
			continue
		}

		parts := strings.Fields(line)
		cmd := parts[0]

		switch cmd {
		case "list":
			m.mu.Lock()
			fmt.Println("Minions conectados:")
			for h, mc := range m.minions {
				fmt.Printf("  - %s (Grupos: %v)\n", h, mc.Groups)
			}
			m.mu.Unlock()

		case "get-grains":
			if len(parts) < 2 {
				fmt.Println("Uso: get-grains <minion_id | *>")
				fmt.Print("> ")
				continue
			}
			target := parts[1]
			m.mu.Lock()
			targets := m.resolveTargets(target)
			for _, t := range targets {
				if mc, ok := m.minions[t]; ok {
					fmt.Printf("\n--- GRAINS DE [%s] ---\n", t)
					for k, v := range mc.Grains {
						fmt.Printf("  %s: %s\n", k, v)
					}
					fmt.Println("------------------------")
				} else {
					fmt.Printf("[!] Minion no encontrado: %s\n", t)
				}
			}
			m.mu.Unlock()

		case "apply":
			if len(parts) < 2 {
				fmt.Println("Uso: apply <estado> <target>")
				fmt.Print("> ")
				continue
			}
			stateName := parts[1]
			target := "*"
			if len(parts) >= 3 {
				target = parts[2]
			}

			m.dispatchState(stateName, target)

		case "exit", "quit":
			fmt.Println("Saliendo del Master...")
			os.Exit(0)

		default:
			fmt.Printf("Comando desconocido: %s\n", cmd)
		}
		fmt.Print("> ")
	}
}

func (m *MasterServer) resolveTargets(targetExpr string) []string {
	var matched []string
	for h, mc := range m.minions {
		if targetExpr == "*" {
			matched = append(matched, h)
		} else if h == targetExpr {
			matched = append(matched, h)
		} else {
			for _, g := range mc.Groups {
				if g == targetExpr {
					matched = append(matched, h)
					break
				}
			}
		}
	}
	return matched
}

func (m *MasterServer) dispatchState(stateName string, targetExpr string) {
	statePath := filepath.Join(m.statesDir, stateName+".pps")
	payloadBytes, err := os.ReadFile(statePath)
	if err != nil {
		fmt.Printf("[!] No se pudo leer el estado [%s] en %s: %v\n", stateName, statePath, err)
		return
	}

	m.mu.Lock()
	targets := m.resolveTargets(targetExpr)
	if len(targets) == 0 {
		fmt.Println("[!] No hay minions que coincidan con el objetivo.")
		m.mu.Unlock()
		return
	}

	jid := fmt.Sprintf("jid-%d", time.Now().UnixNano())
	msg := Message{
		JID:     jid,
		Action:  "apply",
		State:   stateName,
		Payload: string(payloadBytes),
		Pillars: map[string]string{
			"env":     "production",
			"workers": "4",
		},
	}

	msgBytes, _ := json.Marshal(msg)
	msgBytes = append(msgBytes, '\n')

	fmt.Printf("\n--- REPORTE DE EJECUCIÓN [%s] ---\n", jid)
	for _, t := range targets {
		mc := m.minions[t]
		_, err := mc.Conn.Write(msgBytes)
		if err != nil {
			fmt.Printf(" [FALLO] %s -> Error al enviar comando\n", t)
			continue
		}

		// Leer la respuesta del minion con timeout implícito en el escáner o lectura
		connReader := bufio.NewReader(mc.Conn)
		respLine, err := connReader.ReadBytes('\n')
		if err != nil {
			fmt.Printf(" [FALLO] %s -> Sin respuesta del minion\n", t)
			continue
		}

		var resp Response
		if err := json.Unmarshal(respLine, &resp); err != nil {
			fmt.Printf(" [FALLO] %s -> Respuesta corrupta\n", t)
			continue
		}

		if resp.Success {
			fmt.Printf(" [OK] %s -> Éxito\n%s\n", resp.Hostname, resp.Output)
		} else {
			fmt.Printf(" [FALLO] %s -> Falló\n%s\n", resp.Hostname, resp.Output)
		}
	}
	fmt.Println("----------------------------------------")
	m.mu.Unlock()
}
