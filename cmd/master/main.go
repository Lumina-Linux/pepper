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
)

type Message struct {
	JID     string            `json:"jid"`
	Action  string            `json:"action"`
	State   string            `json:"state"`
	Payload string            `json:"payload"`
	Pillars map[string]string `json:"pillars"`
}

type Response struct {
	JID      string `json:"jid"`
	Hostname string `json:"hostname"`
	Output   string `json:"output"`
	Success  bool   `json:"success"`
}

type AgentHandshake struct {
	Hostname string            `json:"hostname"`
	Groups   []string          `json:"groups"`
	Grains   map[string]string `json:"grains"`
}

type MasterConfig struct {
	Host      string
	Port      int
	StatesDir string
}

type Master struct {
	config    MasterConfig
	agents    map[string]net.Conn
	grains    map[string]map[string]string
	groups    map[string][]string
	pillars   map[string]map[string]string
	respChans map[string]map[string]chan Response
	mu        sync.Mutex
}

func NewMaster(cfg MasterConfig) *Master {
	m := &Master{
		config:    cfg,
		agents:    make(map[string]net.Conn),
		grains:    make(map[string]map[string]string),
		groups:    make(map[string][]string),
		pillars:   make(map[string]map[string]string),
		respChans: make(map[string]map[string]chan Response),
	}

	// Pillars de prueba para los nodos
	m.pillars["macos-nodes"] = map[string]string{
		"web_root": "/tmp/pepper-webroot",
		"env":      "production-local",
		"port":     "8080",
	}

	return m
}

func (m *Master) Start() error {
	address := fmt.Sprintf("%s:%d", m.config.Host, m.config.Port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()

	fmt.Printf("[*] Pepper Master (.pps Engine) escuchando en %s\n", address)
	fmt.Printf("[*] Directorio raíz de estados (.pps): %s\n", m.config.StatesDir)

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				continue
			}
			go m.handleAgent(conn)
		}
	}()

	m.cliLoop()
	return nil
}

func (m *Master) handleAgent(conn net.Conn) {
	defer conn.Close()

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}

	var hs AgentHandshake
	if err := json.Unmarshal(scanner.Bytes(), &hs); err != nil {
		return
	}

	hostname := hs.Hostname
	m.mu.Lock()
	m.agents[hostname] = conn
	m.grains[hostname] = hs.Grains
	for _, g := range hs.Groups {
		m.groups[g] = append(m.groups[g], hostname)
	}
	m.mu.Unlock()

	fmt.Printf("\n[+] Minion conectado: %s\n> ", hostname)

	for scanner.Scan() {
		var resp Response
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			continue
		}

		m.mu.Lock()
		if targetsMap, ok := m.respChans[resp.JID]; ok {
			if ch, exists := targetsMap[hostname]; exists {
				ch <- resp
			}
		}
		m.mu.Unlock()
	}

	m.mu.Lock()
	delete(m.agents, hostname)
	delete(m.grains, hostname)
	for g, members := range m.groups {
		newMembers := []string{}
		for _, member := range members {
			if member != hostname {
				newMembers = append(newMembers, member)
			}
		}
		m.groups[g] = newMembers
	}
	m.mu.Unlock()
	fmt.Printf("\n[-] Minion desconectado: %s\n> ", hostname)
}

func uniqueStrings(input []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, val := range input {
		if !seen[val] {
			seen[val] = true
			result = append(result, val)
		}
	}
	return result
}

func (m *Master) getPillarsForTarget(hostname string) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()

	result := make(map[string]string)
	for group, members := range m.groups {
		for _, member := range members {
			if member == hostname {
				if pMap, ok := m.pillars[group]; ok {
					for k, v := range pMap {
						result[k] = v
					}
				}
			}
		}
	}
	if pMap, ok := m.pillars[hostname]; ok {
		for k, v := range pMap {
			result[k] = v
		}
	}
	return result
}

func (m *Master) resolveTargets(targetExpr string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	var matched []string
	if targetExpr == "*" {
		for h := range m.agents {
			matched = append(matched, h)
		}
		return uniqueStrings(matched)
	}
	if members, ok := m.groups[targetExpr]; ok {
		return uniqueStrings(members)
	}
	if strings.Contains(targetExpr, "=") {
		parts := strings.SplitN(targetExpr, "=", 2)
		key, val := parts[0], parts[1]
		for h, gMap := range m.grains {
			if gVal, exists := gMap[key]; exists && gVal == val {
				matched = append(matched, h)
			}
		}
		return uniqueStrings(matched)
	}
	if _, ok := m.agents[targetExpr]; ok {
		return []string{targetExpr}
	}
	return nil
}

// loadAndInterpolatePPS carga el manifiesto usando explícitamente el directorio configurado
func (m *Master) loadAndInterpolatePPS(stateName string, pillars map[string]string) (string, error) {
	filePath := filepath.Join(m.config.StatesDir, stateName+".pps")
	contentBytes, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("no se encontró el manifiesto en '%s': %v", filePath, err)
	}

	content := string(contentBytes)
	for k, v := range pillars {
		placeholder := fmt.Sprintf("{{ pillar['%s'] }}", k)
		content = strings.ReplaceAll(content, placeholder, v)
	}

	return content, nil
}

func (m *Master) cliLoop() {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("Pepper .pps Master CLI activo. Comandos: ping <target>, apply <estado> <target>")
	fmt.Print("> ")

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}

		line = strings.TrimSpace(line)
		if line == "" {
			fmt.Print("> ")
			continue
		}

		parts := strings.Fields(line)
		cmd := parts[0]

		var action, state, targetExpr string

		switch cmd {
		case "ping":
			if len(parts) < 2 {
				fmt.Println("[!] Sintaxis: ping <target>")
				fmt.Print("> ")
				continue
			}
			action = "ping"
			targetExpr = parts[1]

		case "apply":
			if len(parts) < 3 {
				fmt.Println("[!] Sintaxis: apply <estado> <target>")
				fmt.Print("> ")
				continue
			}
			action = "apply"
			state = parts[1]
			targetExpr = parts[2]

		default:
			fmt.Printf("[!] Comando desconocido '%s'\n> ", cmd)
			continue
		}

		targets := m.resolveTargets(targetExpr)
		if len(targets) == 0 {
			fmt.Printf("[!] Ningún minion coincide con el selector '%s'\n> ", targetExpr)
			continue
		}

		jid := fmt.Sprintf("jid-%d", time.Now().UnixNano())

		m.mu.Lock()
		m.respChans[jid] = make(map[string]chan Response)
		for _, t := range targets {
			m.respChans[jid][t] = make(chan Response, 1)
		}
		m.mu.Unlock()

		var wg sync.WaitGroup
		var muSync sync.Mutex
		results := make(map[string]Response)

		fmt.Printf("[*] Ejecutando Job [%s] (.pps) en %d nodo(s)...\n", jid, len(targets))

		for _, target := range targets {
			wg.Add(1)
			go func(t string) {
				defer wg.Done()

				m.mu.Lock()
				conn := m.agents[t]
				m.mu.Unlock()

				if conn == nil {
					return
				}

				nodePillars := m.getPillarsForTarget(t)

				var payload string
				if action == "apply" {
					pContent, err := m.loadAndInterpolatePPS(state, nodePillars)
					if err != nil {
						muSync.Lock()
						results[t] = Response{JID: jid, Hostname: t, Output: err.Error(), Success: false}
						muSync.Unlock()
						return
					}
					payload = pContent
				}

				msg := Message{
					JID:     jid,
					Action:  action,
					State:   state,
					Payload: payload,
					Pillars: nodePillars,
				}

				data, _ := json.Marshal(msg)
				data = append(data, '\n')

				m.mu.Lock()
				ch := m.respChans[jid][t]
				m.mu.Unlock()

				_, err := conn.Write(data)
				if err != nil {
					return
				}

				select {
				case resp := <-ch:
					muSync.Lock()
					results[t] = resp
					muSync.Unlock()
				case <-time.After(5 * time.Second):
					muSync.Lock()
					results[t] = Response{
						JID:      jid,
						Hostname: t,
						Output:   "TIMEOUT: El minion no respondió a tiempo",
						Success:  false,
					}
					muSync.Unlock()
				}
			}(target)
		}

		wg.Wait()

		m.mu.Lock()
		delete(m.respChans, jid)
		m.mu.Unlock()

		fmt.Printf("\n--- REPORTE DE EJECUCIÓN [%s] ---\n", jid)
		for node, res := range results {
			status := "EXITO"
			if !res.Success {
				status = "FALLO"
			}
			fmt.Printf(" [%s] %s -> %s\n", status, node, res.Output)
		}
		fmt.Println("----------------------------------------")
		fmt.Print("> ")
	}
}

func main() {
	// Definimos las banderas de configuración por CLI
	hostFlag := flag.String("host", "127.0.0.1", "Dirección IP de escucha del Master")
	portFlag := flag.Int("port", 9090, "Puerto TCP de escucha del Master")
	statesFlag := flag.String("states-dir", "srv/states", "Directorio raíz de los manifiestos .pps")

	flag.Parse()

	cfg := MasterConfig{
		Host:      *hostFlag,
		Port:      *portFlag,
		StatesDir: *statesFlag,
	}

	master := NewMaster(cfg)
	if err := master.Start(); err != nil {
		fmt.Printf("[!] Error fatal en el Master: %v\n", err)
		os.Exit(1)
	}
}
