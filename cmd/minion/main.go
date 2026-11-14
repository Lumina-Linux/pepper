package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type MinionConfig struct {
	MasterHost string `yaml:"master_host"`
	MasterPort int    `yaml:"master_port"`
	ID         string `yaml:"id"`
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
	JID      string `json:"jid"`
	Hostname string `json:"hostname"`
	Output   string `json:"output"`
	Success  bool   `json:"success"`
}

func collectGrains(hostname string) map[string]string {
	grains := make(map[string]string)
	if _, err := os.Stat("/etc/arch-release"); err == nil {
		grains["os"] = "arch"
	} else if _, err := os.Stat("/etc/debian_version"); err == nil {
		grains["os"] = "debian"
	} else if os.PathSeparator == '\\' {
		grains["os"] = "windows"
	} else {
		grains["os"] = "linux"
	}

	grains["hostname"] = hostname
	grains["arch"] = "amd64"
	grains["pepper_agent"] = "v0.6-pps"
	return grains
}

func main() {
	configPathDefault := "pepper-minion.yaml"
	if _, err := os.Stat("/etc/pepper/pepper-minion.yaml"); err == nil {
		configPathDefault = "/etc/pepper/pepper-minion.yaml"
	}

	configFlag := flag.String("config", configPathDefault, "Ruta al archivo de configuración YAML del Minion")
	flag.Parse()

	cfg := MinionConfig{
		MasterHost: "127.0.0.1",
		MasterPort: 9090,
		ID:         "windows-dev-node",
	}

	if fileData, err := os.ReadFile(*configFlag); err == nil {
		yaml.Unmarshal(fileData, &cfg)
	}

	hostname := cfg.ID
	if hostname == "" {
		h, _ := os.Hostname()
		if h != "" {
			hostname = h
		} else {
			hostname = "unknown-minion"
		}
	}

	serverAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	grains := collectGrains(hostname)

	for {
		fmt.Printf("[*] Intentando conectar al Master en %s...\n", serverAddr)
		conn, err := net.Dial("tcp", serverAddr)
		if err != nil {
			fmt.Printf("[!] Conexión fallida. Reintentando en 3 segundos...\n")
			time.Sleep(3 * time.Second)
			continue
		}

		fmt.Printf("[*] ¡Conectado al Master! Enviando Handshake como [%s]...\n", hostname)
		hs := AgentHandshake{
			Hostname: hostname,
			Groups:   []string{"windows-nodes", "all-nodes"},
			Grains:   grains,
		}

		hsBytes, _ := json.Marshal(hs)
		hsBytes = append(hsBytes, '\n')
		if _, err := conn.Write(hsBytes); err != nil {
			conn.Close()
			time.Sleep(2 * time.Second)
			continue
		}

		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			var msg Message
			if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
				continue
			}

			fmt.Printf("\n[+] Recibida orden multi-paso [JID: %s] para estado: %s\n", msg.JID, msg.State)

			output, success := executePPSPayload(msg.Payload, msg.Pillars, grains)

			resp := Response{
				JID:      msg.JID,
				Hostname: hostname,
				Output:   output,
				Success:  success,
			}

			respBytes, _ := json.Marshal(resp)
			respBytes = append(respBytes, '\n')
			conn.Write(respBytes)
			fmt.Print("> ")
		}

		conn.Close()
		fmt.Println("[!] Conexión perdida con el Master. Entrando en modo de reconexión...")
		time.Sleep(3 * time.Second)
	}
}

func executePPSPayload(payload string, pillars map[string]string, grains map[string]string) (string, bool) {
	cleanPayload := strings.ReplaceAll(payload, "\r\n", "\n")
	blocks := strings.Split(cleanPayload, "# ---")
	var cumulativeOutput strings.Builder
	overallSuccess := true

	for i, block := range blocks {
		blockClean := strings.TrimSpace(block)
		if blockClean == "" {
			continue
		}

		cumulativeOutput.WriteString(fmt.Sprintf("--- Ejecutando Paso %d ---\n", i+1))
		output, success := dispatchTask(blockClean, pillars, grains)
		cumulativeOutput.WriteString(output + "\n")

		if !success {
			overallSuccess = false
			cumulativeOutput.WriteString(fmt.Sprintf("[!] El paso %d falló. Abortando cadena.\n", i+1))
			break
		}
	}

	if overallSuccess {
		cumulativeOutput.WriteString("\n[OK] Todas las tareas del manifiesto concluyeron con éxito.")
	}
	return cumulativeOutput.String(), overallSuccess
}

func dispatchTask(block string, pillars map[string]string, grains map[string]string) (string, bool) {
	lines := strings.Split(block, "\n")
	firstLine := ""
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			firstLine = trimmed
			break
		}
	}

	if strings.HasPrefix(firstLine, "pkg.uptodate") {
		return handlePkgUptodate(grains)
	}

	if strings.HasPrefix(firstLine, "file.managed") {
		return executeFileManaged(block, pillars, grains)
	}

	if strings.HasPrefix(firstLine, "service.running") {
		return handleServiceRunning(block, grains)
	}

	return fmt.Sprintf("[FALLO] Directiva desconocida en bloque:\n%s", firstLine), false
}

func handlePkgUptodate(grains map[string]string) (string, bool) {
	osName := grains["os"]
	var cmd *exec.Cmd

	switch osName {
	case "arch":
		cmd = exec.Command("sudo", "pacman", "-Syu", "--noconfirm")
	case "debian":
		cmd = exec.Command("sudo", "apt-get", "update", "&&", "sudo", "apt-get", "upgrade", "-y")
	case "windows":
		return "[INFO] Simulación pkg.uptodate en Windows: Sistema al día.", true
	default:
		return fmt.Sprintf("[FALLO] OS no soportado para actualización: %s", osName), false
	}

	outputBytes, err := cmd.CombinedOutput()
	outputStr := string(outputBytes)
	if err != nil {
		return fmt.Sprintf("[FALLO] Error en actualización:\n%s", outputStr), false
	}
	return fmt.Sprintf("[OK] Paquetes actualizados:\n%s", outputStr), true
}

func executeFileManaged(block string, pillars map[string]string, grains map[string]string) (string, bool) {
	parts := strings.SplitN(block, "---", 2)
	if len(parts) < 2 {
		return "[FALLO] Bloque file.managed mal formado (falta separador interno '---')", false
	}

	headerPart := strings.TrimSpace(parts[0])
	bodyPart := parts[1]

	headerLines := strings.Split(headerPart, "\n")
	var targetPath string
	found := false
	for _, hl := range headerLines {
		trimmed := strings.TrimSpace(hl)
		if strings.HasPrefix(trimmed, "file.managed:") {
			targetPath = strings.TrimSpace(strings.TrimPrefix(trimmed, "file.managed:"))
			found = true
			break
		}
	}

	if !found {
		return "[FALLO] No se encontró la directiva file.managed en el bloque", false
	}

	rendered := bodyPart
	for k, v := range grains {
		rendered = strings.ReplaceAll(rendered, fmt.Sprintf("{{ grains.%s }}", k), v)
	}
	for k, v := range pillars {
		rendered = strings.ReplaceAll(rendered, fmt.Sprintf("{{ pillar.%s }}", k), v)
	}

	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Sprintf("[FALLO] No se pudo crear directorio: %v", err), false
	}

	if err := os.WriteFile(targetPath, []byte(rendered), 0644); err != nil {
		return fmt.Sprintf("[FALLO] No se pudo escribir archivo: %v", err), false
	}

	return fmt.Sprintf("[OK] Archivo gestionado en: %s", targetPath), true
}

func handleServiceRunning(block string, grains map[string]string) (string, bool) {
	lines := strings.Split(block, "\n")
	var serviceName string
	enable := false

	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "service.running:") {
			serviceName = strings.TrimSpace(strings.TrimPrefix(trimmed, "service.running:"))
		} else if strings.HasPrefix(trimmed, "enable:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "enable:"))
			if val == "true" {
				enable = true
			}
		}
	}

	if serviceName == "" {
		return "[FALLO] Bloque service.running sin nombre de servicio válido", false
	}

	osName := grains["os"]
	var cmd *exec.Cmd

	switch osName {
	case "arch", "debian":
		// Usamos systemd para Linux
		if enable {
			// Habilita y arranca de golpe
			cmd = exec.Command("sudo", "systemctl", "enable", "--now", serviceName)
		} else {
			cmd = exec.Command("sudo", "systemctl", "start", serviceName)
		}
	case "windows":
		// Simulación o comando nativo en Windows
		if enable {
			cmd = exec.Command("sc", "config", serviceName, "start=", "auto")
		} else {
			cmd = exec.Command("net", "start", serviceName)
		}
	default:
		return fmt.Sprintf("[FALLO] OS no soportado para control de servicios: %s", osName), false
	}

	outputBytes, err := cmd.CombinedOutput()
	outputStr := string(outputBytes)
	if err != nil {
		// En Windows 'net start' falla si ya está corriendo, lo manejamos de forma amable
		if osName == "windows" && strings.Contains(outputStr, "service is already running") {
			return fmt.Sprintf("[OK] El servicio [%s] ya estaba corriendo.", serviceName), true
		}
		return fmt.Sprintf("[FALLO] Error gestionando el servicio %s:\n%s", serviceName, outputStr), false
	}

	return fmt.Sprintf("[OK] Servicio [%s] asegurado y en ejecución.", serviceName), true
}
