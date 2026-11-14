package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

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

type Minion struct {
	masterAddr string
	hostname   string
}

func NewMinion(masterAddr string) *Minion {
	h, err := os.Hostname()
	if err != nil {
		h = "unknown-minion"
	}
	return &Minion{
		masterAddr: masterAddr,
		hostname:   h,
	}
}

func (m *Minion) Run() {
	for {
		fmt.Printf("[*] Intentando conectar al Master en %s...\n", m.masterAddr)
		conn, err := net.Dial("tcp", m.masterAddr)
		if err != nil {
			fmt.Printf("[!] Conexión fallida. Reintentando en 5 segundos...\n")
			time.Sleep(5 * time.Second)
			continue
		}

		fmt.Println("[+] Conectado al Master. Enviando Handshake...")
		if err := m.handshake(conn); err != nil {
			conn.Close()
			time.Sleep(5 * time.Second)
			continue
		}

		m.listen(conn)
		conn.Close()
		fmt.Println("[-] Conexión perdida. Reconectando...")
		time.Sleep(3 * time.Second)
	}
}

func (m *Minion) handshake(conn net.Conn) error {
	grains := map[string]string{
		"os":   runtime.GOOS,
		"arch": runtime.GOARCH,
		"cpus": fmt.Sprintf("%d", runtime.NumCPU()),
		"env":  "development",
	}

	hs := AgentHandshake{
		Hostname: m.hostname,
		Groups:   []string{"all", "macos-nodes"},
		Grains:   grains,
	}

	data, err := json.Marshal(hs)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = conn.Write(data)
	return err
}

func (m *Minion) listen(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		var msg Message
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}

		output, success := m.executeAction(msg.Action, msg.Payload, msg.Pillars)

		resp := Response{
			JID:      msg.JID,
			Hostname: m.hostname,
			Output:   output,
			Success:  success,
		}

		respData, _ := json.Marshal(resp)
		respData = append(respData, '\n')
		conn.Write(respData)
	}
}

// executeAction procesa de forma declarativa el manifiesto .pps recibido
func (m *Minion) executeAction(action string, payload string, pillars map[string]string) (string, bool) {
	switch action {
	case "ping":
		return "PONG: Minion vivo y coleando", true

	case "apply":
		if payload == "" {
			return "FALLO: Manifiesto .pps vacío o no encontrado en el Master", false
		}

		// Intérprete genérico básico basado en el manifiesto .pps recibido:
		// Buscamos dinámicamente las propiedades declaradas en el texto del manifiesto
		var targetPath string
		var fileContent string

		lines := strings.Split(payload, "\n")
		capturingContents := false
		var contentBuilder strings.Builder

		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "- name:") {
				// Extraemos la ruta del archivo limpiando comillas
				targetPath = strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:"))
				targetPath = strings.Trim(targetPath, "\"'")
			} else if strings.HasPrefix(trimmed, "- contents: |") {
				capturingContents = true
				continue
			}

			if capturingContents {
				// Si la línea deja de tener indentación de contenido, paramos de capturar
				if line != "" && !strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "\t") {
					capturingContents = false
				} else {
					contentBuilder.WriteString(line + "\n")
				}
			}
		}

		if targetPath == "" {
			return "FALLO: No se pudo determinar el parámetro '- name' en el manifiesto .pps", false
		}

		fileContent = contentBuilder.String()
		// Limpiamos la indentación base del bloque YAML multilinea
		cleanedLines := []string{}
		for _, l := range strings.Split(fileContent, "\n") {
			if strings.HasPrefix(l, "        ") {
				cleanedLines = append(cleanedLines, l[8:])
			} else if strings.HasPrefix(l, "    ") {
				cleanedLines = append(cleanedLines, l[4:])
			} else {
				cleanedLines = append(cleanedLines, l)
			}
		}
		finalContent := strings.TrimSpace(strings.Join(cleanedLines, "\n")) + "\n"

		// Aseguramos el directorio de destino
		dir := filepath.Dir(targetPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Printf("Error creando directorio: %v\n", err)
			return fmt.Sprintf("Error creando directorio %s: %v", dir, err), false
		}

		// Escribimos el archivo en disco
		if err := os.WriteFile(targetPath, []byte(finalContent), 0644); err != nil {
			return fmt.Sprintf("Error escribiendo archivo %s: %v", targetPath, err), false
		}

		return fmt.Sprintf("Manifiesto .pps aplicado con éxito en '%s'", targetPath), true

	default:
		return fmt.Sprintf("Acción '%s' no soportada", action), false
	}
}

func main() {
	minion := NewMinion("127.0.0.1:9090")

	exeName := filepath.Base(os.Args[0])

	if exeName == "pepper-call" || (len(os.Args) >= 2 && os.Args[1] == "call") {
		args := os.Args[1:]
		if exeName != "pepper-call" && len(args) > 0 && args[0] == "call" {
			args = args[1:]
		}

		if len(args) < 2 {
			fmt.Println("Uso: pepper-call apply <estado>")
			os.Exit(1)
		}

		action := args[0]
		state := args[1]

		localPillars := map[string]string{
			"web_root": "/tmp/pepper-webroot",
			"env":      "autonomous-local",
			"port":     "8080",
		}

		// En ejecución local, simulamos la lectura del .pps
		payload, _ := loadAndInterpolatePPSLocal(state, localPillars)

		output, success := minion.executeAction(action, payload, localPillars)
		status := "EXITO"
		if !success {
			status = "FALLO"
		}
		fmt.Printf("[%s] %s\n", status, output)
		return
	}

	fmt.Printf("[*] Iniciando Minion en segundo plano para el Master (%s)...\n", minion.masterAddr)
	minion.Run()
}

// Función auxiliar para leer .pps localmente en modo pepper-call
func loadAndInterpolatePPSLocal(stateName string, pillars map[string]string) (string, error) {
	filePath := filepath.Join("srv", "states", stateName+".pps")
	contentBytes, err := os.ReadFile(filePath)
	if err != nil {
		return "", err
	}
	content := string(contentBytes)
	for k, v := range pillars {
		placeholder := fmt.Sprintf("{{ pillar['%s'] }}", k)
		content = strings.ReplaceAll(content, placeholder, v)
	}
	return content, nil
}
