package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const defaultConfigPath = "pepper-minion.yaml"

type MinionConfig struct {
	MasterHost string
	MasterPort int
	EnrollURL  string
	MinionID   string
	Groups     []string
	CertDir    string
}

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

func main() {
	cfg := loadMinionConfig(defaultConfigPath)

	if len(os.Args) >= 3 && os.Args[1] == "state.apply" {
		stateFile := os.Args[2]
		runLocalState(cfg, stateFile)
		return
	}

	if len(os.Args) >= 3 && os.Args[1] == "call" {
		function := os.Args[2]
		arg := ""
		if len(os.Args) > 3 {
			arg = strings.Join(os.Args[3:], " ")
		}

		req := CommandRequest{
			Target:   "local",
			Function: function,
			Arg:      arg,
		}
		resp := executeModule(cfg.MinionID, req)
		output, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(output))
		return
	}

	fmt.Printf("[*] Iniciando Pepper Minion [%s] (Grupos: %v)...\n", cfg.MinionID, cfg.Groups)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		for {
			if err := ensureCertificates(cfg); err != nil {
				fmt.Printf("[!] Error verificando/obteniendo certificados: %v. Reintentando en 5s...\n", err)
				time.Sleep(5 * time.Second)
				continue
			}

			err := startMinionDaemon(cfg)
			if err != nil {
				fmt.Printf("[!] Conexión perdida con el Master: %v. Reintentando en 5 segundos...\n", err)
			}
			time.Sleep(5 * time.Second)
		}
	}()

	<-sigChan
	fmt.Println("[*] Apagando Pepper Minion graciosamente...")
}

func loadMinionConfig(path string) MinionConfig {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown-minion"
	}

	cfg := MinionConfig{
		MasterHost: "127.0.0.1",
		MasterPort: 9000,
		EnrollURL:  "http://127.0.0.1:9001/enroll",
		MinionID:   hostname,
		Groups:     []string{},
		CertDir:    "/opt/pepper/certs",
	}

	file, err := os.Open(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-minion.yaml"
		file, err = os.Open(altPath)
		if err != nil {
			fmt.Printf("[!] Aviso: No se encontró %s ni %s. Usando valores por defecto (ID: %s)\n", path, altPath, cfg.MinionID)
			return cfg
		}
	}
	defer file.Close()

	inGroups := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "-") && inGroups {
			group := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "-")), " \"'")
			if group != "" {
				cfg.Groups = append(cfg.Groups, group)
			}
			continue
		}

		inGroups = false
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), " \"'")

		switch key {
		case "master_host":
			if val != "" {
				cfg.MasterHost = val
			}
		case "master_port":
			fmt.Sscanf(val, "%d", &cfg.MasterPort)
		case "enroll_url":
			if val != "" {
				cfg.EnrollURL = val
			}
		case "minion_id":
			if val != "" {
				cfg.MinionID = val
			}
		case "cert_dir":
			if val != "" {
				cfg.CertDir = val
			}
		case "groups":
			inGroups = true
		}
	}

	return cfg
}

func ensureCertificates(cfg MinionConfig) error {
	caPath := filepath.Join(cfg.CertDir, "ca.crt")
	certPath := filepath.Join(cfg.CertDir, "client.crt")
	keyPath := filepath.Join(cfg.CertDir, "client.key")

	_, errCA := os.Stat(caPath)
	_, errCert := os.Stat(certPath)
	_, errKey := os.Stat(keyPath)

	if errCA == nil && errCert == nil && errKey == nil {
		return nil
	}

	fmt.Printf("[*] Certificados no encontrados en %s. Iniciando auto-enrollment en %s...\n", cfg.CertDir, cfg.EnrollURL)
	if err := os.MkdirAll(cfg.CertDir, 0755); err != nil {
		return err
	}

	reqURL := fmt.Sprintf("%s?minion_id=%s", cfg.EnrollURL, cfg.MinionID)
	resp, err := http.Get(reqURL)
	if err != nil {
		return fmt.Errorf("fallo conectando a enroll_url: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("el Master rechazó el enrollment con código %d", resp.StatusCode)
	}

	var enrollResp struct {
		CA   string `json:"ca"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrollResp); err != nil {
		return fmt.Errorf("error decodificando respuesta de enrollment: %v", err)
	}

	if err := os.WriteFile(caPath, []byte(enrollResp.CA), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, []byte(enrollResp.Cert), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, []byte(enrollResp.Key), 0600); err != nil {
		return err
	}

	fmt.Println("[+] Auto-enrollment completado. Certificados guardados correctamente.")
	return nil
}

func startMinionDaemon(cfg MinionConfig) error {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "client.crt"),
		filepath.Join(cfg.CertDir, "client.key"),
	)
	if err != nil {
		return fmt.Errorf("error cargando certificado de cliente: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return fmt.Errorf("error leyendo ca.crt: %v", err)
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCertBytes)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS13,
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	fmt.Printf("[*] Conectando al Master mTLS en %s...\n", masterAddr)
	conn, err := tls.Dial("tcp", masterAddr, tlsConfig)
	if err != nil {
		return err
	}
	defer conn.Close()

	fmt.Println("[+] ¡Conectado al Master con éxito vía mTLS 1.3!")

	_, err = conn.Write([]byte(fmt.Sprintf("REGISTER:%s\n", cfg.MinionID)))
	if err != nil {
		return fmt.Errorf("error enviando registro: %v", err)
	}

	reader := bufio.NewReader(conn)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("conexión cerrada por el Master: %v", err)
		}

		var req CommandRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}

		fmt.Printf("[*] Ejecutando función [%s] recibida del Master\n", req.Function)
		resp := executeModule(cfg.MinionID, req)

		respBytes, _ := json.Marshal(resp)
		respBytes = append(respBytes, '\n')
		_, err = conn.Write(respBytes)
		if err != nil {
			return fmt.Errorf("error enviando respuesta al Master: %v", err)
		}
	}
}

func runLocalState(cfg MinionConfig, stateFile string) {
	fmt.Printf("[INFO] Leyendo manifiesto de estado: %s\n", stateFile)

	req := CommandRequest{
		Target:   "local",
		Function: "pkg.installed",
		Args:     map[string]string{"name": "htop"},
	}

	resp := executeModule(cfg.MinionID, req)
	output, _ := json.MarshalIndent(resp, "", "  ")
	fmt.Println(string(output))
}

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
		outputStr := strings.TrimSpace(string(out))
		if err != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   outputStr,
				Error:    err.Error(),
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   outputStr,
		}

	case "pkg.installed":
		pkgName := req.Args["name"]
		if pkgName == "" {
			return CommandResponse{
				MinionID: minionID,
				Error:    "pkg.installed requiere el argumento 'name'",
			}
		}

		var checkCmd, installCmd *exec.Cmd
		isInstalled := false

		if _, err := exec.LookPath("apt-get"); err == nil {
			checkCmd = exec.Command("dpkg-query", "-W", "-f=${Status}", pkgName)
			out, err := checkCmd.CombinedOutput()
			isInstalled = err == nil && strings.Contains(string(out), "install ok installed")
			installCmd = exec.Command("/bin/sh", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y %s", pkgName))

		} else if _, err := exec.LookPath("pacman"); err == nil {
			checkCmd = exec.Command("pacman", "-Q", pkgName)
			isInstalled = checkCmd.Run() == nil
			installCmd = exec.Command("pacman", "-S", "--noconfirm", pkgName)

		} else if _, err := exec.LookPath("dnf"); err == nil {
			checkCmd = exec.Command("rpm", "-q", pkgName)
			isInstalled = checkCmd.Run() == nil
			installCmd = exec.Command("dnf", "install", "-y", pkgName)

		} else if _, err := exec.LookPath("apk"); err == nil {
			checkCmd = exec.Command("apk", "info", "-e", pkgName)
			isInstalled = checkCmd.Run() == nil
			installCmd = exec.Command("apk", "add", pkgName)

		} else {
			return CommandResponse{
				MinionID: minionID,
				Error:    "No se encontró un gestor de paquetes compatible (apt, pacman, dnf, apk)",
			}
		}

		if isInstalled {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("El paquete %s ya se encuentra instalado. Sin cambios.", pkgName),
				Changes:  map[string]string{},
			}
		}

		installOut, installErr := installCmd.CombinedOutput()
		outputStr := strings.TrimSpace(string(installOut))

		if installErr != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   outputStr,
				Error:    fmt.Sprintf("Fallo al instalar %s: %s", pkgName, installErr.Error()),
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   outputStr,
			Changes:  map[string]string{pkgName: "installed"},
		}

	default:
		return CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("Módulo o función desconocida: %s", req.Function),
		}
	}
}
