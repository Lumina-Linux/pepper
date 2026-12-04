package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

var Version = "1.1.0"

const defaultConfigPath = "pepper-minion.yaml"

type MinionConfig struct {
	MasterHost  string   `yaml:"master_host"`
	MasterPort  int      `yaml:"master_port"`
	EnrollURL   string   `yaml:"enroll_url"`
	EnrollToken string   `yaml:"enroll_token"`
	MinionID    string   `yaml:"minion_id"`
	Groups      []string `yaml:"groups"`
	CertDir     string   `yaml:"cert_dir"`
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
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version":
			fmt.Printf("pepper-minion %s\n", Version)
			return
		case "-h", "--help":
			fmt.Printf("Pepper Minion v%s - Lightweight mTLS 1.3 Agent\n\n", Version)
			fmt.Println("Usage: pepper-minion [options]")
			fmt.Println("  -v, --version    Show version and exit")
			fmt.Println("  -h, --help       Show this help message")
			return
		}
	}

	cfg := loadMinionConfig(defaultConfigPath)

	fmt.Printf("[*] Starting Pepper Minion v%s [%s] (Groups: %v)...\n", Version, cfg.MinionID, cfg.Groups)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		for {
			if err := ensureCertificates(cfg); err != nil {
				fmt.Printf("[!] %v. Retrying in 5s...\n", err)
				time.Sleep(5 * time.Second)
				continue
			}

			err := startMinionDaemon(cfg)
			if err != nil {
				fmt.Printf("[!] Connection lost with Master: %v. Retrying in 5s...\n", err)
			}
			time.Sleep(5 * time.Second)
		}
	}()

	<-sigChan
	fmt.Println("[*] Shutting down Pepper Minion gracefully...")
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

	data, err := os.ReadFile(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-minion.yaml"
		data, err = os.ReadFile(altPath)
		if err != nil {
			fmt.Printf("[!] Warning: Neither %s nor %s found. Using defaults (ID: %s)\n", path, altPath, cfg.MinionID)
			return cfg
		}
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		fmt.Printf("[!] Warning: failed to parse minion YAML: %v\n", err)
	}
	return cfg
}

func loadOrCreatePrivateKey(keyPath string) (*rsa.PrivateKey, error) {
	if keyBytes, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(keyBytes)
		if block != nil {
			if priv, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return priv, nil
			}
		}
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}
	return privKey, nil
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

	if err := os.MkdirAll(cfg.CertDir, 0755); err != nil {
		return err
	}

	privKey, err := loadOrCreatePrivateKey(keyPath)
	if err != nil {
		return fmt.Errorf("failed to generate/load local private key: %v", err)
	}

	csrTemplate := x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cfg.MinionID},
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &csrTemplate, privKey)
	if err != nil {
		return fmt.Errorf("failed to create CSR: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})

	reqURL := fmt.Sprintf("%s?minion_id=%s", cfg.EnrollURL, cfg.MinionID)
	req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(csrPEM))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-pem-file")
	if cfg.EnrollToken != "" {
		req.Header.Set("X-Pepper-Token", cfg.EnrollToken)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to connect to enroll_url: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusAccepted {
		return fmt.Errorf("CSR sent to Master. Waiting for approval (run: pepper key accept %s)", cfg.MinionID)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Master rejected enrollment with status code %d", resp.StatusCode)
	}

	var enrollResp struct {
		CA   string `json:"ca"`
		Cert string `json:"cert"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrollResp); err != nil {
		return fmt.Errorf("error decoding enrollment response: %v", err)
	}

	if err := os.WriteFile(caPath, []byte(enrollResp.CA), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, []byte(enrollResp.Cert), 0644); err != nil {
		return err
	}

	fmt.Println("[+] CSR approved. Certificates saved successfully (private key stayed local).")
	return nil
}

func startMinionDaemon(cfg MinionConfig) error {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "client.crt"),
		filepath.Join(cfg.CertDir, "client.key"),
	)
	if err != nil {
		return fmt.Errorf("error loading client certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return fmt.Errorf("error reading ca.crt: %v", err)
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCertBytes)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS13,
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	fmt.Printf("[*] Connecting to Master via mTLS at %s...\n", masterAddr)
	conn, err := tls.Dial("tcp", masterAddr, tlsConfig)
	if err != nil {
		return err
	}
	defer conn.Close()

	fmt.Println("[+] Connected to Master via mTLS 1.3!")

	regPayload := fmt.Sprintf("REGISTER:%s|%s\n", cfg.MinionID, strings.Join(cfg.Groups, ","))
	_, err = conn.Write([]byte(regPayload))
	if err != nil {
		return fmt.Errorf("error sending registration: %v", err)
	}

	reader := bufio.NewReader(conn)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("connection closed by Master: %v", err)
		}

		var req CommandRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}

		fmt.Printf("[*] Executing function [%s] received from Master\n", req.Function)
		resp := executeModule(cfg.MinionID, req)

		respBytes, _ := json.Marshal(resp)
		respBytes = append(respBytes, '\n')
		_, err = conn.Write(respBytes)
		if err != nil {
			return fmt.Errorf("error sending response to Master: %v", err)
		}
	}
}

func executeModule(minionID string, req CommandRequest) CommandResponse {
	testMode := req.Args["test"] == "true"

	switch req.Function {
	case "test.ping":
		return CommandResponse{MinionID: minionID, Output: "True"}

	case "test.version":
		return CommandResponse{MinionID: minionID, Output: fmt.Sprintf("pepper-minion %s", Version)}

	case "cmd.run":
		cmdStr := req.Arg
		if cmdStr == "" {
			cmdStr = req.Args["name"]
		}
		if cmdStr == "" {
			cmdStr = req.Args["command"]
		}
		if cmdStr == "" {
			return CommandResponse{MinionID: minionID, Error: "cmd.run requires a command argument"}
		}

		if testMode {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would execute command: %s", cmdStr),
				Changes:  map[string]string{"cmd": "would run"},
			}
		}

		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.Command("powershell", "-Command", cmdStr)
		} else {
			cmd = exec.Command("/bin/sh", "-c", cmdStr)
		}

		out, err := cmd.CombinedOutput()
		outputStr := strings.TrimSpace(string(out))
		if err != nil {
			return CommandResponse{MinionID: minionID, Output: outputStr, Error: err.Error()}
		}
		return CommandResponse{MinionID: minionID, Output: outputStr}

	case "pkg.installed":
		var pkgs []string
		rawList := req.Args["pkgs"]
		if rawList == "" {
			rawList = req.Args["name"]
		}
		for _, p := range strings.Split(rawList, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				pkgs = append(pkgs, trimmed)
			}
		}
		if len(pkgs) == 0 {
			return CommandResponse{MinionID: minionID, Error: "pkg.installed requires 'name' or 'pkgs' argument"}
		}

		// Detectar gestor de paquetes
		pkgMgr := ""
		if _, err := exec.LookPath("apt-get"); err == nil {
			pkgMgr = "apt"
		} else if _, err := exec.LookPath("pacman"); err == nil {
			pkgMgr = "pacman"
		} else if _, err := exec.LookPath("dnf"); err == nil {
			pkgMgr = "dnf"
		} else if _, err := exec.LookPath("apk"); err == nil {
			pkgMgr = "apk"
		} else {
			return CommandResponse{MinionID: minionID, Error: "No supported package manager found (apt, pacman, dnf, apk)"}
		}

		// Filtrar solo los paquetes que faltan
		var missing []string
		for _, p := range pkgs {
			installed := false
			switch pkgMgr {
			case "apt":
				out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", p).CombinedOutput()
				installed = err == nil && strings.Contains(string(out), "install ok installed")
			case "pacman":
				installed = exec.Command("pacman", "-Q", p).Run() == nil
			case "dnf":
				installed = exec.Command("rpm", "-q", p).Run() == nil
			case "apk":
				installed = exec.Command("apk", "info", "-e", p).Run() == nil
			}
			if !installed {
				missing = append(missing, p)
			}
		}

		if len(missing) == 0 {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("Packages [%s] are already installed. No changes.", strings.Join(pkgs, ", ")),
				Changes:  map[string]string{},
			}
		}

		if testMode {
			changes := make(map[string]string, len(missing))
			for _, p := range missing {
				changes[p] = "would install"
			}
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would install packages: %s", strings.Join(missing, ", ")),
				Changes:  changes,
			}
		}

		// Instalar todos los faltantes en una sola llamada
		var installCmd *exec.Cmd
		switch pkgMgr {
		case "apt":
			installCmd = exec.Command("apt-get", append([]string{"install", "-y"}, missing...)...)
			installCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		case "pacman":
			installCmd = exec.Command("pacman", append([]string{"-S", "--noconfirm"}, missing...)...)
		case "dnf":
			installCmd = exec.Command("dnf", append([]string{"install", "-y"}, missing...)...)
		case "apk":
			installCmd = exec.Command("apk", append([]string{"add"}, missing...)...)
		}

		installOut, installErr := installCmd.CombinedOutput()
		if installErr != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   string(installOut),
				Error:    installErr.Error(),
			}
		}

		changes := make(map[string]string, len(missing))
		for _, p := range missing {
			changes[p] = "installed"
		}
		return CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Installed packages: %s", strings.Join(missing, ", ")),
			Changes:  changes,
		}

	case "service.running":
		svcName := req.Args["name"]
		if svcName == "" {
			return CommandResponse{MinionID: minionID, Error: "service.running requires the 'name' argument"}
		}

		shouldReload := req.Args["reload"] == "true"

		checkCmd := exec.Command("systemctl", "is-active", svcName)
		out, err := checkCmd.CombinedOutput()
		isRunning := err == nil && strings.TrimSpace(string(out)) == "active"

		if isRunning && shouldReload {
			if testMode {
				return CommandResponse{
					MinionID: minionID,
					Output:   fmt.Sprintf("[TEST] Would reload service '%s' due to watched change.", svcName),
					Changes:  map[string]string{svcName: "would reload"},
				}
			}

			reloadCmd := exec.Command("systemctl", "reload-or-restart", svcName)
			reloadOut, reloadErr := reloadCmd.CombinedOutput()
			if reloadErr != nil {
				return CommandResponse{
					MinionID: minionID,
					Output:   strings.TrimSpace(string(reloadOut)),
					Error:    fmt.Sprintf("Failed to reload service %s: %s", svcName, reloadErr.Error()),
				}
			}
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("Service '%s' reloaded due to watched change.", svcName),
				Changes:  map[string]string{svcName: "reloaded"},
			}
		}

		if isRunning {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("Service '%s' is already running. No changes.", svcName),
				Changes:  map[string]string{},
			}
		}

		if testMode {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would start and enable service '%s'.", svcName),
				Changes:  map[string]string{svcName: "would start"},
			}
		}

		startCmd := exec.Command("systemctl", "enable", "--now", svcName)
		startOut, startErr := startCmd.CombinedOutput()
		if startErr != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(startOut)),
				Error:    fmt.Sprintf("Failed to start service %s: %s", svcName, startErr.Error()),
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Service '%s' started and enabled successfully.", svcName),
			Changes:  map[string]string{svcName: "running"},
		}

	case "file.managed":
		filePath := req.Args["name"]
		content := req.Args["content"]
		modeStr := req.Args["mode"]
		owner := req.Args["user"]
		group := req.Args["group"]

		if filePath == "" {
			return CommandResponse{MinionID: minionID, Error: "file.managed requires the 'name' argument"}
		}

		existingContent, readErr := os.ReadFile(filePath)
		needsWrite := readErr != nil || string(existingContent) != content

		var modeVal uint64
		needsChmod := false
		if modeStr != "" {
			var err error
			modeVal, err = strconv.ParseUint(modeStr, 8, 32)
			if err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Invalid file mode '%s': %v", modeStr, err)}
			}
			if info, err := os.Stat(filePath); err != nil || info.Mode().Perm() != os.FileMode(modeVal) {
				needsChmod = true
			}
		}

		uid, gid := -1, -1
		if owner != "" {
			u, err := user.Lookup(owner)
			if err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown user '%s': %v", owner, err)}
			}
			uid, _ = strconv.Atoi(u.Uid)
		}
		if group != "" {
			g, err := user.LookupGroup(group)
			if err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown group '%s': %v", group, err)}
			}
			gid, _ = strconv.Atoi(g.Gid)
		}

		if testMode {
			if !needsWrite && !needsChmod {
				return CommandResponse{
					MinionID: minionID,
					Output:   fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
					Changes:  map[string]string{},
				}
			}
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("[TEST] Would update file '%s'.", filePath),
				Changes:  map[string]string{filePath: "would update"},
			}
		}

		changed := false
		if needsWrite {
			dir := filepath.Dir(filePath)
			if err := os.MkdirAll(dir, 0755); err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to create parent directories for %s: %v", filePath, err)}
			}
			if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to write file %s: %v", filePath, err)}
			}
			changed = true
		}

		if needsChmod {
			if err := os.Chmod(filePath, os.FileMode(modeVal)); err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chmod %s: %v", filePath, err)}
			}
			changed = true
		}

		if owner != "" || group != "" {
			if err := os.Chown(filePath, uid, gid); err != nil {
				return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Failed to chown %s: %v", filePath, err)}
			}
		}

		if !changed {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("File '%s' is already up to date. No changes.", filePath),
				Changes:  map[string]string{},
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("File '%s' managed successfully.", filePath),
			Changes:  map[string]string{filePath: "updated"},
		}

	default:
		return CommandResponse{MinionID: minionID, Error: fmt.Sprintf("Unknown module or function: %s", req.Function)}
	}
}
