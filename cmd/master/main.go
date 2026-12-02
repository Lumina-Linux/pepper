package main

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	certDir    = "/opt/pepper/certs"
	configPath = "pepper-master.yaml"
	socketPath = "/tmp/pepper.sock"
)

type MasterConfig struct {
	MasterHost  string `json:"master_host"`
	MasterPort  int    `json:"master_port"`
	EnrollPort  int    `json:"enroll_port"`
	StateTree   string `json:"state_tree"`
	PillarRoots string `json:"pillar_roots"`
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

type MinionSession struct {
	ID       string
	Conn     net.Conn
	RespChan chan CommandResponse
}

var (
	connectedMinions = make(map[string]*MinionSession)
	minionsMutex     sync.Mutex
)

func main() {
	fmt.Println("[*] Iniciando Pepper Master (Modo Demonio)...")

	cfg, err := loadMasterConfig(configPath)
	if err != nil {
		log.Fatalf("[!] Error crítico cargando configuración del Master: %v", err)
	}

	if err := setupMasterPKI(cfg.MasterHost); err != nil {
		log.Fatalf("[!] Error configurando la PKI del Master: %v", err)
	}

	// 1. Iniciar servidor HTTP de Auto-Enrollment
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/enroll", handleEnrollmentHTTP)
		enrollAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.EnrollPort)
		fmt.Printf("[*] Endpoint de Auto-Enrollment HTTP activo en %s\n", enrollAddr)
		if err := http.ListenAndServe(enrollAddr, mux); err != nil {
			fmt.Printf("[!] Error en servidor HTTP de enrollment: %v\n", err)
		}
	}()

	// 2. Iniciar Unix Socket local para la CLI (pepper)
	go startControlSocket(cfg)

	// 3. Configurar y levantar servidor mTLS 1.3
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, "server.crt"),
		filepath.Join(certDir, "server.key"),
	)
	if err != nil {
		log.Fatalf("[!] Error cargando certificado de servidor: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		log.Fatalf("[!] Error leyendo ca.crt: %v", err)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AppendCertsFromPEM(caCertBytes)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}

	listenAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	listener, err := tls.Listen("tcp", listenAddr, tlsConfig)
	if err != nil {
		log.Fatalf("[!] Error escuchando en el puerto mTLS %s: %v", listenAddr, err)
	}
	defer listener.Close()

	fmt.Printf("[*] Pepper Master escuchando conexiones mTLS en %s...\n", listenAddr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("[!] Error aceptando conexión mTLS: %v\n", err)
			continue
		}
		go handleMinionConnection(conn)
	}
}

func startControlSocket(cfg MasterConfig) {
	os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalf("[!] Error creando Unix Socket %s: %v", socketPath, err)
	}
	defer l.Close()
	os.Chmod(socketPath, 0660)

	fmt.Printf("[*] Socket de control CLI activo en %s\n", socketPath)

	for {
		cliConn, err := l.Accept()
		if err != nil {
			continue
		}
		go handleCLICommand(cliConn, cfg)
	}
}

func handleCLICommand(cliConn net.Conn, cfg MasterConfig) {
	defer cliConn.Close()

	var req CommandRequest
	if err := json.NewDecoder(cliConn).Decode(&req); err != nil {
		return
	}

	// INTERCEPTOR DE ESTADOS (.pps): Traduce state.apply a comandos atómicos
	if req.Function == "state.apply" {
		stateName := req.Arg
		if stateName == "" {
			stateName = "base"
		}

		ppsPath := filepath.Join(cfg.StateTree, stateName+".pps")
		content, err := os.ReadFile(ppsPath)
		if err != nil {
			var results []CommandResponse
			results = append(results, CommandResponse{
				MinionID: req.Target,
				Error:    fmt.Sprintf("No se pudo leer el manifiesto %s: %v", ppsPath, err),
			})
			json.NewEncoder(cliConn).Encode(results)
			return
		}

		// Parseo sencillo línea por línea del .pps
		lines := strings.Split(string(content), "\n")
		var targetFunc string
		var pkgName string

		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "pkg.installed") {
				targetFunc = "pkg.installed"
			}
			if strings.HasPrefix(trimmed, "- name:") {
				pkgName = strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:"))
			}
		}

		if targetFunc == "pkg.installed" && pkgName != "" {
			req = CommandRequest{
				Target:   req.Target,
				Function: "pkg.installed",
				Args:     map[string]string{"name": pkgName},
			}
		}
	}

	minionsMutex.Lock()
	var targets []*MinionSession
	for id, session := range connectedMinions {
		if req.Target == "*" || req.Target == id {
			targets = append(targets, session)
		}
	}
	minionsMutex.Unlock()

	var results []CommandResponse
	if len(targets) == 0 {
		results = append(results, CommandResponse{
			MinionID: req.Target,
			Error:    "Ningún minion conectado coincide con el target",
		})
		json.NewEncoder(cliConn).Encode(results)
		return
	}

	payload, _ := json.Marshal(req)
	payload = append(payload, '\n')

	for _, minion := range targets {
		select {
		case <-minion.RespChan:
		default:
		}

		_, err := minion.Conn.Write(payload)
		if err != nil {
			results = append(results, CommandResponse{
				MinionID: minion.ID,
				Error:    fmt.Sprintf("Error enviando orden: %v", err),
			})
			continue
		}

		select {
		case resp := <-minion.RespChan:
			results = append(results, resp)
		case <-time.After(15 * time.Second):
			results = append(results, CommandResponse{
				MinionID: minion.ID,
				Error:    "Timeout esperando respuesta del minion (15s)",
			})
		}
	}

	json.NewEncoder(cliConn).Encode(results)
}

func handleMinionConnection(conn net.Conn) {
	remoteAddr := conn.RemoteAddr().String()
	reader := bufio.NewReader(conn)

	line, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		return
	}

	minionID := "unknown"
	cleanLine := strings.TrimSpace(line)
	if strings.HasPrefix(cleanLine, "REGISTER:") {
		minionID = strings.TrimSpace(strings.TrimPrefix(cleanLine, "REGISTER:"))
	} else {
		if state := conn.(*tls.Conn).ConnectionState(); len(state.PeerCertificates) > 0 {
			minionID = state.PeerCertificates[0].Subject.CommonName
		}
	}

	session := &MinionSession{
		ID:       minionID,
		Conn:     conn,
		RespChan: make(chan CommandResponse, 1),
	}

	minionsMutex.Lock()
	connectedMinions[minionID] = session
	minionsMutex.Unlock()

	fmt.Printf("[+] Minion [%s] conectado vía mTLS 1.3 desde %s\n", minionID, remoteAddr)

	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, minionID)
		minionsMutex.Unlock()
		conn.Close()
		fmt.Printf("[-] Minion [%s] desconectado\n", minionID)
	}()

	for {
		respLine, err := reader.ReadString('\n')
		if err != nil {
			break
		}

		var resp CommandResponse
		if err := json.Unmarshal([]byte(respLine), &resp); err == nil {
			select {
			case session.RespChan <- resp:
			default:
			}
		} else {
			fmt.Printf("[Minion %s] Mensaje no estructurado: %s\n", minionID, strings.TrimSpace(respLine))
		}
	}
}

func loadMasterConfig(path string) (MasterConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-master.yaml"
		file, err = os.Open(altPath)
		if err != nil {
			return MasterConfig{}, fmt.Errorf("no se encontró el archivo en '%s' ni en '%s': %v", path, altPath, err)
		}
	}
	defer file.Close()

	cfg := MasterConfig{
		MasterHost:  "0.0.0.0",
		MasterPort:  9000,
		EnrollPort:  9001,
		StateTree:   "/opt/pepper/states",
		PillarRoots: "/opt/pepper/pillars",
	}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), " \"'")

		switch key {
		case "master_host":
			cfg.MasterHost = val
		case "master_port":
			fmt.Sscanf(val, "%d", &cfg.MasterPort)
		case "enroll_port":
			fmt.Sscanf(val, "%d", &cfg.EnrollPort)
		case "state_tree":
			cfg.StateTree = val
		case "pillar_roots":
			cfg.PillarRoots = val
		}
	}
	return cfg, nil
}

func setupMasterPKI(masterHost string) error {
	if err := os.MkdirAll(certDir, 0755); err != nil {
		return err
	}
	caCertPath := filepath.Join(certDir, "ca.crt")
	caKeyPath := filepath.Join(certDir, "ca.key")
	serverCertPath := filepath.Join(certDir, "server.crt")
	serverKeyPath := filepath.Join(certDir, "server.key")

	if _, err := os.Stat(caCertPath); err == nil {
		if _, err := os.Stat(serverCertPath); err == nil {
			return nil
		}
	}

	caPrivKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return err
	}

	caTemplate := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Pepper Root CA", Organization: []string{"Pepper Orchestrator"}},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return err
	}

	os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes}), 0644)
	os.WriteFile(caKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caPrivKey)}), 0600)

	serverPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	serverTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pepper-master"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "pepper-master", "head.age.com", masterHost},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.168.0.251"), net.ParseIP(masterHost)},
	}

	serverBytes, err := x509.CreateCertificate(rand.Reader, &serverTemplate, &caTemplate, &serverPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return err
	}

	os.WriteFile(serverCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverBytes}), 0644)
	os.WriteFile(serverKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(serverPrivKey)}), 0600)
	return nil
}

func handleEnrollmentHTTP(w http.ResponseWriter, r *http.Request) {
	minionID := r.URL.Query().Get("minion_id")
	if minionID == "" {
		minionID = "pepper-minion"
	}

	caCertBytes, _ := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	caKeyBytes, _ := os.ReadFile(filepath.Join(certDir, "ca.key"))

	blockCA, _ := pem.Decode(caKeyBytes)
	caPrivKey, _ := x509.ParsePKCS1PrivateKey(blockCA.Bytes)
	blockCert, _ := pem.Decode(caCertBytes)
	caCert, _ := x509.ParseCertificate(blockCert.Bytes)

	clientPrivKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	clientTemplate := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: minionID},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	clientBytes, _ := x509.CreateCertificate(rand.Reader, &clientTemplate, caCert, &clientPrivKey.PublicKey, caPrivKey)

	type EnrollResponse struct {
		CA   string `json:"ca"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(EnrollResponse{
		CA:   string(caCertBytes),
		Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientBytes})),
		Key:  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(clientPrivKey)})),
	})
}
