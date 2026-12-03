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
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/template"
	"time"
)

var Version = "1.0.0"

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

type StateStep struct {
	Function string            `json:"function"`
	Arg      string            `json:"arg,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
}

type PlanFetchResponse struct {
	Steps []StateStep `json:"steps,omitempty"`
	Error string      `json:"error,omitempty"`
}

type MinionSession struct {
	ID       string
	Groups   []string
	Conn     net.Conn
	RespChan chan CommandResponse
	WriteMu  sync.Mutex
}

var (
	connectedMinions = make(map[string]*MinionSession)
	minionsMutex     sync.Mutex
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version":
			fmt.Printf("pepper-master %s\n", Version)
			return
		case "-h", "--help":
			fmt.Printf("Pepper Master v%s - Lightweight mTLS 1.3 Orchestrator\n\n", Version)
			fmt.Println("Usage: pepper-master [options]")
			fmt.Println("  -v, --version    Show version and exit")
			fmt.Println("  -h, --help       Show this help message")
			return
		}
	}

	fmt.Printf("[*] Starting Pepper Master v%s (Daemon Mode)...\n", Version)

	cfg, err := loadMasterConfig(configPath)
	if err != nil {
		log.Fatalf("[!] Critical error loading Master configuration: %v", err)
	}

	if err := setupMasterPKI(cfg.MasterHost); err != nil {
		log.Fatalf("[!] Error setting up Master PKI: %v", err)
	}

	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/enroll", handleEnrollmentHTTP)
		enrollAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.EnrollPort)
		fmt.Printf("[*] HTTP Auto-Enrollment endpoint active at %s\n", enrollAddr)
		if err := http.ListenAndServe(enrollAddr, mux); err != nil {
			fmt.Printf("[!] Enrollment HTTP server error: %v\n", err)
		}
	}()

	go startControlSocket(cfg)

	cert, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, "server.crt"),
		filepath.Join(certDir, "server.key"),
	)
	if err != nil {
		log.Fatalf("[!] Error loading server certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		log.Fatalf("[!] Error reading ca.crt: %v", err)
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
		log.Fatalf("[!] Error listening on mTLS port %s: %v", listenAddr, err)
	}
	defer listener.Close()

	fmt.Printf("[*] Pepper Master listening for mTLS connections on %s...\n", listenAddr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("[!] Error accepting mTLS connection: %v\n", err)
			continue
		}
		go handleMinionConnection(conn, cfg)
	}
}

func startControlSocket(cfg MasterConfig) {
	os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalf("[!] Error creating Unix Socket %s: %v", socketPath, err)
	}
	defer l.Close()
	os.Chmod(socketPath, 0660)

	fmt.Printf("[*] CLI control socket active at %s\n", socketPath)

	for {
		cliConn, err := l.Accept()
		if err != nil {
			continue
		}
		go handleCLICommand(cliConn, cfg)
	}
}

func readStateTreeFile(stateTree, rawSource string) (string, error) {
	cleanRel := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rawSource), "pepper://"))
	if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return "", fmt.Errorf("invalid source path: %s", rawSource)
	}
	fullPath := filepath.Join(stateTree, cleanRel)
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return "", fmt.Errorf("failed to read source file %s: %v", fullPath, err)
	}
	return string(data), nil
}

func loadYAMLFlatMap(path string, target map[string]any) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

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
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), " \"'")
		if k != "" {
			target[k] = v
		}
	}
}

func loadPillarForMinion(pillarRoots, minionID string, groups []string) map[string]any {
	data := map[string]any{
		"minion_id": minionID,
		"groups":    strings.Join(groups, ","),
	}

	loadYAMLFlatMap(filepath.Join(pillarRoots, "common.yaml"), data)
	for _, g := range groups {
		loadYAMLFlatMap(filepath.Join(pillarRoots, g+".yaml"), data)
	}
	loadYAMLFlatMap(filepath.Join(pillarRoots, minionID+".yaml"), data)

	return data
}

func renderTemplate(raw string, data map[string]any) (string, error) {
	tmpl, err := template.New("pepper").Option("missingkey=zero").Parse(raw)
	if err != nil {
		return "", fmt.Errorf("template parse error: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("template render error: %v", err)
	}
	return buf.String(), nil
}

func parseTopPPS(content, minionID string, groups []string) []string {
	var matchedStates []string
	seen := make(map[string]bool)

	groupSet := make(map[string]bool)
	for _, g := range groups {
		groupSet[g] = true
	}

	currentMatches := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if !strings.HasPrefix(trimmed, "-") && strings.HasSuffix(trimmed, ":") {
			target := strings.Trim(strings.TrimSuffix(trimmed, ":"), " \"'")
			if target == "*" || target == minionID {
				currentMatches = true
			} else if strings.HasPrefix(target, "@") {
				currentMatches = groupSet[strings.TrimPrefix(target, "@")]
			} else {
				currentMatches = false
			}
			continue
		}

		if strings.HasPrefix(trimmed, "-") && currentMatches {
			stateName := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), " \"'")
			if stateName != "" && !seen[stateName] {
				matchedStates = append(matchedStates, stateName)
				seen[stateName] = true
			}
		}
	}

	return matchedStates
}

func buildStateSteps(cfg MasterConfig, minionID string, groups []string, stateArg string) ([]StateStep, error) {
	pillarData := loadPillarForMinion(cfg.PillarRoots, minionID, groups)

	var stateNames []string
	if stateArg != "" && stateArg != "highstate" {
		stateNames = []string{strings.TrimSuffix(stateArg, ".pps")}
	} else {
		topPath := filepath.Join(cfg.StateTree, "top.pps")
		if topBytes, err := os.ReadFile(topPath); err == nil {
			stateNames = parseTopPPS(string(topBytes), minionID, groups)
			if len(stateNames) == 0 {
				return nil, nil
			}
		} else {
			stateNames = []string{"base"}
		}
	}

	var steps []StateStep
	for _, stateName := range stateNames {
		ppsPath := filepath.Join(cfg.StateTree, stateName+".pps")
		rawContent, err := os.ReadFile(ppsPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read state manifest %s: %v", ppsPath, err)
		}

		renderedPPS, err := renderTemplate(string(rawContent), pillarData)
		if err != nil {
			return nil, fmt.Errorf("failed to render state %s: %v", stateName, err)
		}

		parsedSteps := parsePPSManifest(renderedPPS)
		for _, step := range parsedSteps {
			stepArgs := make(map[string]string, len(step.Args))
			for k, v := range step.Args {
				stepArgs[k] = v
			}

			if step.Function == "file.managed" && stepArgs["source"] != "" {
				fileContent, err := readStateTreeFile(cfg.StateTree, stepArgs["source"])
				if err != nil {
					return nil, err
				}
				if stepArgs["template"] == "true" {
					fileContent, err = renderTemplate(fileContent, pillarData)
					if err != nil {
						return nil, fmt.Errorf("failed to render file %s: %v", stepArgs["source"], err)
					}
				}
				stepArgs["content"] = fileContent
			}

			steps = append(steps, StateStep{
				Function: step.Function,
				Arg:      step.Arg,
				Args:     stepArgs,
			})
		}
	}

	return steps, nil
}

func handleCLICommand(cliConn net.Conn, cfg MasterConfig) {
	defer cliConn.Close()

	var req CommandRequest
	if err := json.NewDecoder(cliConn).Decode(&req); err != nil {
		return
	}

	minionsMutex.Lock()
	var targets []*MinionSession
	isGroupTarget := strings.HasPrefix(req.Target, "@")
	targetGroup := strings.TrimPrefix(req.Target, "@")

	for id, session := range connectedMinions {
		if req.Target == "*" || req.Target == id {
			targets = append(targets, session)
			continue
		}
		if isGroupTarget {
			for _, g := range session.Groups {
				if g == targetGroup {
					targets = append(targets, session)
					break
				}
			}
		}
	}
	minionsMutex.Unlock()

	var results []CommandResponse
	if len(targets) == 0 {
		results = append(results, CommandResponse{
			MinionID: req.Target,
			Error:    "No connected minion matches the target",
		})
		json.NewEncoder(cliConn).Encode(results)
		return
	}

	var wg sync.WaitGroup
	var resultsMu sync.Mutex

	for _, minion := range targets {
		wg.Add(1)
		go func(m *MinionSession) {
			defer wg.Done()

			var combinedOutputs []string
			var combinedChanges = make(map[string]string)
			var stepError string

			var steps []StateStep
			if req.Function == "state.apply" || req.Function == "state.highstate" {
				stateArg := req.Arg
				if req.Function == "state.highstate" {
					stateArg = "highstate"
				}
				var err error
				steps, err = buildStateSteps(cfg, m.ID, m.Groups, stateArg)
				if err != nil {
					stepError = err.Error()
				} else if len(steps) == 0 {
					resultsMu.Lock()
					results = append(results, CommandResponse{
						MinionID: m.ID,
						Output:   "No states matched in top.pps. Nothing to do.",
					})
					resultsMu.Unlock()
					return
				}
			} else {
				steps = append(steps, StateStep{
					Function: req.Function,
					Arg:      req.Arg,
					Args:     req.Args,
				})
			}

			if stepError == "" {
				for _, step := range steps {
					stepArgs := make(map[string]string, len(step.Args))
					for k, v := range step.Args {
						stepArgs[k] = v
					}

					if step.Function == "service.running" && stepArgs["watch"] != "" {
						watchTarget := stepArgs["watch"]
						if _, changed := combinedChanges[watchTarget]; changed {
							stepArgs["reload"] = "true"
						}
					}

					stepReq := CommandRequest{
						Target:   m.ID,
						Function: step.Function,
						Arg:      step.Arg,
						Args:     stepArgs,
					}

					payload, _ := json.Marshal(stepReq)
					payload = append(payload, '\n')

					m.WriteMu.Lock()
					select {
					case <-m.RespChan:
					default:
					}
					_, err := m.Conn.Write(payload)
					m.WriteMu.Unlock()

					if err != nil {
						stepError = fmt.Sprintf("Error sending command [%s]: %v", step.Function, err)
						break
					}

					select {
					case resp := <-m.RespChan:
						if resp.Output != "" {
							combinedOutputs = append(combinedOutputs, resp.Output)
						}
						for k, v := range resp.Changes {
							combinedChanges[k] = v
						}
						if resp.Error != "" {
							stepError = resp.Error
							break
						}
					case <-time.After(120 * time.Second):
						stepError = fmt.Sprintf("Timeout waiting for response on step [%s] (120s)", step.Function)
						break
					}

					if stepError != "" {
						break
					}
				}
			}

			finalResp := CommandResponse{
				MinionID: m.ID,
				Output:   strings.Join(combinedOutputs, "\n"),
				Changes:  combinedChanges,
				Error:    stepError,
			}

			resultsMu.Lock()
			results = append(results, finalResp)
			resultsMu.Unlock()
		}(minion)
	}

	wg.Wait()
	json.NewEncoder(cliConn).Encode(results)
}

func parsePPSManifest(content string) []StateStep {
	var steps []StateStep
	lines := strings.Split(content, "\n")

	var currentFunc string
	var currentArgs map[string]string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if !strings.HasPrefix(trimmed, "-") && strings.HasSuffix(trimmed, ":") {
			potentialFunc := strings.TrimSuffix(trimmed, ":")
			if strings.Contains(potentialFunc, ".") {
				if currentFunc != "" {
					steps = append(steps, StateStep{Function: currentFunc, Args: currentArgs})
				}
				currentFunc = potentialFunc
				currentArgs = make(map[string]string)
			}
			continue
		}

		if strings.HasPrefix(trimmed, "-") && currentFunc != "" {
			parts := strings.SplitN(strings.TrimPrefix(trimmed, "-"), ":", 2)
			if len(parts) == 2 {
				k := strings.TrimSpace(parts[0])
				v := strings.Trim(strings.TrimSpace(parts[1]), " \"'")
				currentArgs[k] = v
			}
		}
	}

	if currentFunc != "" {
		steps = append(steps, StateStep{Function: currentFunc, Args: currentArgs})
	}

	return steps
}

func handleMinionConnection(conn net.Conn, cfg MasterConfig) {
	remoteAddr := conn.RemoteAddr().String()
	reader := bufio.NewReader(conn)

	line, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		return
	}

	cleanLine := strings.TrimSpace(line)

	// Petición de pepper-call: el Master resuelve top.pps, Pillars, templates y archivos source:
	if strings.HasPrefix(cleanLine, "FETCH_PLAN:") {
		defer conn.Close()
		payload := strings.TrimPrefix(cleanLine, "FETCH_PLAN:")
		parts := strings.SplitN(payload, "|", 3)

		var reqID, stateArg string
		var reqGroups []string
		if len(parts) >= 1 {
			reqID = strings.TrimSpace(parts[0])
		}
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			for _, g := range strings.Split(parts[1], ",") {
				if cleanG := strings.TrimSpace(g); cleanG != "" {
					reqGroups = append(reqGroups, cleanG)
				}
			}
		}
		if len(parts) == 3 {
			stateArg = strings.TrimSpace(parts[2])
		}

		steps, err := buildStateSteps(cfg, reqID, reqGroups, stateArg)
		var planResp PlanFetchResponse
		if err != nil {
			planResp.Error = err.Error()
		} else {
			planResp.Steps = steps
		}

		respBytes, _ := json.Marshal(planResp)
		respBytes = append(respBytes, '\n')
		conn.Write(respBytes)
		fmt.Printf("[*] Served rendered plan [%s] for minion [%s] via mTLS (%s)\n", stateArg, reqID, remoteAddr)
		return
	}

	minionID := "unknown"
	var minionGroups []string

	if strings.HasPrefix(cleanLine, "REGISTER:") {
		regData := strings.TrimSpace(strings.TrimPrefix(cleanLine, "REGISTER:"))
		parts := strings.SplitN(regData, "|", 2)
		minionID = strings.TrimSpace(parts[0])
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			for _, g := range strings.Split(parts[1], ",") {
				if cleanG := strings.TrimSpace(g); cleanG != "" {
					minionGroups = append(minionGroups, cleanG)
				}
			}
		}
	} else {
		if state := conn.(*tls.Conn).ConnectionState(); len(state.PeerCertificates) > 0 {
			minionID = state.PeerCertificates[0].Subject.CommonName
		}
	}

	session := &MinionSession{
		ID:       minionID,
		Groups:   minionGroups,
		Conn:     conn,
		RespChan: make(chan CommandResponse, 1),
	}

	minionsMutex.Lock()
	connectedMinions[minionID] = session
	minionsMutex.Unlock()

	fmt.Printf("[+] Minion [%s] (Groups: %v) connected via mTLS 1.3 from %s\n", minionID, minionGroups, remoteAddr)

	defer func() {
		minionsMutex.Lock()
		delete(connectedMinions, minionID)
		minionsMutex.Unlock()
		conn.Close()
		fmt.Printf("[-] Minion [%s] disconnected\n", minionID)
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
			fmt.Printf("[Minion %s] Unstructured message: %s\n", minionID, strings.TrimSpace(respLine))
		}
	}
}

func loadMasterConfig(path string) (MasterConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-master.yaml"
		file, err = os.Open(altPath)
		if err != nil {
			return MasterConfig{}, fmt.Errorf("config file not found at '%s' or '%s': %v", path, altPath, err)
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
