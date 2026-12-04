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
	"io"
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

	"gopkg.in/yaml.v3"
)

var Version = "1.1.0"

const (
	configPath = "pepper-master.yaml"
	socketPath = "/tmp/pepper.sock"
)

type MasterConfig struct {
	MasterHost  string   `yaml:"master_host"`
	MasterPort  int      `yaml:"master_port"`
	EnrollPort  int      `yaml:"enroll_port"`
	EnrollToken string   `yaml:"enroll_token"`
	CertDir     string   `yaml:"cert_dir"`
	StateTree   string   `yaml:"state_tree"`
	PillarRoots string   `yaml:"pillar_roots"`
	CertSANs    []string `yaml:"cert_sans"`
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

	if err := setupMasterPKI(cfg); err != nil {
		log.Fatalf("[!] Error setting up Master PKI: %v", err)
	}

	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
			handleEnrollmentHTTP(w, r, cfg)
		})
		enrollAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.EnrollPort)
		fmt.Printf("[*] HTTP CSR Enrollment endpoint active at %s\n", enrollAddr)
		if err := http.ListenAndServe(enrollAddr, mux); err != nil {
			fmt.Printf("[!] Enrollment HTTP server error: %v\n", err)
		}
	}()

	go startControlSocket(cfg)

	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "server.crt"),
		filepath.Join(cfg.CertDir, "server.key"),
	)
	if err != nil {
		log.Fatalf("[!] Error loading server certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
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

func sanitizeMinionID(id string) string {
	clean := filepath.Base(strings.TrimSpace(id))
	if clean == "." || clean == "/" || clean == ".." || strings.Contains(clean, "..") {
		return ""
	}
	return clean
}

func signCSR(cfg MasterConfig, csrPEM []byte, minionID string) ([]byte, error) {
	blockCSR, _ := pem.Decode(csrPEM)
	if blockCSR == nil {
		return nil, fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blockCSR.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	caKeyBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.key"))
	if err != nil {
		return nil, err
	}

	blockCAKey, _ := pem.Decode(caKeyBytes)
	caPrivKey, err := x509.ParsePKCS1PrivateKey(blockCAKey.Bytes)
	if err != nil {
		return nil, err
	}
	blockCACert, _ := pem.Decode(caCertBytes)
	caCert, err := x509.ParseCertificate(blockCACert.Bytes)
	if err != nil {
		return nil, err
	}

	clientTemplate := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: minionID},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	clientBytes, err := x509.CreateCertificate(rand.Reader, &clientTemplate, caCert, csr.PublicKey, caPrivKey)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientBytes}), nil
}

func handleKeyCommand(cfg MasterConfig, req CommandRequest) CommandResponse {
	pendingDir := filepath.Join(cfg.CertDir, "pending")
	acceptedDir := filepath.Join(cfg.CertDir, "accepted")
	os.MkdirAll(pendingDir, 0755)
	os.MkdirAll(acceptedDir, 0755)

	switch req.Function {
	case "key.list":
		var out strings.Builder
		out.WriteString("Accepted Keys:\n")
		if entries, err := os.ReadDir(acceptedDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".crt") {
					out.WriteString("  " + strings.TrimSuffix(e.Name(), ".crt") + "\n")
					count++
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		out.WriteString("Pending Keys:\n")
		if entries, err := os.ReadDir(pendingDir); err == nil {
			count := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".csr") {
					out.WriteString("  " + strings.TrimSuffix(e.Name(), ".csr") + "\n")
					count++
				}
			}
			if count == 0 {
				out.WriteString("  (none)\n")
			}
		}

		return CommandResponse{MinionID: "master", Output: strings.TrimSpace(out.String())}

	case "key.accept":
		id := sanitizeMinionID(req.Arg)
		if id == "" {
			return CommandResponse{MinionID: "master", Error: "key.accept requires a valid minion_id"}
		}
		csrPath := filepath.Join(pendingDir, id+".csr")
		csrPEM, err := os.ReadFile(csrPath)
		if err != nil {
			return CommandResponse{MinionID: "master", Error: fmt.Sprintf("No pending CSR found for '%s'", id)}
		}

		certPEM, err := signCSR(cfg, csrPEM, id)
		if err != nil {
			return CommandResponse{MinionID: "master", Error: fmt.Sprintf("Failed to sign CSR for '%s': %v", id, err)}
		}

		if err := os.WriteFile(filepath.Join(acceptedDir, id+".crt"), certPEM, 0644); err != nil {
			return CommandResponse{MinionID: "master", Error: err.Error()}
		}
		os.Remove(csrPath)
		fmt.Printf("[+] Approved and signed CSR for minion [%s]\n", id)
		return CommandResponse{MinionID: "master", Output: fmt.Sprintf("Key for '%s' accepted and signed.", id)}

	case "key.reject":
		id := sanitizeMinionID(req.Arg)
		if id == "" {
			return CommandResponse{MinionID: "master", Error: "key.reject requires a valid minion_id"}
		}
		removedPending := os.Remove(filepath.Join(pendingDir, id+".csr")) == nil
		removedAccepted := os.Remove(filepath.Join(acceptedDir, id+".crt")) == nil
		if !removedPending && !removedAccepted {
			return CommandResponse{MinionID: "master", Error: fmt.Sprintf("No pending or accepted key found for '%s'", id)}
		}

		// Si el minion está conectado ahorita, le cerramos la puerta en la cara
		minionsMutex.Lock()
		if session, ok := connectedMinions[id]; ok {
			session.Conn.Close()
		}
		minionsMutex.Unlock()

		fmt.Printf("[-] Rejected/removed key for minion [%s]\n", id)
		return CommandResponse{MinionID: "master", Output: fmt.Sprintf("Key for '%s' rejected/removed.", id)}

	default:
		return CommandResponse{MinionID: "master", Error: "Unknown key command: " + req.Function}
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

func deepMergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			if dstMap, exists := dst[k].(map[string]any); exists {
				deepMergeMaps(dstMap, srcMap)
				continue
			}
		}
		dst[k] = v
	}
}

func loadYAMLFileIntoMap(path string, target map[string]any) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		fmt.Printf("[!] Warning: failed to parse pillar %s: %v\n", path, err)
		return
	}
	deepMergeMaps(target, parsed)
}

func loadPillarForMinion(pillarRoots, minionID string, groups []string) map[string]any {
	data := map[string]any{
		"minion_id": minionID,
		"groups":    strings.Join(groups, ","),
	}

	loadYAMLFileIntoMap(filepath.Join(pillarRoots, "common.yaml"), data)
	for _, g := range groups {
		loadYAMLFileIntoMap(filepath.Join(pillarRoots, g+".yaml"), data)
	}
	loadYAMLFileIntoMap(filepath.Join(pillarRoots, minionID+".yaml"), data)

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

func parseTopPPS(content, minionID string, groups []string) ([]string, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return nil, fmt.Errorf("invalid top.pps YAML: %v", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}

	groupSet := make(map[string]bool)
	for _, g := range groups {
		groupSet[g] = true
	}

	var matchedStates []string
	seen := make(map[string]bool)
	mapping := root.Content[0]

	for i := 0; i < len(mapping.Content)-1; i += 2 {
		target := mapping.Content[i].Value
		valNode := mapping.Content[i+1]

		matches := target == "*" || target == minionID
		if !matches && strings.HasPrefix(target, "@") {
			matches = groupSet[strings.TrimPrefix(target, "@")]
		}
		if !matches || valNode.Kind != yaml.SequenceNode {
			continue
		}

		for _, item := range valNode.Content {
			stateName := strings.TrimSpace(item.Value)
			if stateName != "" && !seen[stateName] {
				matchedStates = append(matchedStates, stateName)
				seen[stateName] = true
			}
		}
	}

	return matchedStates, nil
}

func parsePPSManifest(content string) ([]StateStep, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return nil, fmt.Errorf("invalid .pps YAML: %v", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}

	var steps []StateStep
	topMap := root.Content[0]

	for i := 0; i < len(topMap.Content)-1; i += 2 {
		stateBlock := topMap.Content[i+1]
		if stateBlock.Kind != yaml.MappingNode {
			continue
		}

		for j := 0; j < len(stateBlock.Content)-1; j += 2 {
			funcName := stateBlock.Content[j].Value
			argsSeq := stateBlock.Content[j+1]

			args := make(map[string]string)
			if argsSeq.Kind == yaml.SequenceNode {
				for _, item := range argsSeq.Content {
					if item.Kind == yaml.MappingNode && len(item.Content) >= 2 {
						k := item.Content[0].Value
						valNode := item.Content[1]
						if valNode.Kind == yaml.SequenceNode {
							var vals []string
							for _, seqItem := range valNode.Content {
								if v := strings.TrimSpace(seqItem.Value); v != "" {
									vals = append(vals, v)
								}
							}
							args[k] = strings.Join(vals, ",")
						} else {
							args[k] = valNode.Value
						}
					}
				}
			}

			steps = append(steps, StateStep{
				Function: funcName,
				Args:     args,
			})
		}
	}

	return steps, nil
}

func buildStateSteps(cfg MasterConfig, minionID string, groups []string, stateArg string) ([]StateStep, error) {
	pillarData := loadPillarForMinion(cfg.PillarRoots, minionID, groups)

	var stateNames []string
	if stateArg != "" && stateArg != "highstate" {
		stateNames = []string{strings.TrimSuffix(stateArg, ".pps")}
	} else {
		topPath := filepath.Join(cfg.StateTree, "top.pps")
		if topBytes, err := os.ReadFile(topPath); err == nil {
			var err error
			stateNames, err = parseTopPPS(string(topBytes), minionID, groups)
			if err != nil {
				return nil, err
			}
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

		parsedSteps, err := parsePPSManifest(renderedPPS)
		if err != nil {
			return nil, fmt.Errorf("failed to parse state %s: %v", stateName, err)
		}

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

	if strings.HasPrefix(req.Function, "key.") {
		resp := handleKeyCommand(cfg, req)
		json.NewEncoder(cliConn).Encode([]CommandResponse{resp})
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

					if req.Args["test"] == "true" {
						stepArgs["test"] = "true"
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

func handleMinionConnection(conn net.Conn, cfg MasterConfig) {
	remoteAddr := conn.RemoteAddr().String()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		fmt.Printf("[!] mTLS handshake failed from %s: %v\n", remoteAddr, err)
		conn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		conn.Close()
		return
	}

	// La identidad real siempre viene del certificado firmado, nunca del texto plano
	minionID := sanitizeMinionID(state.PeerCertificates[0].Subject.CommonName)
	if minionID == "" {
		fmt.Printf("[!] Rejected minion with invalid certificate CN from %s\n", remoteAddr)
		conn.Close()
		return
	}

	// Verificación de revocación en caliente
	acceptedPath := filepath.Join(cfg.CertDir, "accepted", minionID+".crt")
	if _, err := os.Stat(acceptedPath); os.IsNotExist(err) {
		fmt.Printf("[!] Rejected revoked/unaccepted minion [%s] from %s\n", minionID, remoteAddr)
		conn.Close()
		return
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		return
	}

	cleanLine := strings.TrimSpace(line)

	if strings.HasPrefix(cleanLine, "FETCH_PLAN:") {
		defer conn.Close()
		payload := strings.TrimPrefix(cleanLine, "FETCH_PLAN:")
		parts := strings.SplitN(payload, "|", 3)

		var stateArg string
		var reqGroups []string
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

		// Usamos minionID del certificado, no el que venga en el payload
		steps, err := buildStateSteps(cfg, minionID, reqGroups, stateArg)
		var planResp PlanFetchResponse
		if err != nil {
			planResp.Error = err.Error()
		} else {
			planResp.Steps = steps
		}

		respBytes, _ := json.Marshal(planResp)
		respBytes = append(respBytes, '\n')
		conn.Write(respBytes)
		fmt.Printf("[*] Served rendered plan [%s] for minion [%s] via mTLS (%s)\n", stateArg, minionID, remoteAddr)
		return
	}

	var minionGroups []string
	if strings.HasPrefix(cleanLine, "REGISTER:") {
		regData := strings.TrimSpace(strings.TrimPrefix(cleanLine, "REGISTER:"))
		parts := strings.SplitN(regData, "|", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			for _, g := range strings.Split(parts[1], ",") {
				if cleanG := strings.TrimSpace(g); cleanG != "" {
					minionGroups = append(minionGroups, cleanG)
				}
			}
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
	cfg := MasterConfig{
		MasterHost:  "0.0.0.0",
		MasterPort:  9000,
		EnrollPort:  9001,
		CertDir:     "/opt/pepper/certs",
		StateTree:   "/opt/pepper/states",
		PillarRoots: "/opt/pepper/pillars",
	}

	data, err := os.ReadFile(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-master.yaml"
		data, err = os.ReadFile(altPath)
		if err != nil {
			return cfg, fmt.Errorf("config file not found at '%s' or '%s': %v", path, altPath, err)
		}
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("error parsing master YAML: %v", err)
	}
	return cfg, nil
}

func setupMasterPKI(cfg MasterConfig) error {
	if err := os.MkdirAll(filepath.Join(cfg.CertDir, "pending"), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cfg.CertDir, "accepted"), 0755); err != nil {
		return err
	}

	caCertPath := filepath.Join(cfg.CertDir, "ca.crt")
	caKeyPath := filepath.Join(cfg.CertDir, "ca.key")
	serverCertPath := filepath.Join(cfg.CertDir, "server.crt")
	serverKeyPath := filepath.Join(cfg.CertDir, "server.key")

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

	dnsNames := []string{"localhost", "pepper-master"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1")}

	if cfg.MasterHost != "" && cfg.MasterHost != "0.0.0.0" {
		if ip := net.ParseIP(cfg.MasterHost); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, cfg.MasterHost)
		}
	}
	for _, san := range cfg.CertSANs {
		if ip := net.ParseIP(san); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else if san != "" {
			dnsNames = append(dnsNames, san)
		}
	}

	serverTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pepper-master"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
	}

	serverBytes, err := x509.CreateCertificate(rand.Reader, &serverTemplate, &caTemplate, &serverPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return err
	}

	os.WriteFile(serverCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverBytes}), 0644)
	os.WriteFile(serverKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(serverPrivKey)}), 0600)
	return nil
}

func handleEnrollmentHTTP(w http.ResponseWriter, r *http.Request, cfg MasterConfig) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST method required with CSR body", http.StatusMethodNotAllowed)
		return
	}

	minionID := sanitizeMinionID(r.URL.Query().Get("minion_id"))
	if minionID == "" {
		http.Error(w, "invalid or missing minion_id", http.StatusBadRequest)
		return
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		http.Error(w, "CA not initialized", http.StatusInternalServerError)
		return
	}

	type EnrollResponse struct {
		CA   string `json:"ca"`
		Cert string `json:"cert"`
	}

	// 1. Si el admin ya aprobó este minion con 'pepper key accept', entregamos su cert
	acceptedPath := filepath.Join(cfg.CertDir, "accepted", minionID+".crt")
	if certBytes, err := os.ReadFile(acceptedPath); err == nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(EnrollResponse{
			CA:   string(caCertBytes),
			Cert: string(certBytes),
		})
		return
	}

	csrPEM, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil || len(csrPEM) == 0 {
		http.Error(w, "missing CSR in request body", http.StatusBadRequest)
		return
	}

	// 2. Modo automático: si hay enroll_token configurado y coincide, firmamos al instante
	providedToken := r.Header.Get("X-Pepper-Token")
	if cfg.EnrollToken != "" && providedToken == cfg.EnrollToken {
		certPEM, err := signCSR(cfg, csrPEM, minionID)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid CSR: %v", err), http.StatusBadRequest)
			return
		}
		os.WriteFile(acceptedPath, certPEM, 0644)
		fmt.Printf("[+] Auto-enrolled minion [%s] via valid token\n", minionID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(EnrollResponse{
			CA:   string(caCertBytes),
			Cert: string(certPEM),
		})
		return
	}

	// 3. Modo manual: guardamos el CSR en pending/ y respondemos 202 Accepted
	pendingPath := filepath.Join(cfg.CertDir, "pending", minionID+".csr")
	if _, err := os.Stat(pendingPath); os.IsNotExist(err) {
		if err := os.WriteFile(pendingPath, csrPEM, 0644); err != nil {
			http.Error(w, "failed to store pending CSR", http.StatusInternalServerError)
			return
		}
		fmt.Printf("[*] New CSR from [%s] queued in pending. Run: pepper key accept %s\n", minionID, minionID)
	}

	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte("Enrollment pending admin approval"))
}
