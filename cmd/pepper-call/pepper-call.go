package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

var Version = "1.0.0"

const defaultConfigPath = "pepper-minion.yaml"

type MinionConfig struct {
	MasterHost string
	MasterPort int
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

type StateStep struct {
	Function string            `json:"function"`
	Arg      string            `json:"arg,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
}

type PlanFetchResponse struct {
	Steps []StateStep `json:"steps,omitempty"`
	Error string      `json:"error,omitempty"`
}

func printHelp() {
	fmt.Printf("Pepper Call v%s - Local/On-Demand Minion Execution Utility\n\n", Version)
	fmt.Println("Usage: pepper-call <function> [argument]")
	fmt.Println("\nOptions:")
	fmt.Println("  -v, --version               Show version and exit")
	fmt.Println("  -h, --help                  Show this help message")
	fmt.Println("\nExamples:")
	fmt.Println("  pepper-call test.ping")
	fmt.Println("  pepper-call test.version")
	fmt.Println("  pepper-call cmd.run \"uname -a\"")
	fmt.Println("  pepper-call state.apply base")
	fmt.Println("  pepper-call state.apply highstate")
	fmt.Println("  pepper-call state.highstate")
}

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "-v", "--version":
		fmt.Printf("pepper-call %s\n", Version)
		return
	case "-h", "--help":
		printHelp()
		return
	}

	cfg := loadMinionConfig(defaultConfigPath)
	function := os.Args[1]
	arg := ""
	if len(os.Args) > 2 {
		arg = strings.Join(os.Args[2:], " ")
	}

	if function == "state.apply" || function == "state.highstate" {
		stateArg := arg
		if function == "state.highstate" || stateArg == "" {
			stateArg = "highstate"
		}

		steps, err := fetchPlanFromMaster(cfg, stateArg)
		if err != nil {
			fmt.Printf("%s:\n  [ERROR] %v\n", cfg.MinionID, err)
			os.Exit(1)
		}

		if len(steps) == 0 {
			fmt.Printf("%s:\n  No states matched in top.pps. Nothing to do.\n", cfg.MinionID)
			return
		}

		fmt.Printf("%s:\n", cfg.MinionID)
		combinedChanges := make(map[string]string)

		for _, step := range steps {
			if step.Args == nil {
				step.Args = make(map[string]string)
			}
			if step.Function == "service.running" && step.Args["watch"] != "" {
				if _, changed := combinedChanges[step.Args["watch"]]; changed {
					step.Args["reload"] = "true"
				}
			}

			resp := executeModule(cfg.MinionID, CommandRequest{
				Target:   cfg.MinionID,
				Function: step.Function,
				Arg:      step.Arg,
				Args:     step.Args,
			})

			if resp.Output != "" {
				for _, line := range strings.Split(resp.Output, "\n") {
					fmt.Printf("  %s\n", line)
				}
			}
			for k, v := range resp.Changes {
				combinedChanges[k] = v
			}
			if resp.Error != "" {
				fmt.Printf("  [ERROR] %s\n", resp.Error)
				os.Exit(1)
			}
		}

		if len(combinedChanges) > 0 {
			fmt.Println("  Changes:")
			for k, v := range combinedChanges {
				fmt.Printf("    %s: %s\n", k, v)
			}
		}
		return
	}

	resp := executeModule(cfg.MinionID, CommandRequest{
		Target:   cfg.MinionID,
		Function: function,
		Arg:      arg,
	})

	fmt.Printf("%s:\n", cfg.MinionID)
	if resp.Output != "" {
		for _, line := range strings.Split(resp.Output, "\n") {
			fmt.Printf("  %s\n", line)
		}
	}
	if resp.Error != "" {
		fmt.Printf("  [ERROR] %s\n", resp.Error)
		os.Exit(1)
	}
}

func fetchPlanFromMaster(cfg MinionConfig, stateArg string) ([]StateStep, error) {
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.CertDir, "client.crt"),
		filepath.Join(cfg.CertDir, "client.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("error loading client certificate: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(cfg.CertDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("error reading ca.crt: %v", err)
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCertBytes)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caCertPool,
		MinVersion:   tls.VersionTLS13,
	}

	masterAddr := fmt.Sprintf("%s:%d", cfg.MasterHost, cfg.MasterPort)
	conn, err := tls.Dial("tcp", masterAddr, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Master at %s: %v", masterAddr, err)
	}
	defer conn.Close()

	reqLine := fmt.Sprintf("FETCH_PLAN:%s|%s|%s\n", cfg.MinionID, strings.Join(cfg.Groups, ","), stateArg)
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		return nil, fmt.Errorf("error sending FETCH_PLAN: %v", err)
	}

	reader := bufio.NewReader(conn)
	respLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("error reading plan from Master: %v", err)
	}

	var planResp PlanFetchResponse
	if err := json.Unmarshal([]byte(respLine), &planResp); err != nil {
		return nil, fmt.Errorf("invalid plan response from Master: %v", err)
	}
	if planResp.Error != "" {
		return nil, fmt.Errorf("%s", planResp.Error)
	}

	return planResp.Steps, nil
}

func loadMinionConfig(path string) MinionConfig {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown-minion"
	}

	cfg := MinionConfig{
		MasterHost: "127.0.0.1",
		MasterPort: 9000,
		MinionID:   hostname,
		Groups:     []string{},
		CertDir:    "/opt/pepper/certs",
	}

	file, err := os.Open(path)
	if err != nil {
		altPath := "/opt/pepper/pepper-minion.yaml"
		file, err = os.Open(altPath)
		if err != nil {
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

func executeModule(minionID string, req CommandRequest) CommandResponse {
	switch req.Function {
	case "test.ping":
		return CommandResponse{
			MinionID: minionID,
			Output:   "True",
		}

	case "test.version":
		return CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("pepper-call %s", Version),
		}

	case "cmd.run":
		if req.Arg == "" {
			return CommandResponse{
				MinionID: minionID,
				Error:    "cmd.run requires a command argument",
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
				Error:    "pkg.installed requires the 'name' argument",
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
				Error:    "No supported package manager found (apt, pacman, dnf, apk)",
			}
		}

		if isInstalled {
			return CommandResponse{
				MinionID: minionID,
				Output:   fmt.Sprintf("Package '%s' is already installed. No changes.", pkgName),
				Changes:  map[string]string{},
			}
		}

		installOut, installErr := installCmd.CombinedOutput()
		if installErr != nil {
			return CommandResponse{
				MinionID: minionID,
				Output:   strings.TrimSpace(string(installOut)),
				Error:    fmt.Sprintf("Failed to install %s: %s", pkgName, installErr.Error()),
			}
		}

		return CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Package '%s' installed successfully.", pkgName),
			Changes:  map[string]string{pkgName: "installed"},
		}

	case "service.running":
		svcName := req.Args["name"]
		if svcName == "" {
			return CommandResponse{
				MinionID: minionID,
				Error:    "service.running requires the 'name' argument",
			}
		}

		shouldReload := req.Args["reload"] == "true"

		checkCmd := exec.Command("systemctl", "is-active", svcName)
		out, err := checkCmd.CombinedOutput()
		isRunning := err == nil && strings.TrimSpace(string(out)) == "active"

		if isRunning && shouldReload {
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
			return CommandResponse{
				MinionID: minionID,
				Error:    "file.managed requires the 'name' argument",
			}
		}

		changed := false
		existingContent, readErr := os.ReadFile(filePath)
		if readErr != nil || string(existingContent) != content {
			dir := filepath.Dir(filePath)
			if err := os.MkdirAll(dir, 0755); err != nil {
				return CommandResponse{
					MinionID: minionID,
					Error:    fmt.Sprintf("Failed to create parent directories for %s: %v", filePath, err),
				}
			}
			if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
				return CommandResponse{
					MinionID: minionID,
					Error:    fmt.Sprintf("Failed to write file %s: %v", filePath, err),
				}
			}
			changed = true
		}

		if modeStr != "" {
			modeVal, err := strconv.ParseUint(modeStr, 8, 32)
			if err != nil {
				return CommandResponse{
					MinionID: minionID,
					Error:    fmt.Sprintf("Invalid file mode '%s': %v", modeStr, err),
				}
			}
			if info, err := os.Stat(filePath); err == nil && info.Mode().Perm() != os.FileMode(modeVal) {
				if err := os.Chmod(filePath, os.FileMode(modeVal)); err != nil {
					return CommandResponse{
						MinionID: minionID,
						Error:    fmt.Sprintf("Failed to chmod %s: %v", filePath, err),
					}
				}
				changed = true
			}
		}

		if owner != "" || group != "" {
			uid, gid := -1, -1
			if owner != "" {
				u, err := user.Lookup(owner)
				if err != nil {
					return CommandResponse{
						MinionID: minionID,
						Error:    fmt.Sprintf("Unknown user '%s': %v", owner, err),
					}
				}
				uid, _ = strconv.Atoi(u.Uid)
			}
			if group != "" {
				g, err := user.LookupGroup(group)
				if err != nil {
					return CommandResponse{
						MinionID: minionID,
						Error:    fmt.Sprintf("Unknown group '%s': %v", group, err),
					}
				}
				gid, _ = strconv.Atoi(g.Gid)
			}
			if err := os.Chown(filePath, uid, gid); err != nil {
				return CommandResponse{
					MinionID: minionID,
					Error:    fmt.Sprintf("Failed to chown %s: %v", filePath, err),
				}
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
		return CommandResponse{
			MinionID: minionID,
			Error:    fmt.Sprintf("Unknown module or function: %s", req.Function),
		}
	}
}
