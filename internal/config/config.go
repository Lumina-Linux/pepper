package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const DefaultMinionConfigPath = "pepper-minion.yaml"
const FallbackMinionConfigPath = "/opt/pepper/pepper-minion.yaml"

// MinionConfig holds configuration shared by pepper-minion and pepper-call.
type MinionConfig struct {
	MasterHost   string         `yaml:"master_host"`
	MasterPort   int            `yaml:"master_port"`
	EnrollURL    string         `yaml:"enroll_url"`
	EnrollToken  string         `yaml:"enroll_token"`
	MasterFinger string         `yaml:"master_finger"`
	MinionID     string         `yaml:"minion_id"`
	Groups       []string       `yaml:"groups"` // Deprecated: groups are now resolved authoritatively on the Master.
	Grains       map[string]any `yaml:"grains"` // Optional custom host facts (grains) reported to Master for templates & G@ targeting.
	CertDir      string         `yaml:"cert_dir"`
	LogFile      string         `yaml:"log_file"`
	LogLevel     string         `yaml:"log_level"`
}

// LoadMinionConfig loads pepper-minion.yaml from path or /opt/pepper/pepper-minion.yaml,
// falling back to sensible defaults if neither exists.
func LoadMinionConfig(path string) MinionConfig {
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
		data, err = os.ReadFile(FallbackMinionConfigPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Warning: Neither %s nor %s found. Using defaults (ID: %s)\n", path, FallbackMinionConfigPath, cfg.MinionID)
			return cfg
		}
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Warning: failed to parse minion YAML: %v\n", err)
	}
	return cfg
}
