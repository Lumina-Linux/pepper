// SPDX-License-Identifier: GPL-3.0-or-later
//
// Pepper - Lightweight mTLS 1.3 configuration management and remote execution orchestrator.
// Copyright (C) 2026 Andres Arriegui
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// Package config defines and loads shared configuration for Pepper minion utilities.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Default and fallback locations for the minion YAML configuration file.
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
	CertDir          string         `yaml:"cert_dir"`
	StateLockPath    string         `yaml:"state_lock_path"`
	AllowSelfUpgrade bool           `yaml:"allow_self_upgrade"`
	LogFile          string         `yaml:"log_file"`
	LogLevel         string         `yaml:"log_level"`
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
