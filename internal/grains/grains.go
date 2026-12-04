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

// Package grains collects, formats, and matches host system facts ("grains")
// used for targeting and state template rendering.
package grains

import (
	"fmt"
	"net"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Collect gathers host facts (grains) locally using only the Go standard library
// and /etc/os-release (on Linux), then merges optional custom grains from config.
func Collect(minionID, version string, custom map[string]any) map[string]any {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown"
	}

	g := map[string]any{
		"id":             minionID,
		"hostname":       hostname,
		"kernel":         runtime.GOOS,
		"arch":           runtime.GOARCH,
		"num_cpus":       runtime.NumCPU(),
		"ipv4":           collectIPv4(),
		"os":             runtime.GOOS,
		"os_family":      defaultOSFamily(runtime.GOOS),
		"osrelease":      "",
		"osfullname":     runtime.GOOS,
		"pepper_version": version,
	}

	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			osID, osRelease, osFullName, osFamily := ParseOSRelease(string(raw))
			if osID != "" {
				g["os"] = osID
			}
			if osRelease != "" {
				g["osrelease"] = osRelease
			}
			if osFullName != "" {
				g["osfullname"] = osFullName
			}
			if osFamily != "" {
				g["os_family"] = osFamily
			}
		}
	}

	for k, v := range custom {
		if k == "" || k == "id" {
			continue
		}
		g[k] = v
	}

	return g
}

// defaultOSFamily maps a Go runtime.GOOS value to a Salt-style OS family name
// for non-Linux platforms (or as a fallback when /etc/os-release is unavailable).
func defaultOSFamily(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "darwin":
		return "Darwin"
	case "freebsd", "openbsd", "netbsd":
		return "BSD"
	default:
		return goos
	}
}

// collectIPv4 returns a sorted, deduplicated list of non-loopback IPv4 addresses
// assigned to the host's network interfaces.
func collectIPv4() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var ips []string
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
		}
	}
	sort.Strings(ips)
	return ips
}

// ParseOSRelease parses key=value lines from /etc/os-release into normalized grains.
func ParseOSRelease(content string) (osID, osRelease, osFullName, osFamily string) {
	kv := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		v = strings.Trim(v, `"'`)
		kv[k] = v
	}

	osID = strings.ToLower(kv["ID"])
	osRelease = kv["VERSION_ID"]
	osFullName = kv["PRETTY_NAME"]
	if osFullName == "" {
		osFullName = kv["NAME"]
	}

	idLike := strings.ToLower(kv["ID_LIKE"])
	osFamily = classifyOSFamily(osID, idLike)
	return osID, osRelease, osFullName, osFamily
}

// classifyOSFamily derives a normalized OS family name (such as "Debian",
// "RedHat", "Arch", "Alpine", or "Suse") from /etc/os-release ID and ID_LIKE fields.
func classifyOSFamily(id, idLike string) string {
	combined := id + " " + idLike
	switch {
	case strings.Contains(combined, "debian") || strings.Contains(combined, "ubuntu"):
		return "Debian"
	case strings.Contains(combined, "arch") || strings.Contains(combined, "manjaro"):
		return "Arch"
	case strings.Contains(combined, "alpine"):
		return "Alpine"
	case strings.Contains(combined, "rhel") || strings.Contains(combined, "fedora") || strings.Contains(combined, "centos") || strings.Contains(combined, "rocky") || strings.Contains(combined, "alma"):
		return "RedHat"
	case strings.Contains(combined, "suse") || strings.Contains(combined, "sles"):
		return "Suse"
	case id != "":
		return strings.ToUpper(id[:1]) + id[1:]
	default:
		return "Linux"
	}
}

// Get looks up a grain key (supporting nested dot or colon notation like "custom.role").
func Get(g map[string]any, key string) (any, bool) {
	if g == nil || strings.TrimSpace(key) == "" {
		return nil, false
	}
	if val, ok := g[key]; ok {
		return val, true
	}

	sep := "."
	if strings.Contains(key, ":") && !strings.Contains(key, ".") {
		sep = ":"
	}
	parts := strings.Split(key, sep)
	var current any = g
	for _, part := range parts {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[part]
		if !exists {
			return nil, false
		}
		current = next
	}
	return current, true
}

// FormatValue renders a grain value into human-readable text/YAML.
func FormatValue(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case int, int64, float64, bool:
		return fmt.Sprintf("%v", val)
	default:
		out, err := yaml.Marshal(val)
		if err != nil {
			return fmt.Sprintf("%v", val)
		}
		return strings.TrimSpace(string(out))
	}
}

// Match evaluates a SaltStack-style grain expression like "os:debian",
// "os_family:Debian", or glob patterns like "ipv4:192.168.0.*".
func Match(g map[string]any, expr string) bool {
	expr = strings.TrimPrefix(strings.TrimSpace(expr), "G@")
	idx := strings.IndexByte(expr, ':')
	if idx <= 0 || idx == len(expr)-1 {
		return false
	}
	key := strings.TrimSpace(expr[:idx])
	pattern := strings.TrimSpace(expr[idx+1:])
	if key == "" || pattern == "" {
		return false
	}

	val, ok := Get(g, key)
	if !ok || val == nil {
		return false
	}

	return matchValue(val, pattern)
}

// matchString performs a case-insensitive exact or glob match of candidate against pattern.
func matchString(candidate, pattern string) bool {
	c := strings.ToLower(strings.TrimSpace(candidate))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if c == p {
		return true
	}
	matched, err := path.Match(p, c)
	return err == nil && matched
}

// matchValue checks whether a grain value (scalar or slice) matches the given pattern.
func matchValue(val any, pattern string) bool {
	switch v := val.(type) {
	case string:
		return matchString(v, pattern)
	case []string:
		for _, item := range v {
			if matchString(item, pattern) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range v {
			if matchValue(item, pattern) {
				return true
			}
		}
		return false
	default:
		return matchString(fmt.Sprintf("%v", v), pattern)
	}
}
