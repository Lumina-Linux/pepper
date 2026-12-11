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

package modules

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"pepper/internal/protocol"
)

var validPkgPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:@=_-]*$`)

// parsePackageList extracts and validates package names from pkgs, name, or arg.
func parsePackageList(req protocol.CommandRequest) ([]string, error) {
	rawList := req.Args["pkgs"]
	if rawList == "" {
		rawList = req.Args["name"]
	}
	if rawList == "" {
		rawList = req.Arg
	}
	var pkgs []string
	for _, p := range strings.Split(rawList, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			if !validPkgPattern.MatchString(trimmed) {
				return nil, fmt.Errorf("invalid package name: %q", trimmed)
			}
			pkgs = append(pkgs, trimmed)
		}
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("%s requires 'name' or 'pkgs' argument", req.Function)
	}
	return pkgs, nil
}

// detectPackageManager identifies the host's supported package manager (apt, pacman, dnf, apk).
func detectPackageManager() string {
	switch {
	case lookPathOK("apt-get"):
		return "apt"
	case lookPathOK("pacman"):
		return "pacman"
	case lookPathOK("dnf"):
		return "dnf"
	case lookPathOK("apk"):
		return "apk"
	default:
		return ""
	}
}

// lookPathOK reports whether bin is available on the system PATH.
func lookPathOK(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// isPackageInstalled checks whether pkg is currently installed using pkgMgr.
func isPackageInstalled(pkgMgr, pkg string) bool {
	switch pkgMgr {
	case "apt":
		out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", "--", pkg).CombinedOutput()
		return err == nil && strings.Contains(string(out), "install ok installed")
	case "pacman":
		return exec.Command("pacman", "-Q", "--", pkg).Run() == nil
	case "dnf":
		return exec.Command("rpm", "-q", "--", pkg).Run() == nil
	case "apk":
		return exec.Command("apk", "info", "-e", "--", pkg).Run() == nil
	default:
		return false
	}
}

// getPackageVersion returns the currently installed version string for pkg, if available.
func getPackageVersion(pkgMgr, pkg string) string {
	switch pkgMgr {
	case "apt":
		out, err := exec.Command("dpkg-query", "-W", "-f=${Version}", "--", pkg).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "pacman":
		out, err := exec.Command("pacman", "-Q", "--", pkg).CombinedOutput()
		if err == nil {
			fields := strings.Fields(string(out))
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	case "dnf":
		out, err := exec.Command("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "--", pkg).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "apk":
		out, err := exec.Command("apk", "info", "-e", "--", pkg).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return ""
}

// execPkgInstalled installs any requested packages that are not yet present on the host.
func execPkgInstalled(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	pkgs, err := parsePackageList(req)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	pkgMgr := detectPackageManager()
	if pkgMgr == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "No supported package manager found (apt, pacman, dnf, apk)"}
	}

	var missing []string
	for _, p := range pkgs {
		if !isPackageInstalled(pkgMgr, p) {
			missing = append(missing, p)
		}
	}

	if len(missing) == 0 {
		return protocol.CommandResponse{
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
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would install packages: %s", strings.Join(missing, ", ")),
			Changes:  changes,
		}
	}

	var installCmd *exec.Cmd
	switch pkgMgr {
	case "apt":
		installCmd = exec.Command("apt-get", append([]string{"install", "-y", "--"}, missing...)...)
		installCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "pacman":
		installCmd = exec.Command("pacman", append([]string{"-S", "--noconfirm", "--"}, missing...)...)
	case "dnf":
		installCmd = exec.Command("dnf", append([]string{"install", "-y", "--"}, missing...)...)
	case "apk":
		installCmd = exec.Command("apk", append([]string{"add", "--"}, missing...)...)
	}

	installOut, installErr := installCmd.CombinedOutput()
	if installErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(installOut)),
			Error:    installErr.Error(),
		}
	}

	changes := make(map[string]string, len(missing))
	for _, p := range missing {
		changes[p] = "installed"
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Installed packages: %s", strings.Join(missing, ", ")),
		Changes:  changes,
	}
}

// execPkgRemoved uninstalls any requested packages that are currently present on the host.
func execPkgRemoved(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	pkgs, err := parsePackageList(req)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	pkgMgr := detectPackageManager()
	if pkgMgr == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "No supported package manager found (apt, pacman, dnf, apk)"}
	}

	var present []string
	for _, p := range pkgs {
		if isPackageInstalled(pkgMgr, p) {
			present = append(present, p)
		}
	}

	if len(present) == 0 {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Packages [%s] are already absent. No changes.", strings.Join(pkgs, ", ")),
			Changes:  map[string]string{},
		}
	}

	if testMode {
		changes := make(map[string]string, len(present))
		for _, p := range present {
			changes[p] = "would remove"
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would remove packages: %s", strings.Join(present, ", ")),
			Changes:  changes,
		}
	}

	var removeCmd *exec.Cmd
	switch pkgMgr {
	case "apt":
		removeCmd = exec.Command("apt-get", append([]string{"remove", "-y", "--"}, present...)...)
		removeCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "pacman":
		removeCmd = exec.Command("pacman", append([]string{"-R", "--noconfirm", "--"}, present...)...)
	case "dnf":
		removeCmd = exec.Command("dnf", append([]string{"remove", "-y", "--"}, present...)...)
	case "apk":
		removeCmd = exec.Command("apk", append([]string{"del", "--"}, present...)...)
	}

	out, removeErr := removeCmd.CombinedOutput()
	if removeErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
			Error:    removeErr.Error(),
		}
	}

	changes := make(map[string]string, len(present))
	for _, p := range present {
		changes[p] = "removed"
	}
	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Removed packages: %s", strings.Join(present, ", ")),
		Changes:  changes,
	}
}

// execPkgLatest refreshes package metadata (unless refresh=false) and ensures
// requested packages are installed at their latest available version.
func execPkgLatest(minionID string, req protocol.CommandRequest, testMode bool) protocol.CommandResponse {
	pkgs, err := parsePackageList(req)
	if err != nil {
		return protocol.CommandResponse{MinionID: minionID, Error: err.Error()}
	}

	pkgMgr := detectPackageManager()
	if pkgMgr == "" {
		return protocol.CommandResponse{MinionID: minionID, Error: "No supported package manager found (apt, pacman, dnf, apk)"}
	}

	before := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		if isPackageInstalled(pkgMgr, p) {
			before[p] = getPackageVersion(pkgMgr, p)
		}
	}

	if testMode {
		changes := make(map[string]string, len(pkgs))
		for _, p := range pkgs {
			if before[p] == "" {
				changes[p] = "would install latest"
			} else {
				changes[p] = "would ensure latest"
			}
		}
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("[TEST] Would install/upgrade packages to latest: %s", strings.Join(pkgs, ", ")),
			Changes:  changes,
		}
	}

	// Refresh metadata unless explicitly disabled with refresh: "false".
	if !strings.EqualFold(req.Args["refresh"], "false") {
		switch pkgMgr {
		case "apt":
			u := exec.Command("apt-get", "update", "-qq")
			u.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
			_ = u.Run()
		case "pacman":
			_ = exec.Command("pacman", "-Sy", "--noconfirm").Run()
		case "apk":
			_ = exec.Command("apk", "update").Run()
		}
	}

	var cmd *exec.Cmd
	switch pkgMgr {
	case "apt":
		cmd = exec.Command("apt-get", append([]string{"install", "-y", "--"}, pkgs...)...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "pacman":
		cmd = exec.Command("pacman", append([]string{"-S", "--noconfirm", "--"}, pkgs...)...)
	case "dnf":
		cmd = exec.Command("dnf", append([]string{"upgrade", "-y", "--"}, pkgs...)...)
		// If any package wasn't installed yet, dnf install -y handles both install & upgrade.
		for _, p := range pkgs {
			if before[p] == "" {
				cmd = exec.Command("dnf", append([]string{"install", "-y", "--"}, pkgs...)...)
				break
			}
		}
	case "apk":
		cmd = exec.Command("apk", append([]string{"add", "--upgrade", "--"}, pkgs...)...)
	}

	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   strings.TrimSpace(string(out)),
			Error:    runErr.Error(),
		}
	}

	changes := make(map[string]string)
	for _, p := range pkgs {
		afterVer := getPackageVersion(pkgMgr, p)
		oldVer := before[p]
		if oldVer == "" {
			if afterVer != "" {
				changes[p] = fmt.Sprintf("installed (%s)", afterVer)
			} else {
				changes[p] = "installed"
			}
		} else if afterVer != "" && afterVer != oldVer {
			changes[p] = fmt.Sprintf("%s -> %s", oldVer, afterVer)
		}
	}

	if len(changes) == 0 {
		return protocol.CommandResponse{
			MinionID: minionID,
			Output:   fmt.Sprintf("Packages [%s] are already at the latest version. No changes.", strings.Join(pkgs, ", ")),
			Changes:  map[string]string{},
		}
	}

	return protocol.CommandResponse{
		MinionID: minionID,
		Output:   fmt.Sprintf("Updated packages to latest: %s", strings.Join(pkgs, ", ")),
		Changes:  changes,
	}
}
