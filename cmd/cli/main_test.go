package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSocketPath(t *testing.T) {
	t.Setenv("PEPPER_SOCKET", "")

	// 1. Falls back to default /run/pepper/pepper.sock when no config exists
	if got := resolveSocketPath(filepath.Join(t.TempDir(), "missing.yaml")); got != defaultSocketPath {
		t.Fatalf("expected %s, got %s", defaultSocketPath, got)
	}

	// 2. Reads socket_path from pepper-master.yaml when present
	cfgPath := filepath.Join(t.TempDir(), "pepper-master.yaml")
	if err := os.WriteFile(cfgPath, []byte("socket_path: /custom/pepper.sock\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := resolveSocketPath(cfgPath); got != "/custom/pepper.sock" {
		t.Fatalf("expected /custom/pepper.sock, got %s", got)
	}

	// 3. PEPPER_SOCKET env var overrides config
	t.Setenv("PEPPER_SOCKET", "/env/pepper.sock")
	if got := resolveSocketPath(cfgPath); got != "/env/pepper.sock" {
		t.Fatalf("expected /env/pepper.sock, got %s", got)
	}
}
