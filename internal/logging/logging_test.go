package logging

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupFileLoggingAndLevels(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "logs", "pepper.log")

	cleanup := Setup(logPath, "warn")
	slog.Info("should-be-filtered")
	slog.Warn("important-warning", "component", "test")
	slog.Error("critical-error", "code", 500)
	cleanup()

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "should-be-filtered") {
		t.Fatalf("INFO message should have been filtered at warn level:\n%s", content)
	}
	if !strings.Contains(content, "important-warning") || !strings.Contains(content, "critical-error") {
		t.Fatalf("expected warn and error entries in log file, got:\n%s", content)
	}
}

func TestParseLevel(t *testing.T) {
	if ParseLevel("debug") != slog.LevelDebug {
		t.Fatal("expected debug level")
	}
	if ParseLevel("WARN") != slog.LevelWarn {
		t.Fatal("expected warn level")
	}
	if ParseLevel("error") != slog.LevelError {
		t.Fatal("expected error level")
	}
	if ParseLevel("") != slog.LevelInfo {
		t.Fatal("expected default info level")
	}
}
