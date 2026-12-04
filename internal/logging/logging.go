package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// ParseLevel converts a level name ("debug", "info", "warn", "error") into a slog.Level.
func ParseLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Setup configures the default slog logger to write to stdout and, when logFile is non-empty,
// also append to logFile (creating parent directories if needed). If opening logFile fails,
// it falls back to stdout and logs a warning rather than aborting startup.
func Setup(logFile, logLevel string) func() {
	level := ParseLevel(logLevel)
	var writer io.Writer = os.Stdout
	var openedFile *os.File
	var openErr error

	cleanPath := strings.TrimSpace(logFile)
	if cleanPath != "" {
		dir := filepath.Dir(cleanPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0750); err != nil {
				openErr = fmt.Errorf("failed to create log directory %s: %w", dir, err)
			}
		}
		if openErr == nil {
			f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
			if err != nil {
				openErr = fmt.Errorf("failed to open log file %s: %w", cleanPath, err)
			} else {
				openedFile = f
				writer = io.MultiWriter(os.Stdout, f)
			}
		}
	}

	handler := slog.NewTextHandler(writer, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(handler))

	if openErr != nil {
		slog.Warn("falling back to stdout-only logging", "log_file", cleanPath, "err", openErr)
	} else if openedFile != nil {
		slog.Info("file logging enabled", "log_file", cleanPath, "level", level.String())
	}

	return func() {
		if openedFile != nil {
			_ = openedFile.Close()
		}
	}
}
