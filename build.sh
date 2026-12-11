#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.4.0}"
OUT="dist"
LDFLAGS="-s -w -X main.Version=${VERSION}"

rm -rf "$OUT"
mkdir -p "$OUT/arm64" "$OUT/amd64"

echo "[*] Compilando Pepper v${VERSION}..."

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$LDFLAGS" -o "$OUT/arm64/pepper-master" ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$LDFLAGS" -o "$OUT/arm64/pepper" ./cmd/cli

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "$OUT/amd64/pepper-minion" ./cmd/minion
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "$OUT/amd64/pepper-call" ./cmd/pepper-call

echo "[+] Listo:"
ls -lh "$OUT"/arm64 "$OUT"/amd64
