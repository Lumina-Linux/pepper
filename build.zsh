#!/bin/zsh
set -euo pipefail

VERSION="${1:-1.3.2}"
OUT="dist"
LDFLAGS="-s -w -X main.Version=${VERSION}"

rm -rf "$OUT"
mkdir -p "$OUT/arm64" "$OUT/amd64"

echo "[*] Compilando Pepper v${VERSION}..."

## --- aarch64 (arm64): Server ---
echo "  -> pepper-master (linux/arm64)"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$LDFLAGS" -o "$OUT/arm64/pepper-master" ./cmd/master

echo "  -> pepper (linux/arm64)"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$LDFLAGS" -o "$OUT/arm64/pepper" ./cmd/cli

## --- x86_64 (amd64): Minions ---
echo "  -> pepper-minion (linux/amd64)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "$OUT/amd64/pepper-minion" ./cmd/minion

echo "  -> pepper-call (linux/amd64)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "$OUT/amd64/pepper-call" ./cmd/pepper-call

echo "\n[+] Listo. Binarios en ./${OUT}/"
ls -lh "$OUT/arm64" "$OUT/amd64"
