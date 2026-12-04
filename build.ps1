param (
    [string]$Version = "1.2.0"
    )

$ErrorActionPreference = "Stop"
$OutDir = "dist"

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path "$OutDir\arm64", "$OutDir\amd64" | Out-Null

$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$LdFlags = "-s -w -X main.Version=$Version"

Write-Host "[*] Compilando Pepper v$Version..." -ForegroundColor Cyan

# --- aarch64 (arm64): Server ---
$env:GOARCH = "arm64"
Write-Host "  -> pepper-master (linux/arm64)"
go build -ldflags="$LdFlags" -o "$OutDir\arm64\pepper-master" ./cmd/master

Write-Host "  -> pepper (linux/arm64)"
go build -ldflags="$LdFlags" -o "$OutDir\arm64\pepper" ./cmd/cli

# # --- x86_64 (amd64): Minions ---
$env:GOARCH = "amd64"
Write-Host "  -> pepper-minion (linux/amd64)"
go build -ldflags="$LdFlags" -o "$OutDir\amd64\pepper-minion" ./cmd/minion

Write-Host "  -> pepper-call (linux/amd64)"
go build -ldflags="$LdFlags" -o "$OutDir\amd64\pepper-call" ./cmd/pepper-call
#
# # Limpiar variables para no ensuciar tu sesión de PowerShell
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
#
Write-Host "`n[+] Listo. Binarios en .\$OutDir\" -ForegroundColor Green
Get-ChildItem -Recurse $OutDir -File | Select-Object FullName, @{Name="MB";Expression={[math]::Round($_.Length/1MB, 2)}}
