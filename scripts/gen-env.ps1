# Generates .env with cryptographically random local secrets. Does not overwrite unless -Force.
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root '.env'

if ((Test-Path $envFile) -and -not $Force) {
    Write-Host ".env already exists. Use -Force to regenerate (this invalidates existing DB volume credentials)."
    exit 0
}

function New-RandomBytes([int]$n) {
    $b = New-Object byte[] $n
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    return $b
}
function To-Hex([byte[]]$b) { ($b | ForEach-Object { $_.ToString('x2') }) -join '' }

$pgPassword = To-Hex (New-RandomBytes 32)                          # 256 bits, URL-safe
$jwtSecret  = [Convert]::ToBase64String((New-RandomBytes 48))      # 384 bits
$totpKey    = [Convert]::ToBase64String((New-RandomBytes 32))      # AES-256 key for sealed TOTP secrets
$demoPass   = 'Demo-' + (To-Hex (New-RandomBytes 8))               # local-only demo accounts

$content = @"
POSTGRES_DB=ifms
POSTGRES_USER=ifms
POSTGRES_PASSWORD=$pgPassword
JWT_SECRET=$jwtSecret
IFMS_TOTP_KEY=$totpKey
SEED_DEMO_PASSWORD=$demoPass
RUST_LOG=info
"@
[System.IO.File]::WriteAllText($envFile, $content + "`n", (New-Object System.Text.UTF8Encoding $false))
Write-Host "Created $envFile"
Write-Host "Demo accounts password (local only): $demoPass"
