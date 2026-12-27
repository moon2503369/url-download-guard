# Build-Skript: URL- & Download-Wächter als konsolenlose Windows-.exe
# Voraussetzungen:
#   - Python 3.10+ im PATH
#   - pip install -r requirements.txt -r requirements-dev.txt
# Aufruf:  .\build_exe.ps1
# Ausgabe: .\dist\URL-Download-Waechter\URL-Download-Waechter.exe

param(
    [string]$Icon = "",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

# --- Vorbereitung -----------------------------------------------------------
if ($Clean) {
    Write-Host "== Bereinige build/ und dist/ ..." -ForegroundColor Yellow
    if (Test-Path .\build) { Remove-Item .\build -Recurse -Force }
    if (Test-Path .\dist)  { Remove-Item .\dist  -Recurse -Force }
}

Write-Host "== Prüfe PyInstaller ..." -ForegroundColor Cyan
python -m PyInstaller --version | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller nicht gefunden. Bitte ausführen:`n  pip install -r requirements.txt -r requirements-dev.txt"
    exit 1
}

# --- Icon & Assets -----------------------------------------------------------
# Priority: 1) -Icon Parameter, 2) assets/logo.ico im Projektordner, 3) Default
$IconArgs = @()
if ($Icon -and (Test-Path $Icon)) {
    Write-Host "== Icon: $Icon" -ForegroundColor Cyan
    $IconArgs = @("--icon", $Icon)
}
elseif (Test-Path "assets/logo.ico") {
    Write-Host "== Icon: assets/logo.ico (automatisch erkannt)" -ForegroundColor Cyan
    $IconArgs = @("--icon", "assets/logo.ico")
}
else {
    Write-Host "== Kein Icon gefunden, verwende Standard." -ForegroundColor DarkGray
}

# --- Build -------------------------------------------------------------------
Write-Host "== Baue .exe (noconsole) ..." -ForegroundColor Cyan
$PyInstallerArgs = @(
    "--noconsole",
    "--collect-all", "customtkinter",
    "--add-data", "config.example.json;.",
    "--add-data", "assets\logo.ico;assets",
    "--add-data", "assets\bg_minimal.jpeg;assets",
    "--name", "URL-Download-Waechter",
    "--clean"
) + $IconArgs + @("main.py")

python -m PyInstaller @PyInstallerArgs

if ($LASTEXITCODE -ne 0) {
    Write-Host "Build fehlgeschlagen." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "== Fertig!" -ForegroundColor Green
Write-Host "   EXE:        .\dist\URL-Download-Wächter\URL-Download-Wächter.exe" -ForegroundColor Green
Write-Host "   Hinweis:    config.json wird beim ersten Start neben der EXE erzeugt." -ForegroundColor Green
Write-Host "   Wichtig:    Kein Netzwerkzugriff, keine Telemetrie. Lokales Tool." -ForegroundColor Green