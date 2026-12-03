<#
.SYNOPSIS
    Kompiluje i opcjonalnie wgrywa firmware wazuh_eyes.ino na ESP32-C3
#>

param(
    [string]$Port = "",
    [switch]$CompileOnly,
    [string]$SketchDir = ""
)

if (-not $SketchDir) {
    $SketchDir = Join-Path $PSScriptRoot "wazuh_eyes"
} elseif (-not (Test-Path $SketchDir)) {
    $cand = Join-Path $PSScriptRoot $SketchDir
    if (Test-Path $cand) { $SketchDir = $cand }
}

# Auto-detekcja portu COM, jesli nie wybrano CompileOnly i nie podano portu
if (-not $CompileOnly -and -not $Port) {
    try {
        $ports = [System.IO.Ports.SerialPort]::GetPortNames()
        if ($ports.Count -ge 1) {
            $Port = $ports[0]
            Write-Host "Wykryto port COM: $Port" -ForegroundColor Green
        } else {
            $regPort = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DEVICEMAP\SERIALCOMM' -ErrorAction SilentlyContinue | Get-Member -MemberType NoteProperty | Where-Object { $_.Name -like "*USBSER*" -or $_.Name -like "*Serial*" } | Select-Object -First 1)
            if ($regPort) {
                $Port = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DEVICEMAP\SERIALCOMM')."$($regPort.Name)"
                Write-Host "Wykryto port z rejestru: $Port" -ForegroundColor Green
            } else {
                $Port = "COM3"
                Write-Host "Nie wykryto portu, uzywam domyslnego: $Port" -ForegroundColor Yellow
            }
        }
    } catch {
        $Port = "COM3"
    }
}

$cliPath = "C:\Program Files\Arduino CLI\arduino-cli.exe"
if (-not (Test-Path $cliPath)) {
    if (Get-Command "arduino-cli" -ErrorAction SilentlyContinue) {
        $cliPath = "arduino-cli"
    } else {
        Write-Error "Nie znaleziono arduino-cli! Zainstaluj Arduino CLI lub uzyj Arduino IDE."
        exit 1
    }
}

# FQBN dla ESP32-C3: Flash DIO 40MHz (zgodne ze sprzetem GZEEK), USB CDC, partycje min_spiffs (1.9MB x 2 OTA)
$FQBN = "esp32:esp32:esp32c3:CDCOnBoot=cdc,FlashFreq=40,FlashMode=dio,FlashSize=4M,PartitionScheme=min_spiffs"

Write-Host "=== Kompilacja firmware dla ESP32-C3 ===" -ForegroundColor Cyan
Write-Host "Szkic: $SketchDir"
Write-Host "FQBN: $FQBN"
if (-not $CompileOnly) {
    Write-Host "Port wgrywania: $Port"
}

Write-Host "`nRozpoczynanie kompilacji..." -ForegroundColor Yellow
& $cliPath compile --fqbn $FQBN $SketchDir

if ($LASTEXITCODE -ne 0) {
    Write-Host "[BLAD] Kompilacja zakonczona bledem (kod: $LASTEXITCODE)!" -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "`n[SUKCES] Kompilacja zakonczona pomyslnie!" -ForegroundColor Green

if ($CompileOnly) {
    Write-Host "Opcja -CompileOnly aktywna, pomijam wgrywanie na plytke." -ForegroundColor Cyan
    exit 0
}

Write-Host "`nWgrywanie firmware na $Port..." -ForegroundColor Yellow
& $cliPath upload -p $Port --fqbn $FQBN $SketchDir

if ($LASTEXITCODE -eq 0) {
    Write-Host "`n[SUKCES] Firmware pomyslnie wgrany na ESP32-C3!" -ForegroundColor Green
    Write-Host "1. ESP32 wystartuje i rozglosi siec AP: GZeek-Wazuh-Setup (192.168.4.1)" -ForegroundColor Cyan
    Write-Host "2. Polacz sie ze smartfona/PC, podaj dane Wi-Fi oraz opcjonalnie X-Token" -ForegroundColor Cyan
    Write-Host "3. Po polaczeniu sprawdz dzialanie: .\test_alert.ps1 -Action health" -ForegroundColor Cyan
} else {
    Write-Host "`n[BLAD] Wgrywanie nie powiodlo sie (kod: $LASTEXITCODE)." -ForegroundColor Red
    Write-Host "Wskazowka: Jesli plytka nie wchodzi automatycznie w tryb wgrywania:" -ForegroundColor Yellow
    Write-Host "  Przytrzymaj przycisk BOOT (GPIO 9), wcisnij krotko RESET (lub odlacz/podlacz USB), pusc BOOT i ponow wgrywanie."
}
