<#
.SYNOPSIS
    Wykonuje pełny backup 4 MB pamięci Flash układu ESP32-C3 płytki GZEEK
#>

param(
    [string]$Port = "",
    [int]$Baud = 921600,
    [string]$OutputFile = "gzeek_backup.bin"
)

# Auto-detekcja portu COM, jeśli nie podano
if (-not $Port) {
    try {
        $ports = [System.IO.Ports.SerialPort]::GetPortNames()
        if ($ports.Count -eq 1) {
            $Port = $ports[0]
            Write-Host "Wykryto port COM: $Port" -ForegroundColor Green
        } elseif ($ports.Count -gt 1) {
            Write-Host "Wykryto kilka portów: $($ports -join ', '). Wybierz jeden podając parametr -Port <COMx>." -ForegroundColor Yellow
            $Port = $ports[0]
            Write-Host "Używam domyślnie pierwszego: $Port" -ForegroundColor Gray
        } else {
            # Fallback z rejestru
            $regPort = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DEVICEMAP\SERIALCOMM' -ErrorAction SilentlyContinue | Get-Member -MemberType NoteProperty | Where-Object { $_.Name -like "*USBSER*" -or $_.Name -like "*Serial*" } | Select-Object -First 1)
            if ($regPort) {
                $Port = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DEVICEMAP\SERIALCOMM')."$($regPort.Name)"
                Write-Host "Wykryto port z rejestru: $Port" -ForegroundColor Green
            } else {
                $Port = "COM3"
                Write-Host "Nie wykryto aktywnego portu, używam domyślnego: $Port" -ForegroundColor Yellow
            }
        }
    } catch {
        $Port = "COM3"
    }
}

Write-Host "=== GZEEK ESP32-C3 Flash Backup ===" -ForegroundColor Cyan
Write-Host "Port: $Port"
Write-Host "Baud: $Baud"
Write-Host "Plik wyjściowy: $OutputFile"
Write-Host "Rozmiar odczytu: 0x400000 (4 MB)`n"

# Ustalenie ścieżki do esptool
$esptoolCmd = "esptool.exe"
if (-not (Get-Command $esptoolCmd -ErrorAction SilentlyContinue)) {
    $altPath = "$env:LOCALAPPDATA\Programs\Python\Python312\Scripts\esptool.exe"
    if (Test-Path $altPath) {
        $esptoolCmd = $altPath
    } else {
        Write-Error "Nie znaleziono esptool! Upewnij się, że Python i esptool są zainstalowane."
        exit 1
    }
}

Write-Host "Uruchamianie odczytu pamięci Flash..." -ForegroundColor Yellow
& $esptoolCmd --chip esp32c3 --port $Port --baud $Baud read_flash 0x0 0x400000 $OutputFile

if ($LASTEXITCODE -eq 0 -and (Test-Path $OutputFile)) {
    $size = (Get-Item $OutputFile).Length
    Write-Host "`n[SUKCES] Flash pomyślnie zgrany do $OutputFile ($size bajtów)!`n" -ForegroundColor Green
} else {
    Write-Host "`n[BŁĄD] Odczyt nie powiódł się (kod: $LASTEXITCODE)." -ForegroundColor Red
    Write-Host "Wskazówki:" -ForegroundColor Yellow
    Write-Host "1. Upewnij się, że kabel USB obsługuje transmisję danych (a nie tylko ładowanie)."
    Write-Host "2. Jeśli układ nie wchodzi w tryb bootloadera: przytrzymaj przycisk BOOT (GPIO 9), wciśnij krótko RESET (lub podłącz kabel) i puść BOOT."
    Write-Host "3. Jeśli prędkość 921600 jest zbyt wysoka dla kabla, spróbuj: .\backup_flash.ps1 -Baud 460800 lub 115200"
}
