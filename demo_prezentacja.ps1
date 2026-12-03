<#
.SYNOPSIS
    Skrypt demonstracyjny (prezentacja wideo) możliwości GZEEK ESP32-C3 Cyber-Strażnik Wazuh.
    Obsługuje tryb sieciowy HTTP (-Target http://wazuh-eyes.local) oraz USB Serial (-Port COM3).
#>

param(
    [string]$Target = "",
    [string]$Port = "COM3",
    [int]$WaitReadMs = 900
)

function Read-AvailableLines {
    param(
        [System.IO.Ports.SerialPort]$SerialPort,
        [int]$DurationMs = 900
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $DurationMs) {
        try {
            $line = $SerialPort.ReadLine()
            if ($line) {
                Write-Host "    [ESP32] $line" -ForegroundColor DarkGray
            }
        } catch [System.TimeoutException] {}
    }
}

$steps = @(
    @{ Cmd = "clear";    Api = "reset_counter"; Sec = 2; Desc = "1/8 Reset licznika i powrót do DEFCON 5" },
    @{ Cmd = "normal";   Api = "dismiss";       Sec = 6; Desc = "2/8 Tryb czuwania (NORMAL - animowane oczy)" },
    @{ Cmd = "sysinfo";  Api = "sysinfo";       Sec = 7; Desc = "3/8 Ekran statusu (Wi-Fi, IP, RSSI, mostek Wazuh)" },
    @{ Cmd = "happy";    Api = "happy";         Sec = 4; Desc = "4/8 Reakcja pozytywna (Happy Eyes ^ _ ^)" },
    @{ Cmd = "warning";  Api = "test_l12";      Sec = 7; Desc = "5/8 Alert ostrzegawczy (Level 12 - Firewall, oczy ANGRY/alert)" },
    @{ Cmd = "details";  Api = "details";       Sec = 6; Desc = "6/8 Ekran szczegółów ostatniego alertu (DETAILS)" },
    @{ Cmd = "critical"; Api = "test_critical"; Sec = 8; Desc = "7/8 Alert krytyczny (Level 14 - Malware, oczy ANGRY + syrena)" },
    @{ Cmd = "clear";    Api = "reset_counter"; Sec = 2; Desc = "8/8 Wyciszenie alarmu i powrót do DEFCON 5" },
    @{ Cmd = "normal";   Api = "dismiss";       Sec = 3; Desc = "    Powrót do trybu czuwania (NORMAL)" }
)

if (-not $Target -and -not $PSBoundParameters.ContainsKey('Port')) {
    try {
        $null = Invoke-RestMethod -Uri "http://wazuh-eyes.local/health" -TimeoutSec 2
        $Target = "http://wazuh-eyes.local"
    } catch {}
}

if ($Target) {
    $Target = $Target.TrimEnd('/')
    Write-Host "=== Prezentacja GZEEK Cyber-Strażnik Wazuh ($Target) ===" -ForegroundColor Cyan
    foreach ($step in $steps) {
        Write-Host "`n[$($step.Api)] $($step.Desc) (pauza $($step.Sec)s)" -ForegroundColor Yellow
        try {
            $resp = Invoke-RestMethod -Uri "$Target/api/action?action=$($step.Api)" -Method Post -TimeoutSec 5
            Write-Host "    [HTTP] OK: $($resp | ConvertTo-Json -Compress)" -ForegroundColor DarkGray
        } catch {
            Write-Warning "Błąd HTTP dla akcji '$($step.Api)': $($_.Exception.Message)"
        }
        Start-Sleep -Seconds $step.Sec
    }
    Write-Host "`n=== Koniec prezentacji ===" -ForegroundColor Green
    exit 0
}

Write-Host "=== Prezentacja GZEEK Cyber-Strażnik Wazuh ($Port) ===" -ForegroundColor Cyan

$sp = New-Object System.IO.Ports.SerialPort $Port, 115200, None, 8, One
$sp.ReadTimeout = 250
$sp.WriteTimeout = 3000
$sp.DtrEnable = $false
$sp.RtsEnable = $false

try {
    $sp.Open()
    Start-Sleep -Milliseconds 300
    $null = $sp.ReadExisting()

    foreach ($step in $steps) {
        Write-Host "`n[$($step.Cmd)] $($step.Desc) (pauza $($step.Sec)s)" -ForegroundColor Yellow
        try {
            $sp.WriteLine($step.Cmd)
        } catch {
            Write-Warning "Błąd zapisu na $Port ($($_.Exception.Message))."
            Write-Host "Wskazówka: Odłącz i podłącz kabel USB-C (reset usbser.sys) albo uruchom prezentację przez Wi-Fi:" -ForegroundColor Cyan
            Write-Host "  .\demo_prezentacja.ps1 -Target http://wazuh-eyes.local" -ForegroundColor White
            break
        }
        Read-AvailableLines -SerialPort $sp -DurationMs $WaitReadMs
        $remMs = ($step.Sec * 1000) - $WaitReadMs
        if ($remMs -gt 0) {
            Read-AvailableLines -SerialPort $sp -DurationMs $remMs
        }
    }
} finally {
    if ($sp.IsOpen) { $sp.Close() }
}

Write-Host "`n=== Koniec prezentacji ===" -ForegroundColor Green
