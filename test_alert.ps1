<#
.SYNOPSIS
    Wysyła testowy alert, test buzzera lub sprawdza status płytki GZEEK ESP32-C3 Cyber-Strażnik Wazuh
    Obsługuje wysyłanie przez sieć HTTP oraz bezpośrednio przez kabel USB (Serial COM).
#>

param(
    [string]$Target = "",
    [string]$Port = "",
    [string]$Action = "warning",
    [string]$Command = "",
    [int]$WaitMs = 2000,
    [string]$Token = "CHANGE_ME_TOKEN",
    [string]$Agent = "serwer-db-01",
    [string]$RuleId = "100002"
)

if ($Command) {
    $Action = $Command
}

Write-Host "=== Tester GZEEK Cyber-Strażnik Wazuh ===" -ForegroundColor Cyan

# Jeśli nie podano ani -Port, ani -Target, najpierw sprawdź tryb sieciowy (wazuh-eyes.local), potem COM:
if (-not $Port -and -not $Target) {
    try {
        $null = Invoke-RestMethod -Uri "http://wazuh-eyes.local/health" -TimeoutSec 2
        $Target = "http://wazuh-eyes.local"
    } catch {
        $ports = [System.IO.Ports.SerialPort]::GetPortNames()
        if ($ports.Count -ge 1) {
            $Port = $ports[0]
        }
    }
}

if ($Port) {
    Write-Host "Wysyłanie komendy [$Action] bezpośrednio przez port $Port (USB)..." -ForegroundColor Yellow
    $sp = New-Object System.IO.Ports.SerialPort $Port, 115200, None, 8, One
    $sp.ReadTimeout = 500
    $sp.WriteTimeout = 1500
    $sp.DtrEnable = $false
    $sp.RtsEnable = $false
    try {
        $sp.Open()
        Start-Sleep -Milliseconds 150
        # Wyczyść zaległy bufor przed wysłaniem komendy
        $null = $sp.ReadExisting()
        $sp.WriteLine($Action)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $WaitMs) {
            try {
                $line = $sp.ReadLine()
                Write-Host "  [ESP32] $line" -ForegroundColor Green
            } catch [System.TimeoutException] {}
        }
        Write-Host "[SUKCES] Komenda '$Action' została wykonana na płytce przez USB!" -ForegroundColor Green
    } catch {
        Write-Error "Błąd komunikacji z portem $Port : $($_.Exception.Message)"
    } finally {
        if ($sp.IsOpen) { $sp.Close() }
    }
    exit 0
}

if (-not $Target) {
    $Target = "http://wazuh-eyes.local"
}
$Target = $Target.TrimEnd('/')
Write-Host "Cel HTTP: $Target"

if ($Action -eq "health") {
    $url = "$Target/health"
    Write-Host "Pobieranie /health z $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 5
        Write-Host "[SUKCES] Odpowiedź z urządzenia:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd połączenia z $($url): $_"
    }
    exit 0
}

if ($Action -eq "beep") {
    $url = "$Target/beep"
    Write-Host "Testowanie buzzera przez $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 5
        Write-Host "[SUKCES] Sygnał testowy wysłany do buzzera:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd wywołania testu buzzera na $($url): $_"
        Write-Host "`nWskazówka: Możesz przetestować buzzer bezpośrednio przez USB:" -ForegroundColor Yellow
        Write-Host "  .\test_alert.ps1 -Port COM3 -Action beep" -ForegroundColor White
    }
    exit 0
}

if ($Action -eq "status" -or $Action -eq "ip") {
    $url = "$Target/api/status"
    Write-Host "Pobieranie statusu z $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 5
        Write-Host "[SUKCES] Status urządzenia:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd pobierania statusu z $($url): $_"
    }
    exit 0
}

if ($Action -eq "diaglog" -or $Action -eq "debug") {
    $url = "$Target/api/debug"
    Write-Host "Pobieranie logów diagnostycznych z $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 5
        Write-Host "[SUKCES] Diagnostyka urządzenia:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd pobierania diagnostyki z $($url): $_"
    }
    exit 0
}

$actionMap = @{
    "vader"   = "vader"
    "happy"   = "happy"
    "details" = "details"
    "sysinfo" = "sysinfo"
    "sys"     = "sysinfo"
    "mute"    = "mute"
    "dismiss" = "dismiss"
    "clear"   = "reset_counter"
    "reset"   = "reset_counter"
    "defcon5" = "reset_counter"
}

if ($actionMap.ContainsKey($Action.ToLower())) {
    $apiAct = $actionMap[$Action.ToLower()]
    $url = "$Target/api/action?action=$apiAct"
    Write-Host "Wykonywanie akcji '$apiAct' przez $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Post -TimeoutSec 5
        Write-Host "[SUKCES] Akcja wykonana:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd wykonania akcji na $($url): $_"
    }
    exit 0
}

if ($Action -match "^vol(?:ume)?\s+(\d+)$") {
    $volVal = [int]$Matches[1]
    $url = "$Target/api/action?action=volume&value=$volVal"
    Write-Host "Ustawianie głośności na $volVal% przez $url ..." -ForegroundColor Yellow
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Post -TimeoutSec 5
        Write-Host "[SUKCES] Głośność ustawiona:" -ForegroundColor Green
        $resp | Format-List
    } catch {
        Write-Error "Błąd ustawiania głośności na $($url): $_"
    }
    exit 0
}

$level = switch ($Action) {
    "warning"  { 8 }
    "critical" { 14 }
    "normal"   { 3 }
    default    { 8 }
}

$payload = @{
    level   = $level
    rule_id = $RuleId
    agent   = $Agent
} | ConvertTo-Json

$headers = @{
    "Content-Type" = "application/json"
    "X-Token"      = $Token
}

$url = "$Target/alert"
Write-Host "Wysyłanie alertu ($Action, level=$level, rule_id=$RuleId, agent=$Agent) na $url ..." -ForegroundColor Yellow

try {
    $response = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $payload -TimeoutSec 5
    Write-Host "[SUKCES] Alert odebrany przez ESP32:" -ForegroundColor Green
    $response | Format-List
} catch {
    Write-Error "Błąd wysyłania alertu na $($url): $_"
    Write-Host "`nPowód błędu sieciowego:" -ForegroundColor Yellow
    Write-Host "  Komputer i płytka ESP32 mogą znajdować się w innych podsieciach lub sieć korporacyjna izoluje klientów Wi-Fi." -ForegroundColor Gray
    Write-Host "`nMożesz natychmiast przetestować oczy i dźwięk bezpośrednio przez kabel USB:" -ForegroundColor Green
    Write-Host "  .\test_alert.ps1 -Port COM3 -Action warning" -ForegroundColor White
    Write-Host "  .\test_alert.ps1 -Port COM3 -Action critical" -ForegroundColor White
    Write-Host "  .\test_alert.ps1 -Port COM3 -Action beep" -ForegroundColor White
}
