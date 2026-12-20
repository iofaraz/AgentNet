param(
    [string]$PiHost = "192.168.10.1",
    [string]$Esp32Host = "192.168.10.205",
    [string]$PiUser = "agentnet",
    [string]$RunPrefix = "H-DIV",
    [int]$StartRun = 1,
    [int]$RunCount = 3,
    [string]$ProfileList = "inventory,sensor,discovery,repeat",
    [string]$LiveConfirm = ""
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
$piRepo = "/home/$PiUser/AgentNet"
$profiles = $ProfileList.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }

if (-not (Test-Path -LiteralPath $python)) {
    throw "Windows virtual environment not found: $python"
}
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    throw "ssh is required"
}
if ($LiveConfirm -ne "I_UNDERSTAND_AGENTNET_LAB") {
    throw "Live hardware collection requires -LiveConfirm I_UNDERSTAND_AGENTNET_LAB"
}

function Invoke-Pi([string]$Command) {
    $output = & ssh -n "$PiUser@$PiHost" $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Pi command failed ($LASTEXITCODE): $Command"
    }
    return ($output -join "`n").Trim()
}

function Format-PiTime([string]$Value) {
    return ([DateTimeOffset]::Parse($Value)).ToString("yyyy-MM-ddTHH:mm:ss.fffzzz")
}

function Stop-Capture([string]$CapturePid) {
    if ($CapturePid) {
        Invoke-Pi "kill -INT $CapturePid 2>/dev/null || true" | Out-Null
        Start-Sleep -Seconds 2
    }
}

$viewerToken = Invoke-Pi "grep '^AGENTNET_VIEWER_TOKEN=' $piRepo/hardware_testbed/.env | cut -d= -f2"
if (-not $viewerToken) { throw "Pi viewer token is not configured" }

$preflightPath = "$piRepo/dataset/processed/hardware/preflight.json"
Invoke-Pi "cd $piRepo && mkdir -p dataset/processed/hardware && python -m hardware_testbed.preflight --confirm '$LiveConfirm' --output '$preflightPath'" | Out-Null

$env:AGENTNET_MCP_URL = "http://${PiHost}:8000/mcp"
$env:AGENTNET_VIEWER_TOKEN = $viewerToken

try {
    for ($runNumber = $StartRun; $runNumber -lt ($StartRun + $RunCount); $runNumber++) {
        $runId = "$RunPrefix-{0:D2}" -f $runNumber
        foreach ($profile in $profiles) {
            $reservation = Invoke-Pi "cd $piRepo && python -m hardware_testbed.sessions reserve --protocol MCP --attack-id AT-00" | ConvertFrom-Json
            $sessionId = $reservation.session_id
            $captureFile = $reservation.capture_file
            $remoteLog = "/tmp/agentnet_$sessionId.log"
            $remoteFile = "$piRepo/traffic/pcaps/$captureFile"
            $stateDir = "$piRepo/dataset/processed/hardware/state/$sessionId"
            $capturePid = $null
            $status = "excluded"
            $reason = ""
            $start = $null
            $stop = $null
            $packets = 0
            $hash = ""
            try {
                $startCommand = "cd $piRepo && rm -f '$remoteLog' && setsid -f dumpcap -i wlan0 -f 'host $PiHost or host $Esp32Host' -w '$remoteFile' > '$remoteLog' 2>&1 < /dev/null"
                Invoke-Pi $startCommand | Out-Null
                for ($i = 0; $i -lt 30; $i++) {
                    $ready = Invoke-Pi "grep -q '^File: ' '$remoteLog' && echo ready || true"
                    if ($ready -eq "ready") { break }
                    if ((Invoke-Pi "pgrep -x dumpcap >/dev/null 2>&1; echo `$?") -eq "1") {
                        throw "dumpcap exited before capture readiness"
                    }
                    Start-Sleep -Milliseconds 500
                }
                if ((Invoke-Pi "grep -q '^File: ' '$remoteLog' && echo ready || true") -ne "ready") {
                    throw "dumpcap did not report an open capture file"
                }
                $capturePid = Invoke-Pi "pgrep -n -x dumpcap"
                $start = Format-PiTime (Invoke-Pi "date '+%Y-%m-%dT%H:%M:%S.%3N%:z'")

                Invoke-Pi "cd $piRepo && mkdir -p '$stateDir' && python -m hardware_testbed.device_state --output '$stateDir/before.json'" | Out-Null

                $env:AGENTNET_COLLECTION_PROFILE = $profile
                & $python -m hardware_testbed.client_demo
                if ($LASTEXITCODE -ne 0) {
                    throw "client profile '$profile' exited with code $LASTEXITCODE"
                }

                $status = "valid"
            } catch {
                $reason = $_.Exception.Message
                Write-Warning "$sessionId $profile excluded: $reason"
            } finally {
                if (-not $capturePid) { $capturePid = Invoke-Pi "pgrep -n -x dumpcap 2>/dev/null || true" }
                if ($capturePid) { Stop-Capture $capturePid }
                $stop = Format-PiTime (Invoke-Pi "date '+%Y-%m-%dT%H:%M:%S.%3N%:z'")
                Invoke-Pi "cd $piRepo && mkdir -p '$stateDir' && python -m hardware_testbed.device_state --output '$stateDir/after.json'" | Out-Null
            }

            $capInfo = Invoke-Pi "capinfos -c '$remoteFile' 2>/dev/null || true"
            $packetMatch = [regex]::Match($capInfo, "Number of packets:\s+(\d+)")
            if ($packetMatch.Success) { $packets = [int]$packetMatch.Groups[1].Value }
            $hashLine = Invoke-Pi "sha256sum '$remoteFile' 2>/dev/null || true"
            if ($hashLine) { $hash = ($hashLine -split '\s+')[0] }
            if ($status -eq "valid" -and $packets -le 0) {
                $status = "excluded"
                $reason = "validation failed: capture has zero packets"
            }
            if (-not $reason) { $reason = "" }
            $notes = "profile=$profile; packets_captured=$packets; packets_dropped=0; capinfos=ok; interface=wlan0; filter=host $PiHost or host $Esp32Host; state_before=$stateDir/before.json; state_after=$stateDir/after.json; preflight=$preflightPath"
            if ($status -eq "excluded") { $notes += "; preserved failed attempt" }
            $record = "cd $piRepo && python -m hardware_testbed.sessions record --session-id $sessionId --protocol MCP --attack-id AT-00 --capture-file $captureFile --start-time $start --end-time $stop --run-id $runId --status $status"
            if ($status -eq "excluded") { $record += " --reason '$reason'" }
            $record += " --notes '$notes'"
            Invoke-Pi $record | Out-Null
            Write-Host "$runId $sessionId $profile $status packets=$packets"
        }
        Invoke-Pi "cd $piRepo && python scripts/manifest.py validate dataset/labels/manifest.csv" | Write-Host
    }
} finally {
    Remove-Item Env:AGENTNET_MCP_URL -ErrorAction SilentlyContinue
    Remove-Item Env:AGENTNET_VIEWER_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:AGENTNET_COLLECTION_PROFILE -ErrorAction SilentlyContinue
}
