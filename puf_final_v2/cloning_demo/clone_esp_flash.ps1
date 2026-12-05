<#
.SYNOPSIS
  Helper to clone ESP1's firmware/flash or helper data + config onto ESP2 (the clone)
  for demonstrating why SRAM-PUF cloning fails.

.EXAMPLES
  # 1) Dump full 4MB flash from ESP1 (requires esptool):
  .\clone_esp_flash.ps1 -Action dump -Port COM5 -OutFile esp1_full_flash.bin

  # 2) Flash ESP1's exact image onto ESP2:
  .\clone_esp_flash.ps1 -Action flash -Port COM6 -InFile esp1_full_flash.bin

  # 3) Or clone helper_data.json + settings over serial (no esptool required).
  #    The password argument can remain in shell history; use this only in a private lab session:
  .\clone_esp_flash.ps1 -Action clone-helper -Port COM6 -HelperJson ..\helper_data.json -DeviceId esp32-001 -Ssid "MyWiFi" -Password "MyPass" -Server "https://192.168.1.10:5000"
#>
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("dump", "flash", "clone-helper")]
    [string]$Action,

    [Parameter(Mandatory=$true)]
    [string]$Port,

    [string]$OutFile = "esp1_full_flash.bin",
    [string]$InFile = "esp1_full_flash.bin",
    [string]$FlashSize = "0x400000",
    [int]$Baud = 460800,

    [string]$HelperJson = "",
    [string]$DeviceId = "esp32-001",
    [string]$Ssid = "",
    [string]$Password = "",
    [string]$Server = ""
)

$ErrorActionPreference = "Stop"

function Find-Esptool {
    $cmd = Get-Command esptool.py -ErrorAction SilentlyContinue
    if ($cmd) { return @{ Exe = $cmd.Source; Args = @() } }
    $cmd = Get-Command esptool -ErrorAction SilentlyContinue
    if ($cmd) { return @{ Exe = $cmd.Source; Args = @() } }
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) {
        & python -m esptool version *> $null
        if ($LASTEXITCODE -eq 0) { return @{ Exe = "python"; Args = @("-m", "esptool") } }
    }
    throw "esptool not found. Install it with 'pip install esptool' or use -Action clone-helper."
}

if ($Action -eq "dump") {
    $tool = Find-Esptool
    Write-Host "Dumping $FlashSize bytes from $Port to $OutFile ..." -ForegroundColor Cyan
    $cmdArgs = $tool.Args + @("--chip", "esp32", "--port", $Port, "--baud", $Baud, "read_flash", "0x0", $FlashSize, $OutFile)
    & $tool.Exe @cmdArgs
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Done: saved $OutFile. Now unplug ESP1, plug ESP2, and run -Action flash." -ForegroundColor Green
    }
    exit $LASTEXITCODE
}

if ($Action -eq "flash") {
    if (-not (Test-Path $InFile)) { throw "File not found: $InFile" }
    $tool = Find-Esptool
    Write-Host "Flashing $InFile onto second board ESP2 on $Port ..." -ForegroundColor Yellow
    $cmdArgs = $tool.Args + @("--chip", "esp32", "--port", $Port, "--baud", $Baud, "write_flash", "0x0", $InFile)
    & $tool.Exe @cmdArgs
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Flash written. Cold-boot ESP2 and record the actual PUF key reconstruction and authentication outcome." -ForegroundColor Green
    }
    exit $LASTEXITCODE
}

if ($Action -eq "clone-helper") {
    if (-not (Test-Path $HelperJson)) { throw "helper_data.json not found: $HelperJson" }
    $h = Get-Content $HelperJson -Raw | ConvertFrom-Json
    $lines = @(
        "HELPER $($h.t) $($h.helper_bits) $($h.salt) $($h.key_check) $($h.info)"
    )
    if ($Ssid)     { $lines += "CFG ssid $Ssid" }
    if ($Password) { $lines += "CFG pass $Password" }
    if ($Server)   { $lines += "CFG server $Server" }
    if ($DeviceId) { $lines += "CFG device $DeviceId" }
    $lines += "CFG mode run"
    $lines += "CFG registered 1"

    $sp = New-Object System.IO.Ports.SerialPort $Port, 115200, None, 8, One
    $sp.ReadTimeout = 1000
    $sp.Open()
    try {
        Start-Sleep -Milliseconds 500
        foreach ($l in $lines) {
            if ($l -like "CFG pass *") { Write-Host ">> CFG pass [redacted]" -ForegroundColor Cyan }
            else { Write-Host ">> $l" -ForegroundColor Cyan }
            $sp.WriteLine($l)
            Start-Sleep -Milliseconds 300
            while ($sp.BytesToRead -gt 0) {
                Write-Host ("<< " + $sp.ReadLine().Trim())
            }
        }
        Write-Host "Helper data sent. Cold-boot ESP2 and record the actual PUF key reconstruction and authentication outcome." -ForegroundColor Green
    }
    finally {
        $sp.Close()
    }
}
