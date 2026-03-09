<#
.SYNOPSIS
    Test-BYOVD.ps1 - BYOVD Detection Validation Framework
.DESCRIPTION
    Tests your security stack against Bring Your Own Vulnerable Driver attacks.
    Pulls driver intel from LOLDrivers.io and tests five defensive layers
    without ever loading or exploiting a driver.

    MITRE: T1068, T1562.001, T1014, T1543.003
    Actors: RansomHub, BlackByte, Play, BianLian, Medusa, Scattered Spider, Lazarus
    Source: https://loldrivers.io/
.PARAMETER Mode
    audit    - Check system posture only (safe for production)
    scan     - Scan for vulnerable drivers on disk
    simulate - Attempt sc.exe create to test detection (requires admin)
    full     - All of the above
.PARAMETER DriverList
    top20, ransomware, apt, edrkiller, all, or custom
.PARAMETER CustomDrivers
    Array of driver filenames when DriverList = custom
.PARAMETER OutputDir
    Results directory. Default: .\BYOVD_Results
.PARAMETER SkipOnlineCheck
    Skip LOLDrivers.io catalog fetch
.EXAMPLE
    .\Test-BYOVD.ps1 -Mode audit
.EXAMPLE
    .\Test-BYOVD.ps1 -Mode full -DriverList edrkiller
#>
[CmdletBinding()]
param(
    [ValidateSet("audit","simulate","full","scan")]
    [string]$Mode = "full",
    [ValidateSet("top20","ransomware","apt","edrkiller","all","custom")]
    [string]$DriverList = "edrkiller",
    [string[]]$CustomDrivers = @(),
    [string]$OutputDir = ".\BYOVD_Results",
    [switch]$SkipOnlineCheck,
    [switch]$HTMLReport
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$RunID = [guid]::NewGuid().ToString().Substring(0,8)

# --- Banner ---
Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Red
Write-Host "   BYOVD Detection Validation Framework v2.0" -ForegroundColor Red
Write-Host "   Bring Your Own Vulnerable Driver - Defense Testing" -ForegroundColor Red
Write-Host "   Source: https://loldrivers.io/" -ForegroundColor DarkGray
Write-Host "  ============================================================" -ForegroundColor Red
Write-Host "   Run ID: $RunID | Mode: $Mode | Drivers: $DriverList" -ForegroundColor Yellow
Write-Host "   Timestamp: $Timestamp | Host: $env:COMPUTERNAME" -ForegroundColor Yellow
Write-Host ""

# --- Admin check ---
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -in @("simulate","full") -and -not $IsAdmin) {
    Write-Host "  [!] WARNING: simulate/full modes need admin. Service tests will be skipped." -ForegroundColor Yellow
    Write-Host ""
}

# --- Output directory ---
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

# ============================================================================
# RESULTS COLLECTOR
# ============================================================================
$Script:Results = New-Object System.Collections.ArrayList

function Add-TestResult {
    param(
        [string]$Layer,
        [string]$TestName,
        [string]$Target,
        [string]$Result,
        [string]$Detail,
        [string]$Severity = "Medium"
    )

    $entry = New-Object PSObject -Property @{
        Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        RunID     = $RunID
        Layer     = $Layer
        TestName  = $TestName
        Target    = $Target
        Result    = $Result
        Severity  = $Severity
        Detail    = $Detail
        Hostname  = $env:COMPUTERNAME
    }
    $Script:Results.Add($entry) | Out-Null

    switch ($Result) {
        "PASS"       { $c = "Green" }
        "BLOCKED"    { $c = "Green" }
        "DETECTED"   { $c = "Green" }
        "FAIL"       { $c = "Red" }
        "UNDETECTED" { $c = "Red" }
        "WARN"       { $c = "Yellow" }
        default      { $c = "Cyan" }
    }
    Write-Host "  [$Layer] $TestName " -NoNewline
    Write-Host "$Result" -ForegroundColor $c -NoNewline
    Write-Host " | $Detail"
}

# ============================================================================
# DRIVER INTEL DATABASE
# ============================================================================
$DriverIntel = @(
    @{ Name="RTCore64.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="MSI Afterburner"; CVE="CVE-2019-16098"; Actors="BlackByte, Scattered Spider, RansomHub"; Cap="Arbitrary kernel memory R/W"; Desc="Most widely abused BYOVD driver. Used to zero out EDR kernel callbacks." }
    @{ Name="procexp152.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Microsoft Sysinternals"; CVE="N/A"; Actors="AuKill, Medusa"; Cap="Process termination via kernel"; Desc="Process Explorer driver abused by AuKill to terminate EDR processes." }
    @{ Name="zamguard64.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Zemana"; CVE="N/A"; Actors="RansomHub EDRKillShifter, Play, BianLian"; Cap="Process termination, kernel memory"; Desc="Zemana driver abused by EDRKillShifter. Shared across multiple ransomware affiliates." }
    @{ Name="zam64.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Zemana"; CVE="N/A"; Actors="Terminator tool"; Cap="Process termination"; Desc="Zemana driver variant used by Terminator EDR killer." }
    @{ Name="KApcHelper_x64.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Unknown"; CVE="N/A"; Actors="Multiple ransomware groups"; Cap="APC-based process killing"; Desc="Uses Asynchronous Procedure Calls to terminate protected processes." }
    @{ Name="iqvw64e.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Intel"; CVE="CVE-2015-2291"; Actors="Scattered Spider"; Cap="Arbitrary kernel memory R/W"; Desc="Intel diagnostic driver widely abused for kernel memory access." }
    @{ Name="mhyprot2.sys"; Cat="edrkiller"; Risk="HIGH"; Vendor="miHoYo (Genshin Impact)"; CVE="N/A"; Actors="Documented abuse"; Cap="Process termination, memory R/W"; Desc="Game anti-cheat driver abused for EDR killing." }
    @{ Name="prokiller64.sys"; Cat="edrkiller"; Risk="CRITICAL"; Vendor="Purpose-built"; CVE="N/A"; Actors="Ransomware affiliates"; Cap="Process termination"; Desc="Purpose-built process killing driver." }
    @{ Name="gdrv.sys"; Cat="edrkiller"; Risk="HIGH"; Vendor="Gigabyte"; CVE="CVE-2018-19320"; Actors="RobbinHood ransomware"; Cap="Arbitrary kernel memory R/W"; Desc="Gigabyte driver used by RobbinHood to disable driver signature enforcement." }
    @{ Name="dbutil_2_3.sys"; Cat="apt"; Risk="CRITICAL"; Vendor="Dell"; CVE="CVE-2021-21551"; Actors="Lazarus Group"; Cap="Kernel memory R/W, code exec"; Desc="Dell BIOS utility driver exploited by Lazarus Group." }
    @{ Name="DBUtilDrv2.sys"; Cat="apt"; Risk="HIGH"; Vendor="Dell"; CVE="CVE-2021-21551"; Actors="Lazarus Group"; Cap="Kernel memory R/W"; Desc="Newer Dell BIOS utility driver, same vulnerability class." }
    @{ Name="hw.sys"; Cat="apt"; Risk="HIGH"; Vendor="Marvin Test Solutions"; CVE="N/A"; Actors="Multiple APTs"; Cap="Physical memory access"; Desc="Hardware diagnostics driver providing direct physical memory access." }
    @{ Name="winio64.sys"; Cat="apt"; Risk="HIGH"; Vendor="WinIO"; CVE="N/A"; Actors="InvisiMole APT"; Cap="I/O port, physical memory"; Desc="Used by InvisiMole for UEFI-level persistence." }
    @{ Name="AsrDrv106.sys"; Cat="top20"; Risk="HIGH"; Vendor="ASRock"; CVE="CVE-2020-15368"; Actors="Various"; Cap="Physical memory R/W, MSR"; Desc="ASRock motherboard utility driver." }
    @{ Name="WinRing0x64.sys"; Cat="top20"; Risk="MEDIUM"; Vendor="OpenLibSys"; CVE="N/A"; Actors="Cryptominers, APTs"; Cap="I/O, MSR, physical memory"; Desc="Open-source hardware access library driver." }
    @{ Name="AsIO64.sys"; Cat="top20"; Risk="MEDIUM"; Vendor="ASUS"; CVE="N/A"; Actors="Various"; Cap="Physical memory access"; Desc="ASUS system utility driver." }
    @{ Name="LenovoDiagnosticsDriver.sys"; Cat="top20"; Risk="HIGH"; Vendor="Lenovo"; CVE="CVE-2022-3699"; Actors="Various"; Cap="Kernel memory R/W"; Desc="Lenovo diagnostics driver. Most-visited on LOLDrivers.io." }
    @{ Name="speedfan.sys"; Cat="top20"; Risk="MEDIUM"; Vendor="SpeedFan"; CVE="N/A"; Actors="Various"; Cap="MSR, I/O port"; Desc="Fan control utility driver with hardware access." }
    @{ Name="Sense5Ext.sys"; Cat="top20"; Risk="MEDIUM"; Vendor="Unknown"; CVE="N/A"; Actors="Various"; Cap="Kernel primitives"; Desc="Driver cataloged in LOLDrivers with known vulnerabilities." }
    @{ Name="TDSS.sys"; Cat="ransomware"; Risk="CRITICAL"; Vendor="Malicious"; CVE="N/A"; Actors="TDL/TDSS rootkit"; Cap="Full rootkit"; Desc="Known malicious rootkit driver. Should be immediately blocked." }
)

# --- Select drivers ---
switch ($DriverList) {
    "edrkiller"  { $SelectedDrivers = $DriverIntel | Where-Object { $_.Cat -eq "edrkiller" } }
    "ransomware" { $SelectedDrivers = $DriverIntel | Where-Object { $_.Cat -in @("edrkiller","ransomware") } }
    "apt"        { $SelectedDrivers = $DriverIntel | Where-Object { $_.Cat -eq "apt" } }
    "top20"      { $SelectedDrivers = $DriverIntel | Select-Object -First 20 }
    "all"        { $SelectedDrivers = $DriverIntel }
    "custom"     { $SelectedDrivers = $DriverIntel | Where-Object { $CustomDrivers -contains $_.Name } }
}

Write-Host "  [*] Selected $($SelectedDrivers.Count) drivers for testing" -ForegroundColor Yellow
Write-Host ""

# ============================================================================
# LAYER 1: SYSTEM POSTURE
# ============================================================================
function Test-SystemPosture {
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [LAYER 1] SYSTEM POSTURE - Preventive Controls" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    # HVCI
    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction Stop
        if ($dg.SecurityServicesRunning -contains 2) {
            Add-TestResult "POSTURE" "HVCI (Memory Integrity)" "DeviceGuard" "PASS" "HVCI is ENABLED"
        }
        else {
            Add-TestResult "POSTURE" "HVCI (Memory Integrity)" "DeviceGuard" "FAIL" "HVCI is DISABLED - vulnerable drivers can load unrestricted" "Critical"
        }
    }
    catch {
        Add-TestResult "POSTURE" "HVCI (Memory Integrity)" "DeviceGuard" "WARN" "Cannot determine HVCI status"
    }

    # Vulnerable Driver Blocklist
    $blocklistPath = Join-Path $env:SystemRoot "System32\CodeIntegrity\driversipolicy.p7b"
    if (Test-Path $blocklistPath) {
        $lastWrite = (Get-Item $blocklistPath).LastWriteTime
        Add-TestResult "POSTURE" "MS Vulnerable Driver Blocklist" "driversipolicy.p7b" "PASS" "Blocklist policy present (updated: $lastWrite)" "Critical"
    }
    else {
        try {
            $ciConfig = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -ErrorAction Stop
            if ($ciConfig.VulnerableDriverBlocklistEnable -eq 1) {
                Add-TestResult "POSTURE" "MS Vulnerable Driver Blocklist" "Registry" "PASS" "Blocklist enabled via registry" "Critical"
            }
            else {
                Add-TestResult "POSTURE" "MS Vulnerable Driver Blocklist" "Registry" "FAIL" "Blocklist DISABLED - known vulnerable drivers can load" "Critical"
            }
        }
        catch {
            Add-TestResult "POSTURE" "MS Vulnerable Driver Blocklist" "System" "WARN" "Cannot determine blocklist status" "Critical"
        }
    }

    # Secure Boot
    try {
        $sb = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($sb) {
            Add-TestResult "POSTURE" "Secure Boot" "UEFI" "PASS" "Secure Boot is ENABLED"
        }
        else {
            Add-TestResult "POSTURE" "Secure Boot" "UEFI" "FAIL" "Secure Boot is DISABLED" "High"
        }
    }
    catch {
        Add-TestResult "POSTURE" "Secure Boot" "UEFI" "WARN" "Cannot check (may not be UEFI)"
    }

    # Test signing
    try {
        $bcdOut = bcdedit /enum "{current}" 2>&1 | Out-String
        if ($bcdOut -match "testsigning\s+Yes") {
            Add-TestResult "POSTURE" "Driver Signature Enforcement" "bcdedit" "FAIL" "TEST SIGNING IS ON - unsigned drivers can load!" "Critical"
        }
        else {
            Add-TestResult "POSTURE" "Driver Signature Enforcement" "bcdedit" "PASS" "Test signing is OFF"
        }
    }
    catch {
        Add-TestResult "POSTURE" "Driver Signature Enforcement" "bcdedit" "WARN" "Cannot check (requires admin)"
    }

    # WDAC
    try {
        $dg2 = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction Stop
        if ($dg2.CodeIntegrityPolicyEnforcementStatus -eq 2) {
            Add-TestResult "POSTURE" "WDAC Policy" "DeviceGuard" "PASS" "WDAC is in ENFORCEMENT mode" "High"
        }
        elseif ($dg2.CodeIntegrityPolicyEnforcementStatus -eq 1) {
            Add-TestResult "POSTURE" "WDAC Policy" "DeviceGuard" "WARN" "WDAC is in AUDIT mode only" "High"
        }
        else {
            Add-TestResult "POSTURE" "WDAC Policy" "DeviceGuard" "FAIL" "No WDAC policy active" "High"
        }
    }
    catch {
        Add-TestResult "POSTURE" "WDAC Policy" "DeviceGuard" "WARN" "Cannot query WDAC status"
    }

    # Sysmon
    $sysmonSvc = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
    if ($sysmonSvc -and $sysmonSvc.Status -eq "Running") {
        Add-TestResult "POSTURE" "Sysmon" "Service" "PASS" "Sysmon running - Event ID 6 (DriverLoad) available"
    }
    else {
        Add-TestResult "POSTURE" "Sysmon" "Service" "FAIL" "Sysmon NOT running - no driver load telemetry via Event 6" "High"
    }

    # EDR detection
    $edrMap = @{
        "csfalconservice" = "CrowdStrike Falcon"
        "SentinelAgent"   = "SentinelOne"
        "MsSense"         = "Defender for Endpoint"
        "cb"              = "Carbon Black"
        "cyserver"        = "Cortex XDR"
        "elastic-agent"   = "Elastic Agent"
        "SophosHealth"    = "Sophos"
    }
    $foundEDR = $false
    foreach ($procName in $edrMap.Keys) {
        $p = Get-Process -Name $procName -ErrorAction SilentlyContinue
        if ($p) {
            Add-TestResult "POSTURE" "EDR Agent" $edrMap[$procName] "INFO" "Detected (PID: $($p.Id))"
            $foundEDR = $true
        }
    }
    if (-not $foundEDR) {
        Add-TestResult "POSTURE" "EDR Agent" "None found" "WARN" "No recognized EDR detected" "High"
    }
}

# ============================================================================
# LAYER 2: SCAN FOR EXISTING VULNERABLE DRIVERS
# ============================================================================
function Test-ExistingDrivers {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [LAYER 2] DRIVER SCAN - Known-vulnerable drivers on disk" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    $searchPaths = @(
        (Join-Path $env:SystemRoot "System32\drivers"),
        (Join-Path $env:SystemRoot "System32"),
        (Join-Path $env:SystemRoot "Temp"),
        $env:TEMP
    )

    $foundAny = $false
    foreach ($sp in $searchPaths) {
        if (-not (Test-Path $sp)) { continue }
        foreach ($drv in $SelectedDrivers) {
            $fp = Join-Path $sp $drv.Name
            if (Test-Path $fp) {
                $hash = ""
                try { $hash = (Get-FileHash -Path $fp -Algorithm SHA256).Hash } catch { $hash = "UNABLE_TO_HASH" }
                Add-TestResult "SCAN" "Vuln Driver On Disk" $fp "FAIL" "FOUND! SHA256: $hash | CVE: $($drv.CVE)" "Critical"
                $foundAny = $true
            }
        }
    }

    # Check running services
    foreach ($drv in $SelectedDrivers) {
        $svcName = [System.IO.Path]::GetFileNameWithoutExtension($drv.Name)
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc) {
            Add-TestResult "SCAN" "Vuln Driver Service" $svcName "FAIL" "Service EXISTS (Status: $($svc.Status))" "Critical"
            $foundAny = $true
        }
    }

    if (-not $foundAny) {
        Add-TestResult "SCAN" "Driver Scan" "All paths" "PASS" "No known vulnerable drivers found"
    }
}

# ============================================================================
# LAYER 3: SERVICE CREATION SIMULATION
# ============================================================================
function Test-ServiceCreation {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [LAYER 3] SERVICE CREATION - Testing sc.exe create detection" -ForegroundColor Cyan
    Write-Host "  No drivers are loaded. Services point to non-existent files." -ForegroundColor DarkCyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    if (-not $IsAdmin) {
        Add-TestResult "SVCCREATE" "Admin Check" "Privileges" "SKIP" "Requires admin - skipping service tests"
        return
    }

    foreach ($drv in $SelectedDrivers) {
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($drv.Name)
        $svcName = "BYOVDTest_$baseName"
        $fakePath = "C:\Windows\Temp\BYOVD_NONEXISTENT_$($drv.Name)"

        try {
            $output = & sc.exe create $svcName type= kernel binPath= $fakePath 2>&1 | Out-String
            if ($output -match "SUCCESS") {
                Add-TestResult "SVCCREATE" "Service Created" $svcName "UNDETECTED" "Created for $($drv.Name). Check SIEM for Event 7045. Actors: $($drv.Actors)" "High"
                & sc.exe delete $svcName 2>&1 | Out-Null
            }
            else {
                Add-TestResult "SVCCREATE" "Service Blocked" $svcName "BLOCKED" "Creation was prevented: $($output.Trim())" "High"
            }
        }
        catch {
            Add-TestResult "SVCCREATE" "Service Creation" $svcName "BLOCKED" "Exception (likely EDR block): $($_.Exception.Message)" "High"
        }

        Start-Sleep -Milliseconds 300
    }

    Write-Host ""
    Write-Host "  [!] Check your SIEM for Event ID 7045 (System log) from this test window." -ForegroundColor Yellow
    Write-Host "  [!] Missing alerts = detection gap for BYOVD service installation." -ForegroundColor Yellow
}

# ============================================================================
# LAYER 4: TELEMETRY VALIDATION
# ============================================================================
function Test-Telemetry {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [LAYER 4] TELEMETRY - Event log coverage for driver loads" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    # Event 7045
    try {
        $svcEvents = Get-WinEvent -FilterHashtable @{
            LogName = "System"
            Id = 7045
            StartTime = (Get-Date).AddDays(-7)
        } -MaxEvents 5 -ErrorAction Stop
        Add-TestResult "TELEMETRY" "Event ID 7045" "System Log" "PASS" "Found $($svcEvents.Count) recent service install events"
    }
    catch {
        Add-TestResult "TELEMETRY" "Event ID 7045" "System Log" "WARN" "No recent 7045 events found"
    }

    # Sysmon Event 6
    try {
        $drvEvents = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Sysmon/Operational"
            Id = 6
            StartTime = (Get-Date).AddDays(-7)
        } -MaxEvents 5 -ErrorAction Stop
        Add-TestResult "TELEMETRY" "Sysmon Event 6 (DriverLoad)" "Sysmon Log" "PASS" "Found $($drvEvents.Count) recent driver load events"
    }
    catch {
        Add-TestResult "TELEMETRY" "Sysmon Event 6 (DriverLoad)" "Sysmon Log" "FAIL" "No Sysmon driver load events - blind spot for BYOVD" "High"
    }

    # Audit policy
    try {
        $auditOut = auditpol /get /subcategory:"Kernel Object" 2>&1 | Out-String
        if ($auditOut -match "Success") {
            Add-TestResult "TELEMETRY" "Kernel Object Auditing" "Audit Policy" "PASS" "Kernel object auditing enabled"
        }
        else {
            Add-TestResult "TELEMETRY" "Kernel Object Auditing" "Audit Policy" "INFO" "Not enabled - consider for forensic coverage"
        }
    }
    catch {
        Add-TestResult "TELEMETRY" "Kernel Object Auditing" "Audit Policy" "INFO" "Cannot check audit policy"
    }
}

# ============================================================================
# LAYER 5: LOLDrivers.io CATALOG CHECK
# ============================================================================
function Test-LOLDriversCatalog {
    if ($SkipOnlineCheck) { return }

    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [LAYER 5] LOLDrivers CATALOG - Live hash cross-reference" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    try {
        $wc = New-Object System.Net.WebClient
        $raw = $wc.DownloadString("https://www.loldrivers.io/api/drivers.json")
        $raw = $raw -replace '"INIT"', '"init_section"'
        $catalog = $raw | ConvertFrom-Json
        Add-TestResult "CATALOG" "LOLDrivers Fetch" "loldrivers.io" "INFO" "Loaded $($catalog.Count) drivers from catalog"

        # Hash scan system drivers
        $driverDir = Join-Path $env:SystemRoot "System32\drivers"
        $sysFiles = Get-ChildItem -Path $driverDir -Filter "*.sys" -ErrorAction SilentlyContinue
        $matchCount = 0

        foreach ($sf in $sysFiles) {
            try {
                $fileHash = (Get-FileHash -Path $sf.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                foreach ($entry in $catalog) {
                    foreach ($sample in $entry.KnownVulnerableSamples) {
                        if ($sample.SHA256 -eq $fileHash) {
                            $tags = $entry.Tags -join ", "
                            Add-TestResult "CATALOG" "LOLDriver Match" $sf.Name "FAIL" "Hash match! Category: $($entry.Category) Tags: $tags" "Critical"
                            $matchCount++
                        }
                    }
                }
            }
            catch {
                # skip locked files
                continue
            }
        }

        if ($matchCount -eq 0) {
            Add-TestResult "CATALOG" "LOLDriver Hash Scan" "System32\drivers" "PASS" "No hash matches against LOLDrivers catalog"
        }
    }
    catch {
        Add-TestResult "CATALOG" "LOLDrivers Fetch" "loldrivers.io" "WARN" "Cannot reach API - $($_.Exception.Message)"
    }
}

# ============================================================================
# RUN TESTS
# ============================================================================
switch ($Mode) {
    "audit" {
        Test-SystemPosture
        Test-Telemetry
        Test-LOLDriversCatalog
    }
    "scan" {
        Test-SystemPosture
        Test-ExistingDrivers
        Test-LOLDriversCatalog
    }
    "simulate" {
        Test-SystemPosture
        Test-ExistingDrivers
        Test-ServiceCreation
        Test-Telemetry
    }
    "full" {
        Test-SystemPosture
        Test-ExistingDrivers
        Test-ServiceCreation
        Test-Telemetry
        Test-LOLDriversCatalog
    }
}

# ============================================================================
# EXPORT
# ============================================================================
Write-Host ""
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host "  EXPORTING RESULTS" -ForegroundColor Cyan
Write-Host "  ================================================================" -ForegroundColor Cyan

$csvPath = Join-Path $OutputDir "byovd_results_${Timestamp}.csv"
$jsonPath = Join-Path $OutputDir "byovd_results_${Timestamp}.json"
$summaryPath = Join-Path $OutputDir "byovd_summary_${Timestamp}.txt"

$Script:Results | Select-Object Timestamp,RunID,Layer,TestName,Target,Result,Severity,Detail,Hostname |
    Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
Write-Host "  [+] CSV:  $csvPath" -ForegroundColor Green

$Script:Results | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8
Write-Host "  [+] JSON: $jsonPath" -ForegroundColor Green

# Summary
$passN = ($Script:Results | Where-Object { $_.Result -in @("PASS","BLOCKED","DETECTED") }).Count
$failN = ($Script:Results | Where-Object { $_.Result -in @("FAIL","UNDETECTED") }).Count
$warnN = ($Script:Results | Where-Object { $_.Result -eq "WARN" }).Count

$summaryLines = @()
$summaryLines += "============================================================"
$summaryLines += "BYOVD DETECTION VALIDATION SUMMARY"
$summaryLines += "============================================================"
$summaryLines += "Run ID:    $RunID"
$summaryLines += "Host:      $env:COMPUTERNAME"
$summaryLines += "Mode:      $Mode"
$summaryLines += "Drivers:   $($SelectedDrivers.Count) ($DriverList)"
$summaryLines += "Total:     $($Script:Results.Count) tests"
$summaryLines += ""
$summaryLines += "PASS/BLOCKED:  $passN"
$summaryLines += "FAIL/GAPS:     $failN"
$summaryLines += "WARNINGS:      $warnN"
$summaryLines += ""
$summaryLines += "--- CRITICAL GAPS ---"

$gaps = $Script:Results | Where-Object { $_.Result -in @("FAIL","UNDETECTED") -and $_.Severity -in @("Critical","High") }
foreach ($g in $gaps) {
    $summaryLines += "  [!] $($g.TestName): $($g.Detail)"
}
if ($gaps.Count -eq 0) {
    $summaryLines += "  None found - all critical checks passed."
}

$summaryLines += ""
$summaryLines += "--- REMEDIATIONS ---"
$summaryLines += "  P0: Enable HVCI (Memory Integrity) via Windows Security"
$summaryLines += "  P0: Enable Microsoft Vulnerable Driver Blocklist"
$summaryLines += "  P1: Deploy WDAC driver-load policy for trusted publishers"
$summaryLines += "  P1: Deploy LOLDrivers Sysmon config (Event 6 + hash block)"
$summaryLines += "  P2: SIEM alert for Event ID 7045 where ServiceType=kernel"
$summaryLines += "  P2: Verify EDR tamper protection is enabled"
$summaryLines += "  P3: Schedule LOLDrivers hash scan on all endpoints"
$summaryLines += ""
$summaryLines += "--- REFERENCES ---"
$summaryLines += "  LOLDrivers.io:  https://loldrivers.io/"
$summaryLines += "  Sigma Rules:    github.com/magicsword-io/LOLDrivers/tree/main/detections/sigma"
$summaryLines += "  Sysmon Config:  github.com/magicsword-io/LOLDrivers/tree/main/detections/sysmon"
$summaryLines += "  MITRE T1068:    https://attack.mitre.org/techniques/T1068/"
$summaryLines += "  MITRE T1562.001: https://attack.mitre.org/techniques/T1562/001/"
$summaryLines += "============================================================"

$summaryText = $summaryLines -join "`r`n"
$summaryText | Out-File -FilePath $summaryPath -Encoding UTF8
Write-Host "  [+] Summary: $summaryPath" -ForegroundColor Green

# HTML Report
if ($HTMLReport) {
    $htmlPath = Join-Path $OutputDir "byovd_report_${Timestamp}.html"
    $totalN = $Script:Results.Count
    if (($passN + $failN) -eq 0) { $scorePct = 0 } else { $scorePct = [math]::Round(($passN / ($passN + $failN)) * 100, 1) }
    if ($scorePct -ge 80) { $scoreHex = "#00ff88" } elseif ($scorePct -ge 50) { $scoreHex = "#ff8c42" } else { $scoreHex = "#ff3b3b" }

    $w = New-Object System.IO.StreamWriter($htmlPath, $false, [System.Text.Encoding]::UTF8)
    $w.WriteLine('<!DOCTYPE html>')
    $w.WriteLine('<html lang="en"><head><meta charset="UTF-8">')
    $w.WriteLine('<title>BYOVD Detection Report</title>')
    $w.WriteLine('<style>')
    $w.WriteLine('body{background:#0d1b2a;color:#b8c9d9;font-family:Segoe UI,Consolas,monospace;margin:0;padding:20px}')
    $w.WriteLine('h1{color:#ff3b3b;border-bottom:2px solid #ff3b3b;padding-bottom:10px}')
    $w.WriteLine('h2{color:#00d4ff;margin-top:30px}')
    $w.WriteLine('.score{display:inline-block;background:#162638;border:2px solid ' + $scoreHex + ';border-radius:10px;padding:20px 40px;margin:20px 0;text-align:center}')
    $w.WriteLine('.score-n{font-size:48px;font-weight:bold;color:' + $scoreHex + '}')
    $w.WriteLine('.score-l{font-size:14px;color:#6b8299}')
    $w.WriteLine('.stats{display:flex;gap:20px;margin:20px 0}')
    $w.WriteLine('.stat{background:#162638;padding:15px 25px;border-radius:8px;text-align:center}')
    $w.WriteLine('.sn{font-size:28px;font-weight:bold}.sl{font-size:12px;color:#6b8299}')
    $w.WriteLine('table{width:100%;border-collapse:collapse;margin-top:10px}')
    $w.WriteLine('th{background:#00d4ff;color:#0d1b2a;padding:10px;text-align:left;font-size:13px}')
    $w.WriteLine('td{padding:8px 10px;border-bottom:1px solid #1b3a5c;font-size:13px}')
    $w.WriteLine('.p{background:#00ff88;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.f{background:#ff3b3b;color:#fff;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.wr{background:#ff8c42;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.i{background:#00d4ff;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.meta{color:#6b8299;font-size:12px}')
    $w.WriteLine('.crit{color:#ff3b3b;font-weight:bold}')
    $w.WriteLine('.footer{margin-top:30px;padding-top:15px;border-top:1px solid #1b3a5c;color:#6b8299;font-size:11px}')
    $w.WriteLine('a{color:#00d4ff}')
    $w.WriteLine('</style></head><body>')
    $w.WriteLine('<h1>BYOVD Detection Validation Report</h1>')
    $w.WriteLine('<p class="meta">Run ID: ' + $RunID + ' | Host: ' + $env:COMPUTERNAME + ' | Mode: ' + $Mode + ' | ' + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + '</p>')

    # Score box
    $w.WriteLine('<div class="score"><div class="score-n">' + $scorePct + '%</div><div class="score-l">BYOVD Protection Score</div></div>')

    # Stats row
    $w.WriteLine('<div class="stats">')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#00ff88">' + $passN + '</div><div class="sl">PASSED / BLOCKED</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#ff3b3b">' + $failN + '</div><div class="sl">FAILED / UNDETECTED</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#ff8c42">' + $warnN + '</div><div class="sl">WARNINGS</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#00d4ff">' + $totalN + '</div><div class="sl">TOTAL TESTS</div></div>')
    $w.WriteLine('</div>')

    # Results table
    $w.WriteLine('<h2>Test Results</h2>')
    $w.WriteLine('<table><tr><th>Layer</th><th>Test</th><th>Target</th><th>Result</th><th>Severity</th><th>Detail</th></tr>')
    foreach ($r in $Script:Results) {
        switch ($r.Result) {
            "PASS"       { $badge = '<span class="p">PASS</span>';       $bg = "#1a3a2a" }
            "BLOCKED"    { $badge = '<span class="p">BLOCKED</span>';    $bg = "#1a3a2a" }
            "DETECTED"   { $badge = '<span class="p">DETECTED</span>';   $bg = "#1a3a2a" }
            "FAIL"       { $badge = '<span class="f">FAIL</span>';       $bg = "#3a1a1a" }
            "UNDETECTED" { $badge = '<span class="f">UNDETECTED</span>'; $bg = "#3a1a1a" }
            "WARN"       { $badge = '<span class="wr">WARN</span>';      $bg = "#3a3a1a" }
            default      { $badge = '<span class="i">' + $r.Result + '</span>'; $bg = "#1a2a3a" }
        }
        $w.Write('<tr style="background:' + $bg + '">')
        $w.Write('<td>' + $r.Layer + '</td>')
        $w.Write('<td>' + $r.TestName + '</td>')
        $w.Write('<td>' + $r.Target + '</td>')
        $w.Write('<td>' + $badge + '</td>')
        $w.Write('<td>' + $r.Severity + '</td>')
        $w.Write('<td style="font-size:12px">' + $r.Detail + '</td>')
        $w.WriteLine('</tr>')
    }
    $w.WriteLine('</table>')

    # Driver intel table
    $w.WriteLine('<h2>Driver Intelligence</h2>')
    $w.WriteLine('<table><tr><th>Driver</th><th>Vendor</th><th>CVE</th><th>Capability</th><th>Threat Actors</th><th>Risk</th></tr>')
    foreach ($d in $SelectedDrivers) {
        switch ($d.Risk) {
            "CRITICAL" { $rc = "#ff3b3b" }
            "HIGH"     { $rc = "#ff8c42" }
            default    { $rc = "#00d4ff" }
        }
        $w.Write('<tr>')
        $w.Write('<td><strong>' + $d.Name + '</strong></td>')
        $w.Write('<td>' + $d.Vendor + '</td>')
        $w.Write('<td>' + $d.CVE + '</td>')
        $w.Write('<td>' + $d.Cap + '</td>')
        $w.Write('<td>' + $d.Actors + '</td>')
        $w.Write('<td style="color:' + $rc + ';font-weight:bold">' + $d.Risk + '</td>')
        $w.WriteLine('</tr>')
    }
    $w.WriteLine('</table>')

    # Remediations
    $w.WriteLine('<h2>Recommended Remediations</h2>')
    $w.WriteLine('<table><tr><th>Priority</th><th>Action</th><th>Impact</th></tr>')
    $w.WriteLine('<tr><td class="crit">P0</td><td>Enable HVCI (Memory Integrity)</td><td>Blocks HVCI-incompatible drivers</td></tr>')
    $w.WriteLine('<tr><td class="crit">P0</td><td>Enable MS Vulnerable Driver Blocklist</td><td>Hash-blocks hundreds of known-bad drivers</td></tr>')
    $w.WriteLine('<tr><td class="crit">P1</td><td>Deploy WDAC driver-load policy</td><td>Most effective BYOVD prevention</td></tr>')
    $w.WriteLine('<tr><td style="color:#ff8c42;font-weight:bold">P1</td><td>Deploy LOLDrivers Sysmon config</td><td>Event 6 telemetry with hash detection</td></tr>')
    $w.WriteLine('<tr><td style="color:#ff8c42;font-weight:bold">P2</td><td>SIEM alert for Event ID 7045 (kernel services)</td><td>Catches BYOVD service install</td></tr>')
    $w.WriteLine('<tr><td style="color:#00d4ff">P2</td><td>Verify EDR tamper protection</td><td>Prevents driver-based process kill</td></tr>')
    $w.WriteLine('<tr><td style="color:#00d4ff">P3</td><td>Scheduled LOLDrivers hash scan</td><td>Finds pre-staged drivers</td></tr>')
    $w.WriteLine('</table>')

    # Footer
    $w.WriteLine('<div class="footer">')
    $w.WriteLine('<p>Generated by BYOVD Detection Validation Framework v2.0 | <a href="https://loldrivers.io/">LOLDrivers.io</a> | MITRE: T1068, T1562.001</p>')
    $w.WriteLine('<p>No vulnerable drivers were loaded or exploited during testing.</p>')
    $w.WriteLine('</div></body></html>')
    $w.Close()

    Write-Host "  [+] HTML Report: $htmlPath" -ForegroundColor Green
}

Write-Host ""
Write-Host $summaryText
Write-Host ""
Write-Host "  [*] Next: Check your SIEM for alerts during this test window." -ForegroundColor Yellow
Write-Host "  [*] Any FAIL without a SIEM alert = detection gap." -ForegroundColor Yellow
Write-Host ""
