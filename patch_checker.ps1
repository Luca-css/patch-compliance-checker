#Requires -Version 5.1
<#
.SYNOPSIS
    Patch Compliance Checker — Windows Server Patch Auditor
.DESCRIPTION
    Verifies KB patch compliance on Windows servers. Compares installed hotfixes
    against a baseline of critical KBs, checks the Windows Update service and
    exports HTML + CSV reports.

    The script can be dot-sourced (. .\patch_checker.ps1) to load the functions
    without running the audit (used by the Pester tests).
.PARAMETER ComputerNames
    One or more computers to audit (default: local computer).
.PARAMETER OutputDir
    Directory where the HTML and CSV reports are written (default: script folder).
.PARAMETER DaysOldThreshold
    Days since the last installed hotfix considered "outdated" in the HTML report
    (green below the threshold, yellow up to 2x, red above).
.EXAMPLE
    .\patch_checker.ps1 -ComputerNames SRV01, SRV02 -OutputDir C:\Reports
.NOTES
    Author: Lucas Santos | TrustIT
    Version: 1.1.0
#>

[CmdletBinding()]
param(
    [string[]]$ComputerNames = @($env:COMPUTERNAME),
    [string]$OutputDir       = $PSScriptRoot,
    [int]$DaysOldThreshold   = 30
)

# ─── CRITICAL KB BASELINE ────────────────────────────────────────────────────

function Get-CriticalKBBaseline {
    # Reference list of critical patches (Microsoft KB numbers, baseline as of early 2025)
    @(
        @{ KB = "KB5034765"; Description = "Windows Server 2022 Cumulative Update Feb 2024"; Severity = "Critical" },
        @{ KB = "KB5034763"; Description = "Windows Server 2019 Cumulative Update Feb 2024"; Severity = "Critical" },
        @{ KB = "KB5034767"; Description = "Windows Server 2016 Cumulative Update Feb 2024"; Severity = "Critical" },
        @{ KB = "KB5035853"; Description = "Windows Server 2022 Cumulative Update Mar 2024"; Severity = "Critical" },
        @{ KB = "KB5035849"; Description = "Windows Server 2019 Cumulative Update Mar 2024"; Severity = "Critical" },
        @{ KB = "KB5031362"; Description = "Windows Defender Malware Protection Update";     Severity = "High"     },
        @{ KB = "KB5012170"; Description = "Secure Boot DBX Update";                         Severity = "High"     },
        @{ KB = "KB5025885"; Description = "BlackLotus UEFI Bootkit Mitigation";             Severity = "Critical" },
        @{ KB = "KB5004442"; Description = "CVE-2021-34527 PrintNightmare Fix";              Severity = "Critical" },
        @{ KB = "KB5005568"; Description = "CVE-2021-36942 LSARPC Hardening";                Severity = "High"     },
        @{ KB = "KB3011780"; Description = "MS14-068 Kerberos Privilege Escalation";         Severity = "Critical" },
        @{ KB = "KB4013389"; Description = "MS17-010 EternalBlue Patch";                     Severity = "Critical" },
        @{ KB = "KB4012212"; Description = "MS17-010 Security Update (Server 2008)";         Severity = "Critical" },
        @{ KB = "KB5040434"; Description = "Windows Server 2022 Cumulative Update Jul 2024"; Severity = "Critical" },
        @{ KB = "KB5039217"; Description = "Windows Server 2019 Cumulative Update Jun 2024"; Severity = "Critical" }
    )
}

# ─── PURE HELPERS ─────────────────────────────────────────────────────────────

function Get-SeverityColor {
    param([string]$Severity)
    switch ($Severity) {
        "Critical"     { return "#ff4444" }
        "High"         { return "#ff8800" }
        "Medium"       { return "#ffdd00" }
        "Compliant"    { return "#00ff88" }
        "Warning"      { return "#ff8800" }
        default        { return "#aaaaaa" }
    }
}

function Get-ComplianceColor {
    param([string]$Status)
    switch ($Status) {
        "Compliant"     { return "#00ff88" }
        "Non-Compliant" { return "#ff4444" }
        "Warning"       { return "#ff8800" }
        default         { return "#aaaaaa" }
    }
}

function Get-UpdateAgeColor {
    param([int]$Days, [int]$Threshold = 30)
    if ($Days -lt $Threshold) { "#00ff88" }
    elseif ($Days -lt ($Threshold * 2)) { "#ffdd00" }
    else { "#ff4444" }
}

function Get-ElapsedDay {
    param([datetime]$Date, [datetime]$Reference = (Get-Date))
    [int][math]::Floor(($Reference - $Date).TotalDays)
}

function ConvertTo-HtmlText {
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return "" }
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Compare-KBBaseline {
    # Compares installed HotFixIDs against the baseline (case-insensitive)
    param(
        [AllowEmptyCollection()] [string[]]$InstalledIds = @(),
        [hashtable[]]$Baseline = (Get-CriticalKBBaseline)
    )
    $installed = @($InstalledIds | Where-Object { $_ } | ForEach-Object { $_.ToUpper() })
    foreach ($kb in $Baseline) {
        $present = $installed -contains $kb.KB.ToUpper()
        [PSCustomObject]@{
            KB          = $kb.KB
            Description = $kb.Description
            Severity    = $kb.Severity
            Status      = if ($present) { "Installed" } else { "MISSING" }
        }
    }
}

function Get-ComplianceScore {
    # Percentage of baseline KBs installed (one decimal)
    param($KBResults)
    $all = @($KBResults | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { return 0 }
    $installed = @($all | Where-Object { $_.Status -eq "Installed" }).Count
    [math]::Round(($installed / $all.Count) * 100, 1)
}

function Get-ComplianceLevel {
    param([double]$Score)
    if ($Score -ge 95) { "Compliant" }
    elseif ($Score -ge 75) { "Warning" }
    else { "Non-Compliant" }
}

# ─── DATA COLLECTION ──────────────────────────────────────────────────────────

function Get-WindowsUpdateServiceState {
    # Uses CIM so it works on Windows PowerShell 5.1 and PowerShell 7 (remote too)
    param([string]$Computer)
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ComputerName $Computer -ErrorAction Stop
    if (-not $svc) { throw "Service wuauserv not found" }
    $start = switch ($svc.StartMode) { "Auto" { "Automatic" } default { "$($svc.StartMode)" } }
    [PSCustomObject]@{
        Status    = "$($svc.State)"
        StartType = $start
    }
}

function Invoke-ServerAudit {
    param(
        [string]$Computer,
        [hashtable[]]$Baseline = (Get-CriticalKBBaseline)
    )

    $result = [PSCustomObject]@{
        ComputerName      = $Computer
        OSCaption         = "Unknown"
        OSVersion         = "Unknown"
        LastBootTime      = $null
        DaysSinceBoot     = -1
        InstalledKBs      = @()
        MissingKBs        = @()
        AllKBResults      = @()
        WUServiceStatus   = "Unknown"
        WUServiceStart    = "Unknown"
        LastUpdateDate    = $null
        DaysSinceUpdate   = -1
        ComplianceScore   = 0
        ComplianceStatus  = "Unknown"
        Reachable         = $false
        AuditTimestamp    = (Get-Date).ToString("o")
        Errors            = @()
    }

    # Test connectivity
    $pingOk = Test-Connection -ComputerName $Computer -Count 1 -Quiet -ErrorAction SilentlyContinue
    if (-not $pingOk -and $Computer -ne $env:COMPUTERNAME) {
        $result.Errors += "Host unreachable"
        $result.ComplianceStatus = "Unreachable"
        return $result
    }
    $result.Reachable = $true

    # OS Info
    try {
        $osInfo = Get-CimInstance -ClassName CIM_OperatingSystem -ComputerName $Computer -ErrorAction Stop
        $result.OSCaption     = $osInfo.Caption
        $result.OSVersion     = $osInfo.Version
        $result.LastBootTime  = $osInfo.LastBootUpTime
        $result.DaysSinceBoot = Get-ElapsedDay -Date $osInfo.LastBootUpTime
    } catch {
        $result.Errors += "CIM query failed: $_"
    }

    # Installed Hotfixes
    try {
        $hotfixes = @(Get-HotFix -ComputerName $Computer -ErrorAction Stop)
        $result.InstalledKBs = @($hotfixes | Select-Object HotFixID, Description, InstalledOn, InstalledBy)
        $latest = $hotfixes | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($latest) {
            $result.LastUpdateDate  = $latest.InstalledOn
            $result.DaysSinceUpdate = Get-ElapsedDay -Date $latest.InstalledOn
        }
    } catch {
        $result.Errors += "Get-HotFix failed: $_"
    }

    # Windows Update service
    try {
        $wu = Get-WindowsUpdateServiceState -Computer $Computer
        $result.WUServiceStatus = $wu.Status
        $result.WUServiceStart  = $wu.StartType
    } catch {
        $result.Errors += "WU service query failed: $_"
    }

    # KB Compliance check (pure)
    $installedIDs = @($result.InstalledKBs | ForEach-Object { "$($_.HotFixID)" })
    $kbResults    = @(Compare-KBBaseline -InstalledIds $installedIDs -Baseline $Baseline)
    $result.AllKBResults     = $kbResults
    $result.MissingKBs       = @($kbResults | Where-Object { $_.Status -eq "MISSING" } | ForEach-Object { $_.KB })
    $result.ComplianceScore  = Get-ComplianceScore -KBResults $kbResults
    $result.ComplianceStatus = Get-ComplianceLevel -Score $result.ComplianceScore

    return $result
}

# ─── REPORTS (pure) ───────────────────────────────────────────────────────────

function ConvertTo-PatchCsvRow {
    # One row per KB per server
    param($Audits, [string]$AuditDate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"))
    foreach ($a in @($Audits)) {
        if ($null -eq $a) { continue }
        foreach ($kb in @($a.AllKBResults)) {
            [PSCustomObject]@{
                ComputerName    = $a.ComputerName
                OS              = $a.OSCaption
                KBNumber        = $kb.KB
                Description     = $kb.Description
                KBSeverity      = $kb.Severity
                Status          = $kb.Status
                ComplianceScore = $a.ComplianceScore
                WUService       = $a.WUServiceStatus
                DaysSinceUpdate = $a.DaysSinceUpdate
                AuditDate       = $AuditDate
            }
        }
    }
}

function ConvertTo-PatchHtmlReport {
    param(
        $Audits,
        [int]$BaselineCount = @(Get-CriticalKBBaseline).Count,
        [int]$DaysOldThreshold = 30,
        [string]$ReportHost = $env:COMPUTERNAME,
        [string]$Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    )

    $list         = @($Audits | Where-Object { $null -ne $_ })
    $ts           = $Timestamp
    $hostname     = ConvertTo-HtmlText $ReportHost
    $total        = $list.Count
    $compliant    = @($list | Where-Object { $_.ComplianceStatus -eq "Compliant" }).Count
    $nonCompliant = @($list | Where-Object { $_.ComplianceStatus -eq "Non-Compliant" }).Count
    $warning      = @($list | Where-Object { $_.ComplianceStatus -eq "Warning" }).Count

    # Server summary rows
    $serverRows = ""
    foreach ($a in $list) {
        $sc       = Get-ComplianceColor -Status $a.ComplianceStatus
        $wuColor  = if ($a.WUServiceStatus -eq "Running") { "#00ff88" } else { "#ff4444" }
        $ageColor = Get-UpdateAgeColor -Days $a.DaysSinceUpdate -Threshold $DaysOldThreshold
        $serverRows += @"
        <tr>
          <td style='color:#00d4ff;font-weight:bold'>$(ConvertTo-HtmlText $a.ComputerName)</td>
          <td style='color:#8892b0;font-size:12px'>$(ConvertTo-HtmlText $a.OSCaption)</td>
          <td><span style='background:$sc;color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:12px'>$($a.ComplianceStatus)</span></td>
          <td style='color:$sc;font-weight:bold'>$($a.ComplianceScore)%</td>
          <td style='color:#ff4444;font-weight:bold'>$(@($a.MissingKBs).Count)</td>
          <td style='color:$wuColor'>$(ConvertTo-HtmlText $a.WUServiceStatus)</td>
          <td style='color:$ageColor'>$($a.DaysSinceUpdate) days</td>
          <td style='color:#8892b0;font-size:11px'>$($a.DaysSinceBoot) days</td>
        </tr>
"@

        # KB detail rows per server
        $serverRows += @"
        <tr><td colspan='8' style='padding:0;background:#071525;'>
          <table style='width:100%;border-collapse:collapse;font-size:12px;'>
            <tr style='background:#0a192f'>
              <th style='padding:6px 12px;color:#8892b0;text-align:left'>KB Number</th>
              <th style='padding:6px;color:#8892b0;text-align:left'>Description</th>
              <th style='padding:6px;color:#8892b0;text-align:left'>Severity</th>
              <th style='padding:6px;color:#8892b0;text-align:left'>Status</th>
            </tr>
"@
        foreach ($kb in @($a.AllKBResults)) {
            $kbColor  = if ($kb.Status -eq "Installed") { "#00ff88" } else { "#ff4444" }
            $sevColor = Get-SeverityColor -Severity $kb.Severity
            $serverRows += @"
            <tr style='border-bottom:1px solid #0d2137'>
              <td style='padding:5px 12px;color:#00d4ff'>$(ConvertTo-HtmlText $kb.KB)</td>
              <td style='padding:5px;color:#ccd6f6'>$(ConvertTo-HtmlText $kb.Description)</td>
              <td style='padding:5px'><span style='background:$sevColor;color:#000;padding:1px 6px;border-radius:3px;font-size:11px'>$(ConvertTo-HtmlText $kb.Severity)</span></td>
              <td style='padding:5px;color:$kbColor;font-weight:bold'>$(ConvertTo-HtmlText $kb.Status)</td>
            </tr>
"@
        }
        $serverRows += "</table></td></tr>"
    }

    @"
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Patch Compliance Report</title>
<style>
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:#020c1b; color:#ccd6f6; font-family:'Segoe UI',monospace; padding:30px; }
  h1 { color:#00d4ff; font-size:26px; letter-spacing:2px; margin-bottom:4px; }
  .sub { color:#8892b0; font-size:13px; margin-bottom:24px; }
  .cards { display:flex; gap:20px; flex-wrap:wrap; margin-bottom:28px; }
  .card { background:#0a192f; border:1px solid #1e3a5f; border-radius:8px; padding:14px 22px; }
  .card .lbl { color:#8892b0; font-size:11px; text-transform:uppercase; letter-spacing:1px; }
  .card .val { font-size:22px; font-weight:bold; margin-top:4px; }
  table { width:100%; border-collapse:collapse; }
  th { background:#0a192f; color:#00d4ff; padding:11px 10px; font-size:11px; text-transform:uppercase; letter-spacing:1px; border-bottom:2px solid #1e3a5f; text-align:left; }
  td { padding:10px 10px; border-bottom:1px solid #0d2137; vertical-align:middle; }
  tr:hover > td { background:#0d2137; }
  .section { color:#00d4ff; font-size:15px; margin:28px 0 10px; border-bottom:1px solid #1e3a5f; padding-bottom:6px; text-transform:uppercase; letter-spacing:2px; }
  footer { margin-top:36px; color:#4a5568; font-size:12px; text-align:center; border-top:1px solid #1e3a5f; padding-top:14px; }
</style>
</head>
<body>
<h1>PATCH COMPLIANCE CHECKER</h1>
<div class="sub">Windows Server Patch Audit Report — $hostname — $ts</div>
<div class="cards">
  <div class="card"><div class="lbl">Servers Audited</div><div class="val" style="color:#00d4ff">$total</div></div>
  <div class="card"><div class="lbl">Compliant</div><div class="val" style="color:#00ff88">$compliant</div></div>
  <div class="card"><div class="lbl">Warning</div><div class="val" style="color:#ff8800">$warning</div></div>
  <div class="card"><div class="lbl">Non-Compliant</div><div class="val" style="color:#ff4444">$nonCompliant</div></div>
  <div class="card"><div class="lbl">Critical KBs Checked</div><div class="val" style="color:#8892b0">$BaselineCount</div></div>
</div>
<div class="section">Server Compliance Detail</div>
<table>
  <thead>
    <tr>
      <th>Server</th><th>OS</th><th>Status</th><th>Score</th>
      <th>Missing KBs</th><th>WU Service</th><th>Last Update</th><th>Uptime</th>
    </tr>
  </thead>
  <tbody>
    $serverRows
  </tbody>
</table>
<footer>TrustIT — Patch Compliance Checker v1.1 | $ts</footer>
</body>
</html>
"@
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────

function Invoke-Main {
    param(
        [string[]]$ComputerNames,
        [string]$OutputDir,
        [int]$DaysOldThreshold
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "SilentlyContinue"

    Write-Host ("=" * 60) -ForegroundColor DarkCyan
    Write-Host "  PATCH COMPLIANCE CHECKER v1.1 — TrustIT" -ForegroundColor Cyan
    Write-Host "  Auditing $($ComputerNames.Count) server(s)" -ForegroundColor Gray
    Write-Host ("=" * 60) -ForegroundColor DarkCyan

    $allAudits = @()
    foreach ($computer in $ComputerNames) {
        Write-Host "[*] Auditing: $computer" -ForegroundColor Yellow
        $audit = Invoke-ServerAudit -Computer $computer
        $allAudits += $audit

        $statusColor = switch ($audit.ComplianceStatus) {
            "Compliant"     { "Green"   }
            "Warning"       { "Yellow"  }
            "Non-Compliant" { "Red"     }
            default         { "Gray"    }
        }
        $missingCount = @($audit.MissingKBs).Count
        Write-Host "    Status : $($audit.ComplianceStatus) ($($audit.ComplianceScore)%)" -ForegroundColor $statusColor
        Write-Host "    OS     : $($audit.OSCaption)" -ForegroundColor Gray
        Write-Host "    Missing: $missingCount critical KBs" -ForegroundColor $(if ($missingCount -gt 0) { "Red" } else { "Green" })
        Write-Host "    WU Svc : $($audit.WUServiceStatus)" -ForegroundColor $(if ($audit.WUServiceStatus -eq "Running") { "Green" } else { "Red" })
        if (@($audit.Errors).Count -gt 0) {
            Write-Host "    Errors : $($audit.Errors -join '; ')" -ForegroundColor DarkRed
        }
    }

    $ts      = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $htmlOut = Join-Path $OutputDir "patch_compliance_$ts.html"
    $csvOut  = Join-Path $OutputDir "patch_compliance_$ts.csv"

    ConvertTo-PatchHtmlReport -Audits $allAudits -DaysOldThreshold $DaysOldThreshold |
        Out-File -FilePath $htmlOut -Encoding utf8
    Write-Host "[+] HTML report: $htmlOut" -ForegroundColor Cyan

    ConvertTo-PatchCsvRow -Audits $allAudits |
        Export-Csv -Path $csvOut -NoTypeInformation -Encoding UTF8
    Write-Host "[+] CSV report: $csvOut" -ForegroundColor Cyan

    # Summary
    Write-Host ""
    Write-Host "[SUMMARY]" -ForegroundColor Cyan
    Write-Host "  Total Servers  : $($allAudits.Count)"
    Write-Host "  Compliant      : $(@($allAudits | Where-Object { $_.ComplianceStatus -eq 'Compliant' }).Count)" -ForegroundColor Green
    Write-Host "  Warning        : $(@($allAudits | Where-Object { $_.ComplianceStatus -eq 'Warning' }).Count)" -ForegroundColor Yellow
    Write-Host "  Non-Compliant  : $(@($allAudits | Where-Object { $_.ComplianceStatus -eq 'Non-Compliant' }).Count)" -ForegroundColor Red
    Write-Host ""
    Write-Host "[+] Audit complete." -ForegroundColor Green
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main -ComputerNames $ComputerNames -OutputDir $OutputDir -DaysOldThreshold $DaysOldThreshold
}
