#Requires -Version 5.1
<#
.SYNOPSIS
    Patch Compliance Checker — Windows Server Patch Auditor
.DESCRIPTION
    Verifies KB patch compliance on Windows servers. Lists installed vs expected
    critical KBs, checks Windows Update service, and exports HTML + CSV reports.
.AUTHOR
    Lucas Santos | TrustIT
.VERSION
    1.0.0
#>

[CmdletBinding()]
param(
    [string[]]$ComputerNames = @($env:COMPUTERNAME),
    [string]$OutputDir       = $PSScriptRoot,
    [int]$DaysOldThreshold   = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# ─── CRITICAL KB BASELINE ────────────────────────────────────────────────────
# Reference list of critical patches (real MS KB numbers as of early 2025)
$CriticalKBs = @(
    @{ KB = "KB5034765"; Description = "Windows Server 2022 Cumulative Update Feb 2024"; Severity = "Critical" },
    @{ KB = "KB5034763"; Description = "Windows Server 2019 Cumulative Update Feb 2024"; Severity = "Critical" },
    @{ KB = "KB5034767"; Description = "Windows Server 2016 Cumulative Update Feb 2024"; Severity = "Critical" },
    @{ KB = "KB5035853"; Description = "Windows Server 2022 Cumulative Update Mar 2024"; Severity = "Critical" },
    @{ KB = "KB5035849"; Description = "Windows Server 2019 Cumulative Update Mar 2024"; Severity = "Critical" },
    @{ KB = "KB5031362"; Description = "Windows Defender Malware Protection Update";     Severity = "High"     },
    @{ KB = "KB5012170"; Description = "Secure Boot DBX Update";                         Severity = "High"     },
    @{ KB = "KB5025885"; Description = "BlackLotus UEFI Bootkit Mitigation";             Severity = "Critical" },
    @{ KB = "KB5004442"; Description = "CVE-2021-34527 PrintNightmare Fix";              Severity = "Critical" },
    @{ KB = "KB5005568"; Description = "CVE-2021-36942 LSARPC Hardening";               Severity = "High"     },
    @{ KB = "KB3011780"; Description = "MS14-068 Kerberos Privilege Escalation";         Severity = "Critical" },
    @{ KB = "KB4013389"; Description = "MS17-010 EternalBlue Patch";                    Severity = "Critical" },
    @{ KB = "KB4012212"; Description = "MS17-010 Security Update (Server 2008)";        Severity = "Critical" },
    @{ KB = "KB5040434"; Description = "Windows Server 2022 Cumulative Update Jul 2024"; Severity = "Critical" },
    @{ KB = "KB5039217"; Description = "Windows Server 2019 Cumulative Update Jun 2024"; Severity = "Critical" }
)

# ─── HELPER FUNCTIONS ─────────────────────────────────────────────────────────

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

function Get-ComplianceStatus {
    param([string]$Status)
    switch ($Status) {
        "Compliant"    { return "#00ff88" }
        "Non-Compliant"{ return "#ff4444" }
        "Warning"      { return "#ff8800" }
        default        { return "#aaaaaa" }
    }
}

# ─── SERVER AUDIT FUNCTION ────────────────────────────────────────────────────

function Invoke-ServerAudit {
    param([string]$Computer)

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
        $result.OSCaption  = $osInfo.Caption
        $result.OSVersion  = $osInfo.Version
        $result.LastBootTime = $osInfo.LastBootUpTime
        $result.DaysSinceBoot = [math]::Floor(((Get-Date) - $osInfo.LastBootUpTime).TotalDays)
    } catch {
        $result.Errors += "CIM query failed: $_"
    }

    # Installed Hotfixes
    try {
        $hotfixes = Get-HotFix -ComputerName $Computer -ErrorAction Stop
        $result.InstalledKBs = $hotfixes | Select-Object HotFixID, Description, InstalledOn, InstalledBy
        if ($hotfixes) {
            $latest = ($hotfixes | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1)
            if ($latest) {
                $result.LastUpdateDate   = $latest.InstalledOn
                $result.DaysSinceUpdate  = [math]::Floor(((Get-Date) - $latest.InstalledOn).TotalDays)
            }
        }
    } catch {
        $result.Errors += "Get-HotFix failed: $_"
    }

    # Windows Update service
    try {
        $wuSvc = Get-Service -Name wuauserv -ComputerName $Computer -ErrorAction Stop
        $result.WUServiceStatus = $wuSvc.Status.ToString()
        $result.WUServiceStart  = $wuSvc.StartType.ToString()
    } catch {
        $result.Errors += "WU service query failed: $_"
    }

    # KB Compliance check
    $installedIDs = $result.InstalledKBs | ForEach-Object { $_.HotFixID.ToUpper() }
    $kbResults    = @()
    $missingCount = 0

    foreach ($kb in $CriticalKBs) {
        $present = $installedIDs -contains $kb.KB.ToUpper()
        $status  = if ($present) { "Installed" } else { "MISSING"; $missingCount++ }
        $kbResults += [PSCustomObject]@{
            KB          = $kb.KB
            Description = $kb.Description
            Severity    = $kb.Severity
            Status      = $status
        }
        if (-not $present) {
            $result.MissingKBs += $kb.KB
        }
    }
    $result.AllKBResults = $kbResults

    # Compliance score
    $total = $CriticalKBs.Count
    $installed = $total - $missingCount
    $result.ComplianceScore = [math]::Round(($installed / $total) * 100, 1)

    $result.ComplianceStatus = switch ($true) {
        ($result.ComplianceScore -ge 95)  { "Compliant" }
        ($result.ComplianceScore -ge 75)  { "Warning" }
        default                            { "Non-Compliant" }
    }

    return $result
}

# ─── CSV EXPORT ───────────────────────────────────────────────────────────────

function Export-CsvReport {
    param($Audits, [string]$Path)
    $rows = @()
    foreach ($a in $Audits) {
        foreach ($kb in $a.AllKBResults) {
            $rows += [PSCustomObject]@{
                ComputerName    = $a.ComputerName
                OS              = $a.OSCaption
                KBNumber        = $kb.KB
                Description     = $kb.Description
                KBSeverity      = $kb.Severity
                Status          = $kb.Status
                ComplianceScore = $a.ComplianceScore
                WUService       = $a.WUServiceStatus
                DaysSinceUpdate = $a.DaysSinceUpdate
                AuditDate       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            }
        }
    }
    $rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
    Write-Host "[+] CSV report: $Path" -ForegroundColor Cyan
}

# ─── HTML REPORT ──────────────────────────────────────────────────────────────

function Export-HtmlReport {
    param($Audits, [string]$Path)

    $ts       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $hostname = $env:COMPUTERNAME
    $total    = $Audits.Count
    $compliant    = ($Audits | Where-Object { $_.ComplianceStatus -eq "Compliant" }).Count
    $nonCompliant = ($Audits | Where-Object { $_.ComplianceStatus -eq "Non-Compliant" }).Count
    $warning      = ($Audits | Where-Object { $_.ComplianceStatus -eq "Warning" }).Count

    # Server summary rows
    $serverRows = ""
    foreach ($a in $Audits) {
        $sc = Get-ComplianceStatus $a.ComplianceStatus
        $wuColor = if ($a.WUServiceStatus -eq "Running") { "#00ff88" } else { "#ff4444" }
        $ageColor = if ($a.DaysSinceUpdate -lt 30) { "#00ff88" } elseif ($a.DaysSinceUpdate -lt 60) { "#ffdd00" } else { "#ff4444" }
        $serverRows += @"
        <tr>
          <td style='color:#00d4ff;font-weight:bold'>$($a.ComputerName)</td>
          <td style='color:#8892b0;font-size:12px'>$($a.OSCaption)</td>
          <td><span style='background:$sc;color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:12px'>$($a.ComplianceStatus)</span></td>
          <td style='color:$sc;font-weight:bold'>$($a.ComplianceScore)%</td>
          <td style='color:#ff4444;font-weight:bold'>$(($a.MissingKBs).Count)</td>
          <td style='color:$wuColor'>$($a.WUServiceStatus)</td>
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
        foreach ($kb in $a.AllKBResults) {
            $kbColor  = if ($kb.Status -eq "Installed") { "#00ff88" } else { "#ff4444" }
            $sevColor = Get-SeverityColor $kb.Severity
            $serverRows += @"
            <tr style='border-bottom:1px solid #0d2137'>
              <td style='padding:5px 12px;color:#00d4ff'>$($kb.KB)</td>
              <td style='padding:5px;color:#ccd6f6'>$($kb.Description)</td>
              <td style='padding:5px'><span style='background:$sevColor;color:#000;padding:1px 6px;border-radius:3px;font-size:11px'>$($kb.Severity)</span></td>
              <td style='padding:5px;color:$kbColor;font-weight:bold'>$($kb.Status)</td>
            </tr>
"@
        }
        $serverRows += "</table></td></tr>"
    }

    $html = @"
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
  <div class="card"><div class="lbl">Critical KBs Checked</div><div class="val" style="color:#8892b0">$($CriticalKBs.Count)</div></div>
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
<footer>TrustIT — Patch Compliance Checker v1.0 | $ts</footer>
</body>
</html>
"@

    $html | Out-File -FilePath $Path -Encoding utf8
    Write-Host "[+] HTML report: $Path" -ForegroundColor Cyan
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────

Write-Host ("=" * 60) -ForegroundColor DarkCyan
Write-Host "  PATCH COMPLIANCE CHECKER v1.0 — TrustIT" -ForegroundColor Cyan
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
    Write-Host "    Status : $($audit.ComplianceStatus) ($($audit.ComplianceScore)%)" -ForegroundColor $statusColor
    Write-Host "    OS     : $($audit.OSCaption)" -ForegroundColor Gray
    Write-Host "    Missing: $($audit.MissingKBs.Count) critical KBs" -ForegroundColor $(if($audit.MissingKBs.Count -gt 0){"Red"}else{"Green"})
    Write-Host "    WU Svc : $($audit.WUServiceStatus)" -ForegroundColor $(if($audit.WUServiceStatus -eq "Running"){"Green"}else{"Red"})
    if ($audit.Errors.Count -gt 0) {
        Write-Host "    Errors : $($audit.Errors -join '; ')" -ForegroundColor DarkRed
    }
}

$ts      = (Get-Date).ToString("yyyyMMdd_HHmmss")
$htmlOut = Join-Path $OutputDir "patch_compliance_$ts.html"
$csvOut  = Join-Path $OutputDir "patch_compliance_$ts.csv"

Export-HtmlReport -Audits $allAudits -Path $htmlOut
Export-CsvReport  -Audits $allAudits -Path $csvOut

# Summary
Write-Host ""
Write-Host "[SUMMARY]" -ForegroundColor Cyan
Write-Host "  Total Servers  : $($allAudits.Count)"
Write-Host "  Compliant      : $(($allAudits | Where-Object {$_.ComplianceStatus -eq 'Compliant'}).Count)" -ForegroundColor Green
Write-Host "  Warning        : $(($allAudits | Where-Object {$_.ComplianceStatus -eq 'Warning'}).Count)" -ForegroundColor Yellow
Write-Host "  Non-Compliant  : $(($allAudits | Where-Object {$_.ComplianceStatus -eq 'Non-Compliant'}).Count)" -ForegroundColor Red
Write-Host ""
Write-Host "[+] Audit complete." -ForegroundColor Green
