# Patch Compliance Checker

Script PowerShell que audita conformidade de patches em servidores Windows. Verifica KBs instalados versus uma baseline de patches críticos, checa o status do Windows Update Service, calcula score de compliance por servidor e exporta relatórios em HTML dark-theme e CSV.

---

## Funcionalidades

| Funcionalidade | Cmdlet/Método | Detalhe |
|---|---|---|
| **OS Info** | `Get-CimInstance CIM_OperatingSystem` | Caption, versão, último boot, uptime |
| **Hotfix List** | `Get-HotFix` | Todos KBs instalados com data e quem instalou |
| **KB Baseline Check** | Comparação em-memória | 15 KBs críticos (EternalBlue, PrintNightmare, BlackLotus, etc.) |
| **WU Service Status** | `Get-Service wuauserv` | Running/Stopped + StartType |
| **Days Since Update** | Cálculo por data do último KB | Alerta visual por cor (verde <30d, amarelo <60d, vermelho >60d) |
| **Compliance Score** | `(installed/total) * 100` | Compliant ≥95%, Warning ≥75%, Non-Compliant <75% |
| **Multi-Server** | `-ComputerNames` array | Audita lista de servidores em loop sequencial |
| **HTML Report** | `Out-File -Encoding utf8` | Dark theme com drill-down por servidor |
| **CSV Export** | `Export-Csv` | Uma linha por KB por servidor para pivot em Excel |

---

## Requisitos

- PowerShell 5.1+
- Windows Server 2016/2019/2022 ou Windows 10/11
- Para servidores remotos: WinRM habilitado e credenciais com acesso
- Execução como Administrador

---

## Uso

```powershell
# Servidor local
.\patch_checker.ps1

# Servidor remoto específico
.\patch_checker.ps1 -ComputerNames "SRV-DC01"

# Lista de servidores
.\patch_checker.ps1 -ComputerNames "SRV-DC01","SRV-FS01","SRV-APP01"

# Definir diretório de saída
.\patch_checker.ps1 -ComputerNames "SRV-DC01" -OutputDir "C:\Reports"

# Alterar threshold de "desatualizado" (padrão 30 dias)
.\patch_checker.ps1 -DaysOldThreshold 60
```

---

## Saída Esperada

```
============================================================
  PATCH COMPLIANCE CHECKER v1.0 — TrustIT
  Auditing 3 server(s)
============================================================
[*] Auditing: SRV-DC01
    Status : Compliant (96.7%)
    OS     : Windows Server 2022 Datacenter
    Missing: 0 critical KBs
    WU Svc : Running

[*] Auditing: SRV-FS01
    Status : Non-Compliant (60.0%)
    OS     : Windows Server 2019 Standard
    Missing: 6 critical KBs
    WU Svc : Stopped

[SUMMARY]
  Total Servers  : 3
  Compliant      : 1
  Warning        : 1
  Non-Compliant  : 1

[+] HTML report: patch_compliance_20260424_103000.html
[+] CSV report:  patch_compliance_20260424_103000.csv
[+] Audit complete.
```

---

## Baseline de KBs Críticos Incluídos

| KB | CVE / Vulnerabilidade |
|---|---|
| KB4013389 | MS17-010 — EternalBlue (SMB RCE) |
| KB5004442 | CVE-2021-34527 — PrintNightmare |
| KB5025885 | BlackLotus UEFI Bootkit Mitigation |
| KB5005568 | CVE-2021-36942 — LSARPC Hardening |
| KB3011780 | MS14-068 — Kerberos Privilege Escalation |
| KB5034765 | Windows Server 2022 Cumulative Feb 2024 |
| KB5034763 | Windows Server 2019 Cumulative Feb 2024 |
| + 8 outros KBs críticos | ... |

> Para atualizar a baseline, edite o array `$CriticalKBs` no topo do script.

---

## Relatório CSV

O CSV gerado é compatível com importação no Excel/Power BI para análise de tendências:

```
ComputerName,OS,KBNumber,Description,KBSeverity,Status,ComplianceScore,WUService,DaysSinceUpdate,AuditDate
SRV-DC01,Windows Server 2022,KB4013389,MS17-010 EternalBlue,Critical,Installed,96.7,Running,12,2026-04-24
SRV-FS01,Windows Server 2019,KB4013389,MS17-010 EternalBlue,Critical,MISSING,60.0,Stopped,94,2026-04-24
```

---

*TrustIT — Lucas Santos | Analista TI N3 | Cibersegurança Windows/AD*
