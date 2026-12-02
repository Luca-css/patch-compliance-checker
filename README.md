# patch-compliance-checker

Auditoria de conformidade de patches em servidores Windows contra uma baseline de KBs críticos, com relatório HTML e CSV.

![CI](https://github.com/Luca-css/patch-compliance-checker/actions/workflows/ci.yml/badge.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?logo=powershell&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

`patch_checker.ps1` audita um ou mais servidores (local ou remotos), lista os hotfixes instalados, compara-os com uma baseline de 15 KBs críticos, verifica o serviço Windows Update e calcula um score de compliance por servidor. O resultado é exibido no console e exportado em HTML (tema escuro, com detalhamento por servidor) e CSV.

## Funcionalidades

| Funcionalidade | Fonte | Detalhe |
|----------------|-------|---------|
| Conectividade | `Test-Connection` | Hosts remotos sem resposta são marcados como `Unreachable` |
| Sistema operacional | `Get-CimInstance CIM_OperatingSystem` | Caption, versão, último boot e dias desde o boot |
| Hotfixes | `Get-HotFix` | KBs instalados e dias desde a instalação mais recente |
| Windows Update | `Get-CimInstance Win32_Service` (`wuauserv`) | Estado (Running/Stopped) e tipo de inicialização |
| Baseline de KBs | Comparação em memória | 15 KBs críticos (MS17-010/EternalBlue, PrintNightmare, BlackLotus, MS14-068, CUs 2024…) |
| Score | `instalados / total × 100` | Compliant ≥ 95, Warning ≥ 75, Non-Compliant < 75 |
| Vários servidores | `-ComputerNames` | Auditoria sequencial de uma lista de hosts |
| Relatórios | HTML + CSV | HTML com cards de resumo e tabela de KBs por servidor; CSV com uma linha por KB por servidor |

## Como funciona

| Camada | Funções |
|--------|---------|
| Baseline | `Get-CriticalKBBaseline` |
| Coleta | `Invoke-ServerAudit` (orquestra `Test-Connection`, CIM e `Get-HotFix`), `Get-WindowsUpdateServiceState` |
| Lógica pura | `Compare-KBBaseline`, `Get-ComplianceScore`, `Get-ComplianceLevel`, `Get-ElapsedDay`, `Get-UpdateAgeColor` |
| Relatórios | `ConvertTo-PatchCsvRow`, `ConvertTo-PatchHtmlReport` |

1. Para cada servidor, `Invoke-ServerAudit` coleta SO, hotfixes e estado do serviço. Falhas parciais são registradas em `Errors` sem interromper a auditoria.
2. `Compare-KBBaseline` marca cada KB da baseline como `Installed` ou `MISSING` (comparação sem diferenciar maiúsculas/minúsculas).
3. `Get-ComplianceScore` calcula o percentual de KBs instalados (uma casa decimal) e `Get-ComplianceLevel` define o status:

   | Score | Status |
   |-------|--------|
   | ≥ 95 | Compliant |
   | ≥ 75 | Warning |
   | < 75 | Non-Compliant |

4. No HTML, a coluna *Last Update* fica verde abaixo de `-DaysOldThreshold` dias, amarela até o dobro e vermelha acima.

O fluxo principal fica em `Invoke-Main` e só roda quando o script é executado diretamente; com dot-source apenas as funções são carregadas.

> A baseline é uma lista de referência fixa (KBs de 2014 a 2024) e deve ser revisada periodicamente. Para alterá-la, edite `Get-CriticalKBBaseline`. Como os KBs de atualização cumulativa são específicos de cada versão do Windows Server, um servidor dificilmente terá 100% — use o relatório como apoio, não como verdade absoluta.

## Requisitos

- Windows PowerShell 5.1 ou PowerShell 7+ em Windows
- Execução como **Administrador**
- Para servidores remotos: WinRM habilitado (CIM) e permissão administrativa no destino; ICMP liberado para o teste de conectividade

## Uso

```powershell
# Servidor local
.\patch_checker.ps1

# Lista de servidores, relatórios em outra pasta
.\patch_checker.ps1 -ComputerNames "SRV-APP01", "SRV-FS01" -OutputDir "C:\Reports"

# Considerar "desatualizado" a partir de 60 dias (afeta as cores do HTML)
.\patch_checker.ps1 -DaysOldThreshold 60
```

| Parâmetro | Tipo | Padrão | Descrição |
|-----------|------|--------|-----------|
| `-ComputerNames` | string[] | computador local | Servidores a auditar |
| `-OutputDir` | string | pasta do script | Destino do HTML e do CSV |
| `-DaysOldThreshold` | int | `30` | Limite (dias desde o último hotfix) usado nas cores do HTML |

## Exemplo de saída

```text
============================================================
  PATCH COMPLIANCE CHECKER v1.1 — TrustIT
  Auditing 2 server(s)
============================================================
[*] Auditing: SRV-APP01
    Status : Warning (80%)
    OS     : Microsoft Windows Server 2022 Standard
    Missing: 3 critical KBs
    WU Svc : Running
[*] Auditing: SRV-FS01
    Status : Unreachable (0%)
    OS     : Unknown
    Missing: 0 critical KBs
    WU Svc : Unknown
    Errors : Host unreachable
[+] HTML report: C:\Reports\patch_compliance_20260424_103000.html
[+] CSV report: C:\Reports\patch_compliance_20260424_103000.csv

[SUMMARY]
  Total Servers  : 2
  Compliant      : 0
  Warning        : 1
  Non-Compliant  : 0

[+] Audit complete.
```

CSV (uma linha por KB por servidor):

```text
"ComputerName","OS","KBNumber","Description","KBSeverity","Status","ComplianceScore","WUService","DaysSinceUpdate","AuditDate"
"SRV-APP01","Microsoft Windows Server 2022 Standard","KB4013389","MS17-010 EternalBlue Patch","Critical","Installed","80","Running","12","2026-04-24 10:30:00"
```

## Testes

Testes com [Pester 5+](https://pester.dev): baseline, comparação de KBs, score, níveis, helpers, geração de CSV/HTML e `Invoke-ServerAudit` com `Test-Connection`, `Get-CimInstance` e `Get-HotFix` simulados via `Mock`.

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester -Path ./tests -Output Detailed

# Lint
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

O workflow [`ci.yml`](.github/workflows/ci.yml) executa lint e testes a cada push e pull request.

## Estrutura

```text
patch-compliance-checker/
├── patch_checker.ps1               # auditor de patches
├── tests/
│   └── PatchChecker.Tests.ps1      # testes Pester
├── PSScriptAnalyzerSettings.psd1   # regras de lint
├── .github/workflows/ci.yml        # pipeline de CI
├── LICENSE
└── README.md
```

## Aviso legal

Execute apenas em servidores que você administra ou que está formalmente autorizado a auditar. O relatório revela patches ausentes e deve ser tratado como informação sensível.

## Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE).
