BeforeAll {
    # Stub: torna os testes independentes do Get-HotFix do runner.
    function Get-HotFix {
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub substituído por Mock')]
        param([string[]]$ComputerName)
    }

    . "$PSScriptRoot/../patch_checker.ps1"
}

Describe 'patch_checker.ps1' {

    Context 'Baseline' {
        It 'contém 15 KBs únicos no formato KBnnnnnnn' {
            $ids = @(Get-CriticalKBBaseline | ForEach-Object { $_.KB })
            $ids.Count | Should -Be 15
            @($ids | Select-Object -Unique).Count | Should -Be 15
            $ids | ForEach-Object { $_ | Should -Match '^KB\d{7}$' }
        }

        It 'não executa a auditoria ao ser dot-sourced' {
            Get-Command Invoke-Main -CommandType Function | Should -Not -BeNullOrEmpty
        }
    }

    Context 'Compare-KBBaseline' {
        BeforeAll {
            $script:miniBaseline = @(
                @{ KB = 'KB0000001'; Description = 'A'; Severity = 'Critical' }
                @{ KB = 'KB0000002'; Description = 'B'; Severity = 'High' }
            )
        }

        It 'compara sem diferenciar maiúsculas/minúsculas' {
            $r = @(Compare-KBBaseline -InstalledIds @('kb0000001') -Baseline $script:miniBaseline)
            $r[0].Status | Should -Be 'Installed'
            $r[1].Status | Should -Be 'MISSING'
        }

        It 'marca tudo como ausente quando não há hotfixes' {
            $r = @(Compare-KBBaseline -InstalledIds @() -Baseline $script:miniBaseline)
            @($r | Where-Object Status -eq 'MISSING').Count | Should -Be 2
        }
    }

    Context 'Score e nível de compliance' {
        It 'calcula o percentual com uma casa decimal' {
            $kb = @(1..14 | ForEach-Object { [pscustomobject]@{ Status = 'Installed' } }) + @([pscustomobject]@{ Status = 'MISSING' })
            Get-ComplianceScore -KBResults $kb | Should -Be 93.3
        }

        It 'retorna 0 sem resultados' {
            Get-ComplianceScore -KBResults @() | Should -Be 0
        }

        It 'classifica <Score> como <Expected>' -TestCases @(
            @{ Score = 100;  Expected = 'Compliant' }
            @{ Score = 95;   Expected = 'Compliant' }
            @{ Score = 94.9; Expected = 'Warning' }
            @{ Score = 75;   Expected = 'Warning' }
            @{ Score = 74.9; Expected = 'Non-Compliant' }
        ) {
            param($Score, $Expected)
            Get-ComplianceLevel -Score $Score | Should -Be $Expected
        }
    }

    Context 'Helpers' {
        It 'Get-UpdateAgeColor respeita o limite configurado' {
            Get-UpdateAgeColor -Days 10 -Threshold 30 | Should -Be '#00ff88'
            Get-UpdateAgeColor -Days 45 -Threshold 30 | Should -Be '#ffdd00'
            Get-UpdateAgeColor -Days 60 -Threshold 30 | Should -Be '#ff4444'
            Get-UpdateAgeColor -Days 45 -Threshold 60 | Should -Be '#00ff88'
        }

        It 'Get-ElapsedDay arredonda para baixo' {
            Get-ElapsedDay -Date ([datetime]'2026-01-01 12:00') -Reference ([datetime]'2026-01-11 08:00') | Should -Be 9
        }
    }

    Context 'Relatórios' {
        BeforeAll {
            $script:audits = @(
                [pscustomobject]@{
                    ComputerName = 'SRV-A'; OSCaption = 'Windows Server 2022'; ComplianceScore = 100; ComplianceStatus = 'Compliant'
                    MissingKBs = @(); WUServiceStatus = 'Running'; DaysSinceUpdate = 5; DaysSinceBoot = 3
                    AllKBResults = @(
                        [pscustomobject]@{ KB = 'KB0000001'; Description = 'A'; Severity = 'Critical'; Status = 'Installed' }
                        [pscustomobject]@{ KB = 'KB0000002'; Description = 'B'; Severity = 'High'; Status = 'Installed' }
                    )
                }
                [pscustomobject]@{
                    ComputerName = '<SRV-B>'; OSCaption = 'Windows Server 2019'; ComplianceScore = 50; ComplianceStatus = 'Non-Compliant'
                    MissingKBs = @('KB0000002'); WUServiceStatus = 'Stopped'; DaysSinceUpdate = 90; DaysSinceBoot = 40
                    AllKBResults = @(
                        [pscustomobject]@{ KB = 'KB0000001'; Description = 'A'; Severity = 'Critical'; Status = 'Installed' }
                        [pscustomobject]@{ KB = 'KB0000002'; Description = 'B'; Severity = 'High'; Status = 'MISSING' }
                    )
                }
            )
        }

        It 'gera uma linha de CSV por KB por servidor' {
            $rows = @(ConvertTo-PatchCsvRow -Audits $script:audits -AuditDate '2026-01-01 00:00:00')
            $rows.Count | Should -Be 4
            $rows[3].ComputerName | Should -Be '<SRV-B>'
            $rows[3].Status | Should -Be 'MISSING'
            $rows[0].AuditDate | Should -Be '2026-01-01 00:00:00'
        }

        It 'gera HTML com contadores e valores escapados' {
            $html = ConvertTo-PatchHtmlReport -Audits $script:audits -BaselineCount 2 -ReportHost 'HOST' -Timestamp 'T'
            $html | Should -Match 'Servers Audited</div><div class="val" style="color:#00d4ff">2<'
            $html | Should -Match 'Non-Compliant</div><div class="val" style="color:#ff4444">1<'
            $html | Should -Match '&lt;SRV-B&gt;'
            $html | Should -Not -Match '<SRV-B>'
        }
    }

    Context 'Invoke-ServerAudit (mocks)' {
        It 'marca host inacessível sem consultar CIM' {
            Mock Test-Connection { $false }
            Mock Get-CimInstance { }
            $r = Invoke-ServerAudit -Computer 'SRV-OFFLINE-TEST'
            $r.ComplianceStatus | Should -Be 'Unreachable'
            $r.Reachable | Should -BeFalse
            Should -Invoke Get-CimInstance -Times 0 -Exactly
        }

        It 'consolida SO, hotfixes e serviço em um resultado Compliant' {
            Mock Test-Connection { $true }
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'CIM_OperatingSystem' } {
                [pscustomobject]@{ Caption = 'Windows Server 2022'; Version = '10.0.20348'; LastBootUpTime = (Get-Date).AddDays(-10) }
            }
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } {
                [pscustomobject]@{ State = 'Running'; StartMode = 'Auto' }
            }
            Mock Get-HotFix {
                Get-CriticalKBBaseline | ForEach-Object {
                    [pscustomobject]@{ HotFixID = $_.KB.ToLower(); Description = 'Update'; InstalledOn = (Get-Date).AddDays(-20); InstalledBy = 'SYSTEM' }
                }
            }

            $r = Invoke-ServerAudit -Computer 'SRV-TEST'
            $r.Reachable        | Should -BeTrue
            $r.OSCaption        | Should -Be 'Windows Server 2022'
            $r.DaysSinceBoot    | Should -Be 10
            $r.DaysSinceUpdate  | Should -Be 20
            $r.WUServiceStatus  | Should -Be 'Running'
            $r.WUServiceStart   | Should -Be 'Automatic'
            $r.ComplianceScore  | Should -Be 100
            $r.ComplianceStatus | Should -Be 'Compliant'
            @($r.MissingKBs).Count | Should -Be 0
            @($r.Errors).Count | Should -Be 0
        }

        It 'registra erro e fica Non-Compliant quando Get-HotFix falha' {
            Mock Test-Connection { $true }
            Mock Get-CimInstance { throw 'CIM indisponível' }
            Mock Get-HotFix { throw 'acesso negado' }

            $r = Invoke-ServerAudit -Computer 'SRV-TEST'
            $r.ComplianceStatus | Should -Be 'Non-Compliant'
            @($r.MissingKBs).Count | Should -Be 15
            ($r.Errors -join ';') | Should -Match 'Get-HotFix failed'
            ($r.Errors -join ';') | Should -Match 'WU service query failed'
        }
    }
}
