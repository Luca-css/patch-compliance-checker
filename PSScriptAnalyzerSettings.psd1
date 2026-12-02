@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Ferramenta de console: a saída colorida via Write-Host é intencional
        # e não faz parte do pipeline (o resultado real é o arquivo HTML/CSV).
        'PSAvoidUsingWriteHost'
    )
}
