function Export-AuditJson {
    <#
    .SYNOPSIS
        Exports audit results to JSON file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Data,

        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $fileName = "AzureAudit-$timestamp.json"
    $filePath = Join-Path $OutputPath $fileName

    # Build a clean export object
    $exportObj = @{
        metadata = $Data.Metadata
        summary  = @{
            totalResources  = $Data.Discovery.TotalResources
            subscriptions   = $Data.Discovery.Subscriptions.Count
            waf             = @{}
            caf             = @{}
        }
        wafFindings = @()
        cafFindings = @()
    }

    if ($Data.WAF) {
        foreach ($pillar in $Data.WAF.Keys) {
            $result = $Data.WAF[$pillar]
            $exportObj.summary.waf[$pillar] = @{
                score         = $result.Score
                findingsCount = $result.Findings.Count
                critical      = ($result.Findings | Where-Object { $_.Severity -eq "Critical" }).Count
                high          = ($result.Findings | Where-Object { $_.Severity -eq "High" }).Count
                medium        = ($result.Findings | Where-Object { $_.Severity -eq "Medium" }).Count
                low           = ($result.Findings | Where-Object { $_.Severity -eq "Low" }).Count
            }
            $exportObj.wafFindings += $result.Findings
        }
    }

    if ($Data.CAF) {
        foreach ($discipline in $Data.CAF.Keys) {
            $result = $Data.CAF[$discipline]
            $exportObj.summary.caf[$discipline] = @{
                score         = $result.Score
                findingsCount = $result.Findings.Count
                critical      = ($result.Findings | Where-Object { $_.Severity -eq "Critical" }).Count
                high          = ($result.Findings | Where-Object { $_.Severity -eq "High" }).Count
                medium        = ($result.Findings | Where-Object { $_.Severity -eq "Medium" }).Count
                low           = ($result.Findings | Where-Object { $_.Severity -eq "Low" }).Count
            }
            $exportObj.cafFindings += $result.Findings
        }
    }

    $exportObj | ConvertTo-Json -Depth 10 | Out-File -FilePath $filePath -Encoding UTF8
    return $filePath
}

function Export-AuditHtml {
    <#
    .SYNOPSIS
        Exports audit results to HTML report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Data,

        [Parameter(Mandatory)]
        [string]$OutputPath,

        [Parameter(Mandatory)]
        [string]$TemplatePath
    )

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $fileName = "AzureAudit-$timestamp.html"
    $filePath = Join-Path $OutputPath $fileName

    # Read template
    $template = Get-Content $TemplatePath -Raw

    # Build WAF scores
    $wafScoresJson = "{}"
    $wafFindingsHtml = ""
    if ($Data.WAF) {
        $wafScores = @{}
        foreach ($pillar in $Data.WAF.Keys) {
            $result = $Data.WAF[$pillar]
            $wafScores[$pillar] = $result.Score
            $wafFindingsHtml += Build-FindingsTable -Findings $result.Findings -Title "WAF: $($result.Pillar)"
        }
        $wafScoresJson = ($wafScores | ConvertTo-Json -Compress)
    }

    # Build CAF scores
    $cafScoresJson = "{}"
    $cafFindingsHtml = ""
    if ($Data.CAF) {
        $cafScores = @{}
        foreach ($discipline in $Data.CAF.Keys) {
            $result = $Data.CAF[$discipline]
            $cafScores[$discipline] = $result.Score
            $cafFindingsHtml += Build-FindingsTable -Findings $result.Findings -Title "CAF: $($result.Discipline)"
        }
        $cafScoresJson = ($cafScores | ConvertTo-Json -Compress)
    }

    # Build summary stats
    $totalWafFindings = 0
    $totalCafFindings = 0
    if ($Data.WAF) { $totalWafFindings = ($Data.WAF.Values | ForEach-Object { $_.Findings.Count } | Measure-Object -Sum).Sum }
    if ($Data.CAF) { $totalCafFindings = ($Data.CAF.Values | ForEach-Object { $_.Findings.Count } | Measure-Object -Sum).Sum }

    # Replace placeholders in template
    $html = $template
    $html = $html -replace "{{GENERATED_AT}}", $Data.Metadata.GeneratedAt
    $html = $html -replace "{{TENANT_ID}}", $Data.Metadata.TenantId
    $html = $html -replace "{{SCOPE}}", $Data.Metadata.Scope
    $html = $html -replace "{{TOTAL_RESOURCES}}", $Data.Discovery.TotalResources
    $html = $html -replace "{{SUBSCRIPTION_COUNT}}", $Data.Discovery.Subscriptions.Count
    $html = $html -replace "{{WAF_FINDINGS_COUNT}}", $totalWafFindings
    $html = $html -replace "{{CAF_FINDINGS_COUNT}}", $totalCafFindings
    $html = $html.Replace('{{WAF_SCORES_JSON}}', $wafScoresJson)
    $html = $html.Replace('{{CAF_SCORES_JSON}}', $cafScoresJson)
    $html = $html -replace "{{WAF_FINDINGS_HTML}}", $wafFindingsHtml
    $html = $html -replace "{{CAF_FINDINGS_HTML}}", $cafFindingsHtml

    $html | Out-File -FilePath $filePath -Encoding UTF8
    return $filePath
}

function Build-FindingsTable {
    param(
        [array]$Findings,
        [string]$Title
    )

    if (-not $Findings -or $Findings.Count -eq 0) {
        return "<div class='section'><h3>$Title</h3><p class='no-findings'>No findings - all checks passed.</p></div>"
    }

    $html = "<div class='section'><h3>$Title</h3><table class='findings-table'>"
    $html += "<thead><tr><th>Severity</th><th>Resource</th><th>Description</th><th>Recommendation</th></tr></thead><tbody>"

    foreach ($f in ($Findings | Sort-Object @{Expression={
        switch ($_.Severity) { "Critical" {0} "High" {1} "Medium" {2} "Low" {3} default {4} }
    }})) {
        $severityClass = $f.Severity.ToLower()
        $linkHtml = ""
        if ($f.WAFLink) { $linkHtml = " <a href='$($f.WAFLink)' target='_blank'>[WAF Docs]</a>" }
        if ($f.CAFLink) { $linkHtml = " <a href='$($f.CAFLink)' target='_blank'>[CAF Docs]</a>" }

        $html += "<tr class='severity-$severityClass'>"
        $html += "<td><span class='badge badge-$severityClass'>$($f.Severity)</span></td>"
        $html += "<td><strong>$([System.Web.HttpUtility]::HtmlEncode($f.Resource))</strong><br/><small>$([System.Web.HttpUtility]::HtmlEncode($f.ResourceType))</small></td>"
        $html += "<td>$([System.Web.HttpUtility]::HtmlEncode($f.Description))</td>"
        $html += "<td>$([System.Web.HttpUtility]::HtmlEncode($f.Recommendation))$linkHtml</td>"
        $html += "</tr>"
    }

    $html += "</tbody></table></div>"
    return $html
}

Export-ModuleMember -Function Export-AuditJson, Export-AuditHtml
