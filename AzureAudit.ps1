<#
.SYNOPSIS
    Azure Audit Tool - WAF & CAF Assessment
.DESCRIPTION
    Audits an Azure tenant or subscription and performs Well-Architected Framework (WAF)
    and Cloud Adoption Framework (CAF) assessments against discovered resources.
.PARAMETER SubscriptionId
    Optional. Audit a specific subscription. If omitted, audits all subscriptions in the tenant.
.PARAMETER TenantId
    Optional. Specify the tenant to audit. Uses default tenant if omitted.
.PARAMETER OutputPath
    Path for report output. Defaults to ./output
.PARAMETER SkipWAF
    Skip WAF assessment.
.PARAMETER SkipCAF
    Skip CAF assessment.
.EXAMPLE
    .\AzureAudit.ps1
    Audits all subscriptions in the default tenant.
.EXAMPLE
    .\AzureAudit.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000"
    Audits a specific subscription.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $false)]
    [string]$TenantId,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = (Join-Path $PSScriptRoot "output"),

    [switch]$SkipWAF,
    [switch]$SkipCAF
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Import modules
$modulesPath = Join-Path $PSScriptRoot "modules"
Import-Module (Join-Path $modulesPath "Auth.psm1") -Force
Import-Module (Join-Path $modulesPath "Discovery.psm1") -Force
Import-Module (Join-Path $modulesPath "Reporting.psm1") -Force

# WAF modules
$wafPath = Join-Path $modulesPath "WAF"
Import-Module (Join-Path $wafPath "Reliability.psm1") -Force
Import-Module (Join-Path $wafPath "Security.psm1") -Force
Import-Module (Join-Path $wafPath "CostOptimization.psm1") -Force
Import-Module (Join-Path $wafPath "OperationalExcellence.psm1") -Force
Import-Module (Join-Path $wafPath "PerformanceEfficiency.psm1") -Force

# CAF modules
$cafPath = Join-Path $modulesPath "CAF"
Import-Module (Join-Path $cafPath "Governance.psm1") -Force
Import-Module (Join-Path $cafPath "SecurityBaseline.psm1") -Force
Import-Module (Join-Path $cafPath "IdentityBaseline.psm1") -Force
Import-Module (Join-Path $cafPath "ResourceConsistency.psm1") -Force
Import-Module (Join-Path $cafPath "CostManagement.psm1") -Force

# Banner
Write-Host ""
Write-Host "+------------------------------------------------------+" -ForegroundColor Cyan
Write-Host "|          Azure Audit - WAF & CAF Assessment          |" -ForegroundColor Cyan
Write-Host "+------------------------------------------------------+" -ForegroundColor Cyan
Write-Host ""

# Step 1: Authenticate
Write-Host "[1/5] Authenticating to Azure..." -ForegroundColor Yellow
$authContext = Connect-AzureAudit -TenantId $TenantId
Write-Host "  Authenticated as: $($authContext.Account)" -ForegroundColor Green

# Step 2: Discover subscriptions and resources
Write-Host "[2/5] Discovering resources..." -ForegroundColor Yellow
$discovery = Get-AuditDiscovery -SubscriptionId $SubscriptionId
Write-Host "  Found $($discovery.Subscriptions.Count) subscription(s), $($discovery.TotalResources) resources" -ForegroundColor Green

# Step 3: WAF Assessment
$wafResults = $null
if (-not $SkipWAF) {
    Write-Host "[3/5] Running WAF Assessment..." -ForegroundColor Yellow
    $wafResults = @{
        Reliability            = Invoke-WAFReliability -Discovery $discovery
        Security               = Invoke-WAFSecurity -Discovery $discovery
        CostOptimization       = Invoke-WAFCostOptimization -Discovery $discovery
        OperationalExcellence  = Invoke-WAFOperationalExcellence -Discovery $discovery
        PerformanceEfficiency  = Invoke-WAFPerformanceEfficiency -Discovery $discovery
    }
    $totalFindings = ($wafResults.Values | ForEach-Object { $_.Findings.Count } | Measure-Object -Sum).Sum
    Write-Host "  WAF Assessment complete: $totalFindings findings" -ForegroundColor Green
} else {
    Write-Host "[3/5] Skipping WAF Assessment" -ForegroundColor DarkGray
}

# Step 4: CAF Assessment
$cafResults = $null
if (-not $SkipCAF) {
    Write-Host "[4/5] Running CAF Assessment..." -ForegroundColor Yellow
    $cafResults = @{
        Governance            = Invoke-CAFGovernance -Discovery $discovery
        SecurityBaseline      = Invoke-CAFSecurityBaseline -Discovery $discovery
        IdentityBaseline      = Invoke-CAFIdentityBaseline -Discovery $discovery
        ResourceConsistency   = Invoke-CAFResourceConsistency -Discovery $discovery
        CostManagement        = Invoke-CAFCostManagement -Discovery $discovery
    }
    $totalFindings = ($cafResults.Values | ForEach-Object { $_.Findings.Count } | Measure-Object -Sum).Sum
    Write-Host "  CAF Assessment complete: $totalFindings findings" -ForegroundColor Green
} else {
    Write-Host "[4/5] Skipping CAF Assessment" -ForegroundColor DarkGray
}

# Step 5: Generate Reports
Write-Host "[5/5] Generating reports..." -ForegroundColor Yellow
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$auditScope = if ($SubscriptionId) { "Subscription: $SubscriptionId" } else { "Full Tenant" }
$reportData = @{
    Metadata   = @{
        GeneratedAt   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss UTC")
        TenantId      = $authContext.TenantId
        Account       = $authContext.Account
        Scope         = $auditScope
    }
    Discovery  = $discovery
    WAF        = $wafResults
    CAF        = $cafResults
}

$jsonPath = Export-AuditJson -Data $reportData -OutputPath $OutputPath
$htmlPath = Export-AuditHtml -Data $reportData -OutputPath $OutputPath -TemplatePath (Join-Path (Join-Path $PSScriptRoot "templates") "report.html")

Write-Host ""
Write-Host "  Reports generated:" -ForegroundColor Green
Write-Host "    JSON: $jsonPath" -ForegroundColor White
Write-Host "    HTML: $htmlPath" -ForegroundColor White
Write-Host ""
Write-Host "Audit complete." -ForegroundColor Cyan
