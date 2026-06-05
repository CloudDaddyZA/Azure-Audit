function Get-AuditDiscovery {
    <#
    .SYNOPSIS
        Discovers Azure subscriptions and resources for audit.
    #>
    [CmdletBinding()]
    param(
        [string]$SubscriptionId
    )

    $subscriptions = @()

    if ($SubscriptionId) {
        $sub = Get-AzSubscription -SubscriptionId $SubscriptionId
        $subscriptions += $sub
    } else {
        $subscriptions = Get-AzSubscription | Where-Object { $_.State -eq 'Enabled' }
    }

    $allResources = @()
    $subscriptionDetails = @()

    foreach ($sub in $subscriptions) {
        Write-Verbose "  Scanning subscription: $($sub.Name)"
        Set-AzContext -SubscriptionId $sub.Id -TenantId $sub.TenantId | Out-Null

        $resources = Get-AzResource
        $resourceGroups = Get-AzResourceGroup
        $policyAssignments = Get-AzPolicyAssignment -ErrorAction SilentlyContinue
        $roleAssignments = Get-AzRoleAssignment -ErrorAction SilentlyContinue
        $advisorRecs = Get-AzAdvisorRecommendation -ErrorAction SilentlyContinue

        # Get network resources
        $nsgs = Get-AzNetworkSecurityGroup -ErrorAction SilentlyContinue
        $vnets = Get-AzVirtualNetwork -ErrorAction SilentlyContinue
        $publicIps = Get-AzPublicIpAddress -ErrorAction SilentlyContinue
        $keyVaults = Get-AzKeyVault -ErrorAction SilentlyContinue

        # Get compute resources
        $vms = Get-AzVM -ErrorAction SilentlyContinue
        $webApps = Get-AzWebApp -ErrorAction SilentlyContinue
        $storageAccounts = Get-AzStorageAccount -ErrorAction SilentlyContinue
        $sqlServers = Get-AzSqlServer -ErrorAction SilentlyContinue

        # Get monitoring
        $diagnosticSettings = @()
        foreach ($r in $resources | Select-Object -First 100) {
            $diag = Get-AzDiagnosticSetting -ResourceId $r.ResourceId -ErrorAction SilentlyContinue
            if ($diag) { $diagnosticSettings += @{ ResourceId = $r.ResourceId; Settings = $diag } }
        }

        $actionGroups = Get-AzActionGroup -ErrorAction SilentlyContinue
        $alerts = Get-AzMetricAlertRuleV2 -ErrorAction SilentlyContinue

        $subDetail = @{
            Id                  = $sub.Id
            Name                = $sub.Name
            TenantId            = $sub.TenantId
            Resources           = $resources
            ResourceGroups      = $resourceGroups
            PolicyAssignments   = $policyAssignments
            RoleAssignments     = $roleAssignments
            AdvisorRecommendations = $advisorRecs
            NSGs                = $nsgs
            VNets               = $vnets
            PublicIPs           = $publicIps
            KeyVaults           = $keyVaults
            VMs                 = $vms
            WebApps             = $webApps
            StorageAccounts     = $storageAccounts
            SqlServers          = $sqlServers
            DiagnosticSettings  = $diagnosticSettings
            ActionGroups        = $actionGroups
            Alerts              = $alerts
        }

        $subscriptionDetails += $subDetail
        $allResources += $resources
    }

    return @{
        Subscriptions   = $subscriptionDetails
        TotalResources  = $allResources.Count
        AllResources    = $allResources
    }
}

Export-ModuleMember -Function Get-AuditDiscovery
