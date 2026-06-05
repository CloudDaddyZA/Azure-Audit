function Invoke-WAFOperationalExcellence {
    <#
    .SYNOPSIS
        Assesses WAF Operational Excellence pillar: monitoring, alerting, automation, DevOps practices.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check for resources without diagnostic settings
        $resourcesWithoutDiag = $sub.Resources | Where-Object {
            $_.ResourceId -notin ($sub.DiagnosticSettings | ForEach-Object { $_.ResourceId })
        }
        $criticalTypes = @(
            "Microsoft.Compute/virtualMachines",
            "Microsoft.Web/sites",
            "Microsoft.Sql/servers",
            "Microsoft.KeyVault/vaults",
            "Microsoft.Network/applicationGateways",
            "Microsoft.Network/loadBalancers"
        )
        $criticalWithoutDiag = $resourcesWithoutDiag | Where-Object { $_.ResourceType -in $criticalTypes }
        foreach ($r in $criticalWithoutDiag) {
            $findings += New-Finding -Severity "Medium" -Category "Operational Excellence" `
                -Resource $r.Name -ResourceType $r.ResourceType `
                -SubscriptionId $sub.Id `
                -Description "Resource '$($r.Name)' ($($r.ResourceType)) has no diagnostic settings configured." `
                -Recommendation "Enable diagnostic settings to send logs/metrics to Log Analytics, Storage, or Event Hub." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/operational-excellence/observability"
        }

        # Check for no action groups (no alerting infrastructure)
        if (-not $sub.ActionGroups -or $sub.ActionGroups.Count -eq 0) {
            $findings += New-Finding -Severity "High" -Category "Operational Excellence" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No Action Groups configured - alerts cannot notify anyone." `
                -Recommendation "Create Action Groups with email/SMS/webhook recipients for alert notifications." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/operational-excellence/observability"
        }

        # Check for no metric alerts
        if (-not $sub.Alerts -or $sub.Alerts.Count -eq 0) {
            $findings += New-Finding -Severity "Medium" -Category "Operational Excellence" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No metric alert rules configured in subscription." `
                -Recommendation "Configure alerts for critical metrics (CPU, memory, errors, latency)." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/operational-excellence/observability"
        }

        # Check resource groups without tags
        $rgWithoutTags = $sub.ResourceGroups | Where-Object {
            -not $_.Tags -or $_.Tags.Count -eq 0
        }
        foreach ($rg in $rgWithoutTags) {
            $findings += New-Finding -Severity "Low" -Category "Operational Excellence" `
                -Resource $rg.ResourceGroupName -ResourceType "Microsoft.Resources/resourceGroups" `
                -SubscriptionId $sub.Id `
                -Description "Resource Group '$($rg.ResourceGroupName)' has no tags." `
                -Recommendation "Apply tags (environment, owner, cost-center) for operational management." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/operational-excellence/formalize-operations-tasks"
        }

        # Check for resources without locks on production
        foreach ($rg in $sub.ResourceGroups) {
            $locks = Get-AzResourceLock -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue
            if (-not $locks -and $rg.Tags -and ($rg.Tags["environment"] -eq "production" -or $rg.Tags["env"] -eq "prod")) {
                $findings += New-Finding -Severity "Medium" -Category "Operational Excellence" `
                    -Resource $rg.ResourceGroupName -ResourceType "Microsoft.Resources/resourceGroups" `
                    -SubscriptionId $sub.Id `
                    -Description "Production resource group '$($rg.ResourceGroupName)' has no resource locks." `
                    -Recommendation "Apply CanNotDelete or ReadOnly locks on production resource groups." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/operational-excellence/formalize-operations-tasks"
            }
        }
    }

    return @{
        Pillar   = "Operational Excellence"
        Findings = $findings
        Score    = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-WAFOperationalExcellence
