function Invoke-CAFResourceConsistency {
    <#
    .SYNOPSIS
        Assesses CAF Resource Consistency discipline: resource organization, deployment standards, lifecycle management.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check resource group organization
        $emptyRGs = $sub.ResourceGroups | Where-Object {
            $resources = $sub.Resources | Where-Object { $_.ResourceGroupName -eq $_.ResourceGroupName }
            $resources.Count -eq 0
        }
        # Better check for empty resource groups
        foreach ($rg in $sub.ResourceGroups) {
            $rgResources = $sub.Resources | Where-Object { $_.ResourceGroupName -eq $rg.ResourceGroupName }
            if ($rgResources.Count -eq 0) {
                $findings += New-Finding -Severity "Low" -Category "Resource Consistency" `
                    -Resource $rg.ResourceGroupName -ResourceType "Microsoft.Resources/resourceGroups" `
                    -SubscriptionId $sub.Id `
                    -Description "Resource group '$($rg.ResourceGroupName)' is empty." `
                    -Recommendation "Remove empty resource groups to reduce clutter and improve manageability." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/organize-subscriptions"
            }
        }

        # Check for resources in inconsistent regions (sprawl)
        $regions = $sub.Resources | Group-Object Location | Sort-Object Count -Descending
        if ($regions.Count -gt 5) {
            $regionList = ($regions | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ", "
            $findings += New-Finding -Severity "Medium" -Category "Resource Consistency" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "Resources deployed across $($regions.Count) regions: $regionList" `
                -Recommendation "Consolidate resources to fewer regions unless multi-region is required for DR/latency. Use Azure Policy to restrict allowed locations." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/organize-subscriptions"
        }

        # Check for resource types without consistent deployment patterns
        $resourcesByType = $sub.Resources | Group-Object ResourceType | Where-Object { $_.Count -gt 3 }
        foreach ($typeGroup in $resourcesByType) {
            $typeResources = $typeGroup.Group
            $taggedCount = ($typeResources | Where-Object { $_.Tags -and $_.Tags.Count -gt 0 }).Count
            $taggedPct = [math]::Round(($taggedCount / $typeResources.Count) * 100)

            if ($taggedPct -lt 50 -and $taggedPct -gt 0) {
                $findings += New-Finding -Severity "Low" -Category "Resource Consistency" `
                    -Resource $typeGroup.Name -ResourceType $typeGroup.Name `
                    -SubscriptionId $sub.Id `
                    -Description "Inconsistent tagging across $($typeGroup.Name): only $taggedPct% tagged ($taggedCount of $($typeResources.Count))." `
                    -Recommendation "Apply consistent tagging across all resources of the same type using Policy or IaC templates." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/naming-and-tagging"
            }
        }

        # Check for resources not deployed via ARM/Bicep/Terraform (heuristic: no deployment history)
        $deployments = Get-AzResourceGroupDeployment -ResourceGroupName $sub.ResourceGroups[0].ResourceGroupName -ErrorAction SilentlyContinue |
            Select-Object -First 1
        # Simplified: just check if subscription has any deployments at all
        $subDeployments = Get-AzDeployment -ErrorAction SilentlyContinue
        if (-not $subDeployments -or $subDeployments.Count -eq 0) {
            $findings += New-Finding -Severity "Medium" -Category "Resource Consistency" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No subscription-level deployments found. Resources may be deployed ad-hoc (portal/CLI) without IaC." `
                -Recommendation "Adopt Infrastructure as Code (Bicep/Terraform) for consistent, repeatable deployments." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/considerations/infrastructure-as-code"
        }

        # Check for orphaned NICs
        $nics = Get-AzNetworkInterface -ErrorAction SilentlyContinue | Where-Object { -not $_.VirtualMachine }
        foreach ($nic in $nics) {
            $findings += New-Finding -Severity "Low" -Category "Resource Consistency" `
                -Resource $nic.Name -ResourceType "Microsoft.Network/networkInterfaces" `
                -SubscriptionId $sub.Id `
                -Description "Network interface '$($nic.Name)' is not attached to any VM." `
                -Recommendation "Clean up orphaned network interfaces to maintain resource hygiene." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/resource-consistency"
        }
    }

    return @{
        Discipline = "Resource Consistency"
        Findings   = $findings
        Score      = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-CAFResourceConsistency
