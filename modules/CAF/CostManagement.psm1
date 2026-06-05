function Invoke-CAFCostManagement {
    <#
    .SYNOPSIS
        Assesses CAF Cost Management discipline: budgets, cost allocation, optimization governance.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check for budget existence
        $budgets = Get-AzConsumptionBudget -ErrorAction SilentlyContinue
        if (-not $budgets -or $budgets.Count -eq 0) {
            $findings += New-Finding -Severity "High" -Category "Cost Management" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No Azure Budgets configured for this subscription." `
                -Recommendation "Create budgets with alert thresholds (50%, 75%, 90%, 100%) to proactively manage spend." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/cost-management"
        } else {
            # Check if budgets have alert contacts
            foreach ($budget in $budgets) {
                if (-not $budget.Notification -or $budget.Notification.Count -eq 0) {
                    $findings += New-Finding -Severity "Medium" -Category "Cost Management" `
                        -Resource $budget.Name -ResourceType "Microsoft.Consumption/budgets" `
                        -SubscriptionId $sub.Id `
                        -Description "Budget '$($budget.Name)' has no alert notifications configured." `
                        -Recommendation "Add notification contacts/action groups to budget alerts." `
                        -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/cost-management"
                }
            }
        }

        # Check for cost allocation tags
        $costCenterTagged = ($sub.Resources | Where-Object {
            $_.Tags -and ($_.Tags.ContainsKey("cost-center") -or $_.Tags.ContainsKey("costcenter") -or $_.Tags.ContainsKey("CostCenter"))
        }).Count
        if ($sub.Resources.Count -gt 0) {
            $pct = [math]::Round(($costCenterTagged / $sub.Resources.Count) * 100)
            if ($pct -lt 50) {
                $findings += New-Finding -Severity "Medium" -Category "Cost Management" `
                    -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                    -SubscriptionId $sub.Id `
                    -Description "Only $pct% of resources have a cost-center tag for cost allocation." `
                    -Recommendation "Tag all resources with cost-center for accurate cost allocation and chargeback." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/track-costs"
            }
        }

        # Check for reserved instance recommendations from Advisor
        $riRecs = $sub.AdvisorRecommendations | Where-Object {
            $_.Category -eq "Cost" -and $_.ShortDescription.Problem -match "reservation|reserved"
        }
        if ($riRecs.Count -gt 0) {
            $findings += New-Finding -Severity "Medium" -Category "Cost Management" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "Azure Advisor recommends $($riRecs.Count) reservation purchase(s) for cost savings." `
                -Recommendation "Review Azure Advisor reservation recommendations. Reserved Instances can save 40-72% vs. pay-as-you-go." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/cost-management/best-practices"
        }

        # Check for resources without owner tag (accountability)
        $ownerTagged = ($sub.Resources | Where-Object {
            $_.Tags -and ($_.Tags.ContainsKey("owner") -or $_.Tags.ContainsKey("Owner") -or $_.Tags.ContainsKey("team"))
        }).Count
        if ($sub.Resources.Count -gt 0) {
            $pct = [math]::Round(($ownerTagged / $sub.Resources.Count) * 100)
            if ($pct -lt 50) {
                $findings += New-Finding -Severity "Low" -Category "Cost Management" `
                    -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                    -SubscriptionId $sub.Id `
                    -Description "Only $pct% of resources have an owner/team tag for cost accountability." `
                    -Recommendation "Tag resources with owner/team for cost accountability and chargeback." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/track-costs"
            }
        }

        # Check for auto-shutdown on dev/test VMs
        foreach ($vm in $sub.VMs) {
            $rg = Get-AzResourceGroup -Name $vm.ResourceGroupName -ErrorAction SilentlyContinue
            $isDevTest = $false
            if ($rg.Tags) {
                $isDevTest = $rg.Tags["environment"] -in @("dev", "test", "development", "staging", "sandbox") -or
                             $rg.Tags["env"] -in @("dev", "test", "development", "staging", "sandbox")
            }
            if ($isDevTest) {
                $autoShutdown = Get-AzResource -ResourceId "$($vm.Id)/providers/Microsoft.DevTestLab/schedules/shutdown-computevm-$($vm.Name)" -ErrorAction SilentlyContinue
                if (-not $autoShutdown) {
                    $findings += New-Finding -Severity "Low" -Category "Cost Management" `
                        -Resource $vm.Name -ResourceType "Microsoft.Compute/virtualMachines" `
                        -SubscriptionId $sub.Id `
                        -Description "Dev/Test VM '$($vm.Name)' has no auto-shutdown schedule." `
                        -Recommendation "Enable auto-shutdown on dev/test VMs to avoid paying for idle compute outside business hours." `
                        -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/cost-management/best-practices"
                }
            }
        }
    }

    return @{
        Discipline = "Cost Management"
        Findings   = $findings
        Score      = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-CAFCostManagement
