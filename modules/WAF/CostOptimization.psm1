function Invoke-WAFCostOptimization {
    <#
    .SYNOPSIS
        Assesses WAF Cost Optimization pillar: right-sizing, unused resources, reservations.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check for unattached managed disks
        $disks = Get-AzDisk -ResourceGroupName * -ErrorAction SilentlyContinue |
            Where-Object { $_.ManagedBy -eq $null -and $_.DiskState -eq "Unattached" }
        foreach ($disk in $disks) {
            $findings += New-Finding -Severity "Medium" -Category "Cost Optimization" `
                -Resource $disk.Name -ResourceType "Microsoft.Compute/disks" `
                -SubscriptionId $sub.Id `
                -Description "Managed disk '$($disk.Name)' is unattached (wasting cost)." `
                -Recommendation "Delete unattached disks or attach them to VMs." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/cost-optimization/optimize-component-costs"
        }

        # Check for unassociated public IPs
        foreach ($pip in $sub.PublicIPs) {
            if (-not $pip.IpConfiguration) {
                $findings += New-Finding -Severity "Low" -Category "Cost Optimization" `
                    -Resource $pip.Name -ResourceType "Microsoft.Network/publicIPAddresses" `
                    -SubscriptionId $sub.Id `
                    -Description "Public IP '$($pip.Name)' is not associated with any resource." `
                    -Recommendation "Delete unused Public IPs to avoid charges." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/cost-optimization/optimize-component-costs"
            }
        }

        # Check VMs that are stopped but not deallocated
        foreach ($vm in $sub.VMs) {
            $vmStatus = Get-AzVM -Name $vm.Name -ResourceGroupName $vm.ResourceGroupName -Status -ErrorAction SilentlyContinue
            $powerState = ($vmStatus.Statuses | Where-Object { $_.Code -like "PowerState/*" }).Code
            if ($powerState -eq "PowerState/stopped") {
                $findings += New-Finding -Severity "High" -Category "Cost Optimization" `
                    -Resource $vm.Name -ResourceType "Microsoft.Compute/virtualMachines" `
                    -SubscriptionId $sub.Id `
                    -Description "VM '$($vm.Name)' is stopped but NOT deallocated (still incurring compute charges)." `
                    -Recommendation "Deallocate VMs when not in use, or use auto-shutdown schedules." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/cost-optimization/optimize-component-costs"
            }
        }

        # Check App Service Plans with low utilization
        $appPlans = Get-AzAppServicePlan -ErrorAction SilentlyContinue
        foreach ($plan in $appPlans) {
            if ($plan.Sku.Tier -ne "Free" -and $plan.Sku.Tier -ne "Shared") {
                $apps = Get-AzWebApp -AppServicePlan $plan.Name -ErrorAction SilentlyContinue
                if ($apps.Count -eq 0) {
                    $findings += New-Finding -Severity "Medium" -Category "Cost Optimization" `
                        -Resource $plan.Name -ResourceType "Microsoft.Web/serverFarms" `
                        -SubscriptionId $sub.Id `
                        -Description "App Service Plan '$($plan.Name)' ($($plan.Sku.Name)) has no apps deployed." `
                        -Recommendation "Delete empty App Service Plans or consolidate apps." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/cost-optimization/consolidation"
                }
            }
        }

        # Leverage Advisor cost recommendations
        $costRecs = $sub.AdvisorRecommendations | Where-Object { $_.Category -eq "Cost" }
        foreach ($rec in $costRecs) {
            $resName = if ($rec.ImpactedField) { $rec.ImpactedField } else { "Unknown" }
            $findings += New-Finding -Severity "Medium" -Category "Cost Optimization" `
                -Resource $resName -ResourceType $resName `
                -SubscriptionId $sub.Id `
                -Description "Advisor: $($rec.ShortDescription.Problem)" `
                -Recommendation $rec.ShortDescription.Solution `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/cost-optimization/overview"
        }
    }

    return @{
        Pillar   = "Cost Optimization"
        Findings = $findings
        Score    = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-WAFCostOptimization
