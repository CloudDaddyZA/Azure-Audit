function Invoke-WAFPerformanceEfficiency {
    <#
    .SYNOPSIS
        Assesses WAF Performance Efficiency pillar: scaling, sizing, caching, performance targets.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check VMs with undersized SKUs for their workload (basic/burstable in prod)
        foreach ($vm in $sub.VMs) {
            if ($vm.HardwareProfile.VmSize -match "Standard_B" ) {
                $rg = Get-AzResourceGroup -Name $vm.ResourceGroupName -ErrorAction SilentlyContinue
                if ($rg.Tags -and ($rg.Tags["environment"] -eq "production" -or $rg.Tags["env"] -eq "prod")) {
                    $findings += New-Finding -Severity "Medium" -Category "Performance Efficiency" `
                        -Resource $vm.Name -ResourceType "Microsoft.Compute/virtualMachines" `
                        -SubscriptionId $sub.Id `
                        -Description "VM '$($vm.Name)' uses burstable B-series in a production environment." `
                        -Recommendation "Use dedicated compute SKUs (D/E/F-series) for production workloads with consistent performance needs." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/performance-efficiency/capacity-planning"
                }
            }
        }

        # Check Web Apps without autoscale
        foreach ($app in $sub.WebApps) {
            $planId = $app.ServerFarmId
            if ($planId) {
                $autoscale = Get-AzAutoscaleSetting -ResourceGroupName $app.ResourceGroup -ErrorAction SilentlyContinue |
                    Where-Object { $_.TargetResourceUri -eq $planId }
                if (-not $autoscale) {
                    $findings += New-Finding -Severity "Low" -Category "Performance Efficiency" `
                        -Resource $app.Name -ResourceType "Microsoft.Web/sites" `
                        -SubscriptionId $sub.Id `
                        -Description "Web App '$($app.Name)' has no autoscale rules configured." `
                        -Recommendation "Configure autoscale based on CPU/memory/request metrics for dynamic workloads." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/performance-efficiency/scale-partition"
                }
            }
        }

        # Check SQL Databases on Basic/S0 tier in production
        foreach ($sql in $sub.SqlServers) {
            $dbs = Get-AzSqlDatabase -ServerName $sql.ServerName -ResourceGroupName $sql.ResourceGroupName -ErrorAction SilentlyContinue |
                Where-Object { $_.DatabaseName -ne 'master' }
            foreach ($db in $dbs) {
                if ($db.Edition -eq "Basic" -or ($db.Edition -eq "Standard" -and $db.CurrentServiceObjectiveName -eq "S0")) {
                    $findings += New-Finding -Severity "Low" -Category "Performance Efficiency" `
                        -Resource "$($sql.ServerName)/$($db.DatabaseName)" -ResourceType "Microsoft.Sql/servers/databases" `
                        -SubscriptionId $sub.Id `
                        -Description "SQL Database '$($db.DatabaseName)' is on Basic/S0 tier (5 DTUs)." `
                        -Recommendation "Evaluate if DTU/vCore tier meets performance requirements. Consider upgrading for production workloads." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/performance-efficiency/capacity-planning"
                }
            }
        }

        # Check Storage Accounts without CDN for static content
        foreach ($sa in $sub.StorageAccounts) {
            if ($sa.Kind -eq "StorageV2" -and $sa.EnableStaticWebsite) {
                $cdnProfiles = Get-AzCdnProfile -ErrorAction SilentlyContinue
                $hasCdn = $false
                foreach ($cdnProfile in $cdnProfiles) {
                    $endpoints = Get-AzCdnEndpoint -ProfileName $cdnProfile.Name -ResourceGroupName $cdnProfile.ResourceGroupName -ErrorAction SilentlyContinue
                    if ($endpoints | Where-Object { $_.Origins.HostName -match $sa.StorageAccountName }) {
                        $hasCdn = $true
                        break
                    }
                }
                if (-not $hasCdn) {
                    $findings += New-Finding -Severity "Low" -Category "Performance Efficiency" `
                        -Resource $sa.StorageAccountName -ResourceType "Microsoft.Storage/storageAccounts" `
                        -SubscriptionId $sub.Id `
                        -Description "Static website on '$($sa.StorageAccountName)' has no CDN configured." `
                        -Recommendation "Use Azure CDN or Front Door to cache and accelerate static content delivery." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/performance-efficiency/optimize-data-performance"
                }
            }
        }

        # Leverage Advisor performance recommendations
        $perfRecs = $sub.AdvisorRecommendations | Where-Object { $_.Category -eq "Performance" }
        foreach ($rec in $perfRecs) {
            $resName = if ($rec.ImpactedField) { $rec.ImpactedField } else { "Unknown" }
            $findings += New-Finding -Severity "Medium" -Category "Performance Efficiency" `
                -Resource $resName -ResourceType $resName `
                -SubscriptionId $sub.Id `
                -Description "Advisor: $($rec.ShortDescription.Problem)" `
                -Recommendation $rec.ShortDescription.Solution `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/performance-efficiency/overview"
        }
    }

    return @{
        Pillar   = "Performance Efficiency"
        Findings = $findings
        Score    = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-WAFPerformanceEfficiency
