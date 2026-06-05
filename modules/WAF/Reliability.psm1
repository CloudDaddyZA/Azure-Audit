function Invoke-WAFReliability {
    <#
    .SYNOPSIS
        Assesses WAF Reliability pillar: redundancy, failover, backup, resiliency.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check VMs without availability sets or zones
        foreach ($vm in $sub.VMs) {
            if (-not $vm.Zones -and -not $vm.AvailabilitySetReference) {
                $findings += New-Finding -Severity "High" -Category "Reliability" `
                    -Resource $vm.Name -ResourceType "Microsoft.Compute/virtualMachines" `
                    -SubscriptionId $sub.Id `
                    -Description "VM '$($vm.Name)' is not deployed in an Availability Zone or Availability Set." `
                    -Recommendation "Deploy VMs in Availability Zones or Availability Sets for high availability." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/reliability/highly-available-multi-region-design"
            }

            # Check for no backup
            $hasBackup = $false
            $vaultList = Get-AzRecoveryServicesVault -ErrorAction SilentlyContinue
            foreach ($vault in $vaultList) {
                Set-AzRecoveryServicesVaultContext -Vault $vault -ErrorAction SilentlyContinue
                $backupItems = Get-AzRecoveryServicesBackupItem -BackupManagementType AzureVM -WorkloadType AzureVM -ErrorAction SilentlyContinue
                if ($backupItems | Where-Object { $_.VirtualMachineId -eq $vm.Id }) {
                    $hasBackup = $true
                    break
                }
            }
            if (-not $hasBackup) {
                $findings += New-Finding -Severity "High" -Category "Reliability" `
                    -Resource $vm.Name -ResourceType "Microsoft.Compute/virtualMachines" `
                    -SubscriptionId $sub.Id `
                    -Description "VM '$($vm.Name)' has no backup configured." `
                    -Recommendation "Enable Azure Backup for all production VMs." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/reliability/highly-available-multi-region-design"
            }
        }

        # Check Web Apps without multiple instances
        foreach ($app in $sub.WebApps) {
            $plan = Get-AzAppServicePlan -ResourceGroupName $app.ResourceGroup -Name $app.ServerFarmId.Split('/')[-1] -ErrorAction SilentlyContinue
            if ($plan -and $plan.Sku.Capacity -lt 2) {
                $findings += New-Finding -Severity "Medium" -Category "Reliability" `
                    -Resource $app.Name -ResourceType "Microsoft.Web/sites" `
                    -SubscriptionId $sub.Id `
                    -Description "Web App '$($app.Name)' is running on a single instance (no scale-out)." `
                    -Recommendation "Configure at least 2 instances for production workloads." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/reliability/scaling"
            }
        }

        # Check Storage Accounts replication
        foreach ($sa in $sub.StorageAccounts) {
            if ($sa.Sku.Name -match "LRS") {
                $findings += New-Finding -Severity "Medium" -Category "Reliability" `
                    -Resource $sa.StorageAccountName -ResourceType "Microsoft.Storage/storageAccounts" `
                    -SubscriptionId $sub.Id `
                    -Description "Storage Account '$($sa.StorageAccountName)' uses LRS (locally redundant) replication only." `
                    -Recommendation "Consider GRS or ZRS for production data requiring high durability." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/reliability/redundancy"
            }
        }

        # Check SQL without geo-replication
        foreach ($sql in $sub.SqlServers) {
            $dbs = Get-AzSqlDatabase -ServerName $sql.ServerName -ResourceGroupName $sql.ResourceGroupName -ErrorAction SilentlyContinue |
                Where-Object { $_.DatabaseName -ne 'master' }
            foreach ($db in $dbs) {
                $replLinks = Get-AzSqlDatabaseReplicationLink -DatabaseName $db.DatabaseName -ServerName $sql.ServerName -ResourceGroupName $sql.ResourceGroupName -ErrorAction SilentlyContinue
                if (-not $replLinks) {
                    $findings += New-Finding -Severity "Medium" -Category "Reliability" `
                        -Resource "$($sql.ServerName)/$($db.DatabaseName)" -ResourceType "Microsoft.Sql/servers/databases" `
                        -SubscriptionId $sub.Id `
                        -Description "SQL Database '$($db.DatabaseName)' has no geo-replication configured." `
                        -Recommendation "Enable active geo-replication or auto-failover groups for critical databases." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/reliability/redundancy"
                }
            }
        }
    }

    return @{
        Pillar   = "Reliability"
        Findings = $findings
        Score    = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

function New-Finding {
    param(
        [string]$Severity,
        [string]$Category,
        [string]$Resource,
        [string]$ResourceType,
        [string]$SubscriptionId,
        [string]$Description,
        [string]$Recommendation,
        [string]$WAFLink = "",
        [string]$CAFLink = ""
    )
    return @{
        Severity       = $Severity
        Category       = $Category
        Resource       = $Resource
        ResourceType   = $ResourceType
        SubscriptionId = $SubscriptionId
        Description    = $Description
        Recommendation = $Recommendation
        WAFLink        = $WAFLink
        CAFLink        = $CAFLink
        Timestamp      = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    }
}

function Get-PillarScore {
    param(
        [array]$Findings,
        [int]$TotalResources
    )
    if ($TotalResources -eq 0) { return 100 }
    $highCount = ($Findings | Where-Object { $_.Severity -eq "High" }).Count
    $medCount = ($Findings | Where-Object { $_.Severity -eq "Medium" }).Count
    $lowCount = ($Findings | Where-Object { $_.Severity -eq "Low" }).Count

    $penalty = ($highCount * 10) + ($medCount * 5) + ($lowCount * 2)
    $score = [Math]::Max(0, 100 - $penalty)
    return $score
}

Export-ModuleMember -Function Invoke-WAFReliability, New-Finding, Get-PillarScore
