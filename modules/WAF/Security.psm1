function Invoke-WAFSecurity {
    <#
    .SYNOPSIS
        Assesses WAF Security pillar: identity, network, data protection, threat detection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check NSGs with overly permissive rules (allow all inbound)
        foreach ($nsg in $sub.NSGs) {
            foreach ($rule in $nsg.SecurityRules) {
                if ($rule.Direction -eq "Inbound" -and
                    $rule.Access -eq "Allow" -and
                    ($rule.SourceAddressPrefix -eq "*" -or $rule.SourceAddressPrefix -eq "0.0.0.0/0") -and
                    ($rule.DestinationPortRange -eq "*" -or $rule.DestinationPortRange -eq "3389" -or $rule.DestinationPortRange -eq "22")) {
                    $findings += New-Finding -Severity "Critical" -Category "Security" `
                        -Resource $nsg.Name -ResourceType "Microsoft.Network/networkSecurityGroups" `
                        -SubscriptionId $sub.Id `
                        -Description "NSG '$($nsg.Name)' has rule '$($rule.Name)' allowing inbound from Any to port $($rule.DestinationPortRange)." `
                        -Recommendation "Restrict inbound rules to specific IP ranges. Never expose RDP/SSH to the internet." `
                        -WAFLink "https://learn.microsoft.com/azure/well-architected/security/networking"
                }
            }
        }

        # Check Storage Accounts with public access
        foreach ($sa in $sub.StorageAccounts) {
            if ($sa.AllowBlobPublicAccess -eq $true) {
                $findings += New-Finding -Severity "High" -Category "Security" `
                    -Resource $sa.StorageAccountName -ResourceType "Microsoft.Storage/storageAccounts" `
                    -SubscriptionId $sub.Id `
                    -Description "Storage Account '$($sa.StorageAccountName)' allows public blob access." `
                    -Recommendation "Disable public blob access unless explicitly required. Use private endpoints." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/storage"
            }

            # Check HTTPS only
            if ($sa.EnableHttpsTrafficOnly -eq $false) {
                $findings += New-Finding -Severity "High" -Category "Security" `
                    -Resource $sa.StorageAccountName -ResourceType "Microsoft.Storage/storageAccounts" `
                    -SubscriptionId $sub.Id `
                    -Description "Storage Account '$($sa.StorageAccountName)' allows non-HTTPS traffic." `
                    -Recommendation "Enforce HTTPS-only traffic on all storage accounts." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/encryption"
            }

            # Check minimum TLS version
            if ($sa.MinimumTlsVersion -and $sa.MinimumTlsVersion -ne "TLS1_2") {
                $findings += New-Finding -Severity "Medium" -Category "Security" `
                    -Resource $sa.StorageAccountName -ResourceType "Microsoft.Storage/storageAccounts" `
                    -SubscriptionId $sub.Id `
                    -Description "Storage Account '$($sa.StorageAccountName)' allows TLS versions below 1.2." `
                    -Recommendation "Set minimum TLS version to 1.2." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/encryption"
            }
        }

        # Check Public IPs without DDoS protection
        if ($sub.PublicIPs.Count -gt 0) {
            $vnet = $sub.VNets | Select-Object -First 1
            if ($vnet -and -not $vnet.DdosProtectionPlan) {
                $findings += New-Finding -Severity "Medium" -Category "Security" `
                    -Resource "Subscription: $($sub.Name)" -ResourceType "Microsoft.Network/virtualNetworks" `
                    -SubscriptionId $sub.Id `
                    -Description "VNets have public-facing IPs but no DDoS Protection Plan is enabled." `
                    -Recommendation "Enable Azure DDoS Protection Standard for VNets with public endpoints." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/networking"
            }
        }

        # Check Key Vaults without purge protection
        foreach ($kv in $sub.KeyVaults) {
            $kvDetail = Get-AzKeyVault -VaultName $kv.VaultName -ErrorAction SilentlyContinue
            if ($kvDetail -and -not $kvDetail.EnablePurgeProtection) {
                $findings += New-Finding -Severity "Medium" -Category "Security" `
                    -Resource $kv.VaultName -ResourceType "Microsoft.KeyVault/vaults" `
                    -SubscriptionId $sub.Id `
                    -Description "Key Vault '$($kv.VaultName)' does not have purge protection enabled." `
                    -Recommendation "Enable purge protection to prevent permanent deletion of secrets/keys." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/storage"
            }
        }

        # Check Web Apps without HTTPS only
        foreach ($app in $sub.WebApps) {
            if (-not $app.HttpsOnly) {
                $findings += New-Finding -Severity "High" -Category "Security" `
                    -Resource $app.Name -ResourceType "Microsoft.Web/sites" `
                    -SubscriptionId $sub.Id `
                    -Description "Web App '$($app.Name)' does not enforce HTTPS-only." `
                    -Recommendation "Enable HTTPS Only on all web apps." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/encryption"
            }
        }

        # Check SQL Servers without auditing
        foreach ($sql in $sub.SqlServers) {
            $auditing = Get-AzSqlServerAudit -ServerName $sql.ServerName -ResourceGroupName $sql.ResourceGroupName -ErrorAction SilentlyContinue
            if (-not $auditing -or $auditing.BlobStorageTargetState -ne "Enabled") {
                $findings += New-Finding -Severity "Medium" -Category "Security" `
                    -Resource $sql.ServerName -ResourceType "Microsoft.Sql/servers" `
                    -SubscriptionId $sub.Id `
                    -Description "SQL Server '$($sql.ServerName)' does not have auditing enabled." `
                    -Recommendation "Enable auditing on all SQL Servers for threat detection and compliance." `
                    -WAFLink "https://learn.microsoft.com/azure/well-architected/security/monitor-threats"
            }
        }

        # Check for overly broad role assignments (Owner/Contributor at subscription level)
        $broadRoles = $sub.RoleAssignments | Where-Object {
            ($_.RoleDefinitionName -eq "Owner" -or $_.RoleDefinitionName -eq "Contributor") -and
            $_.Scope -eq "/subscriptions/$($sub.Id)"
        }
        if ($broadRoles.Count -gt 5) {
            $findings += New-Finding -Severity "High" -Category "Security" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "Subscription has $($broadRoles.Count) Owner/Contributor assignments at subscription scope." `
                -Recommendation "Follow least-privilege principle. Limit broad role assignments and use resource-group scoped roles." `
                -WAFLink "https://learn.microsoft.com/azure/well-architected/security/identity-access"
        }
    }

    return @{
        Pillar   = "Security"
        Findings = $findings
        Score    = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-WAFSecurity
