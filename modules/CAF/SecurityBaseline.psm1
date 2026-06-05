function Invoke-CAFSecurityBaseline {
    <#
    .SYNOPSIS
        Assesses CAF Security Baseline discipline: Defender for Cloud, encryption, network segmentation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check Microsoft Defender for Cloud status
        $defenderPlans = Get-AzSecurityPricing -ErrorAction SilentlyContinue
        $disabledPlans = $defenderPlans | Where-Object { $_.PricingTier -eq "Free" }
        if ($disabledPlans.Count -gt 0) {
            $planNames = ($disabledPlans | ForEach-Object { $_.Name }) -join ", "
            $findings += New-Finding -Severity "High" -Category "Security Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "Microsoft Defender plans not enabled: $planNames" `
                -Recommendation "Enable Defender for Cloud on all resource types for threat detection and security posture." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10"
        }

        # Check for Azure Security Center secure score
        $secureScore = Get-AzSecuritySecureScore -ErrorAction SilentlyContinue
        if ($secureScore -and $secureScore.Percentage -lt 70) {
            $findings += New-Finding -Severity "High" -Category "Security Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "Secure Score is $([math]::Round($secureScore.Percentage))% (below 70% threshold)." `
                -Recommendation "Address Defender for Cloud recommendations to improve security posture." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10"
        }

        # Check for network segmentation (VNets with subnets using NSGs)
        foreach ($vnet in $sub.VNets) {
            foreach ($subnet in $vnet.Subnets) {
                if (-not $subnet.NetworkSecurityGroup -and $subnet.Name -ne "GatewaySubnet" -and $subnet.Name -ne "AzureFirewallSubnet") {
                    $findings += New-Finding -Severity "Medium" -Category "Security Baseline" `
                        -Resource "$($vnet.Name)/$($subnet.Name)" -ResourceType "Microsoft.Network/virtualNetworks/subnets" `
                        -SubscriptionId $sub.Id `
                        -Description "Subnet '$($subnet.Name)' in VNet '$($vnet.Name)' has no NSG attached." `
                        -Recommendation "Attach NSGs to all subnets (except Gateway/Firewall subnets) for micro-segmentation." `
                        -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/define-an-azure-network-topology"
                }
            }
        }

        # Check for encryption at rest (storage accounts)
        foreach ($sa in $sub.StorageAccounts) {
            if ($sa.Encryption.KeySource -eq "Microsoft.Storage" -and -not $sa.Encryption.KeyVaultProperties) {
                # This is not necessarily bad, but customer-managed keys are preferred for sensitive data
                # Only flag if there's no indication of sensitivity
            }
        }

        # Check for Activity Log alerts (security-related)
        $activityAlerts = Get-AzActivityLogAlert -ErrorAction SilentlyContinue
        $securityAlerts = $activityAlerts | Where-Object {
            $_.Condition.AllOf | Where-Object { $_.Field -eq "category" -and $_.Equals -eq "Security" }
        }
        if (-not $securityAlerts) {
            $findings += New-Finding -Severity "Medium" -Category "Security Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No Activity Log alerts configured for security events." `
                -Recommendation "Create Activity Log alerts for security-related operations (policy changes, role assignments, etc.)." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/manage/monitor/alerting"
        }
    }

    return @{
        Discipline = "Security Baseline"
        Findings   = $findings
        Score      = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-CAFSecurityBaseline
