function Invoke-CAFGovernance {
    <#
    .SYNOPSIS
        Assesses CAF Governance discipline: policy enforcement, naming conventions, tagging strategy.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check for Azure Policy assignments
        if (-not $sub.PolicyAssignments -or $sub.PolicyAssignments.Count -eq 0) {
            $findings += New-Finding -Severity "High" -Category "Governance" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "No Azure Policy assignments found. Governance guardrails are not enforced." `
                -Recommendation "Assign built-in policy initiatives (e.g., Azure Security Benchmark, CIS) to enforce standards." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/policy-compliance"
        } else {
            # Check for deny-effect policies (actual enforcement vs audit-only)
            $denyPolicies = $sub.PolicyAssignments | Where-Object {
                $_.Properties.EnforcementMode -eq "Default"
            }
            if ($denyPolicies.Count -eq 0) {
                $findings += New-Finding -Severity "Medium" -Category "Governance" `
                    -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                    -SubscriptionId $sub.Id `
                    -Description "All policy assignments appear to be in audit/disabled mode. No enforcement." `
                    -Recommendation "Transition mature policies from Audit to Deny effect for actual enforcement." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/govern/policy-compliance"
            }
        }

        # Check naming conventions
        $namingIssues = 0
        foreach ($r in $sub.Resources) {
            # Basic naming convention check: resources should have a prefix/pattern
            if ($r.Name -match "^[a-z]{1,5}\d{4,}$" -or $r.Name.Length -lt 3) {
                $namingIssues++
            }
        }
        if ($namingIssues -gt ($sub.Resources.Count * 0.3) -and $sub.Resources.Count -gt 10) {
            $findings += New-Finding -Severity "Low" -Category "Governance" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "$namingIssues resources appear to lack a consistent naming convention." `
                -Recommendation "Adopt CAF naming conventions (e.g., <resource-type>-<workload>-<environment>-<region>-<instance>)." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/naming-and-tagging"
        }

        # Check tagging strategy
        $requiredTags = @("environment", "owner", "cost-center")
        $untaggedResources = 0
        foreach ($r in $sub.Resources) {
            $hasTags = $false
            if ($r.Tags) {
                foreach ($tag in $requiredTags) {
                    if ($r.Tags.ContainsKey($tag) -or $r.Tags.ContainsKey($tag.Replace("-", ""))) {
                        $hasTags = $true
                        break
                    }
                }
            }
            if (-not $hasTags) { $untaggedResources++ }
        }
        if ($sub.Resources.Count -gt 0) {
            $untaggedPct = [math]::Round(($untaggedResources / $sub.Resources.Count) * 100)
            if ($untaggedPct -gt 50) {
                $findings += New-Finding -Severity "Medium" -Category "Governance" `
                    -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                    -SubscriptionId $sub.Id `
                    -Description "$untaggedPct% of resources lack standard tags (environment, owner, cost-center)." `
                    -Recommendation "Implement a tagging strategy and enforce with Azure Policy (require tag and value)." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/naming-and-tagging"
            }
        }

        # Check for Management Groups usage
        $mgmtGroups = Get-AzManagementGroup -ErrorAction SilentlyContinue
        if (-not $mgmtGroups -or $mgmtGroups.Count -le 1) {
            $findings += New-Finding -Severity "Medium" -Category "Governance" `
                -Resource "Tenant" -ResourceType "Tenant" `
                -SubscriptionId $sub.Id `
                -Description "Management Groups are not being used to organize subscriptions." `
                -Recommendation "Implement a Management Group hierarchy aligned with CAF enterprise-scale landing zones." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups"
        }
    }

    return @{
        Discipline = "Governance"
        Findings   = $findings
        Score      = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-CAFGovernance
