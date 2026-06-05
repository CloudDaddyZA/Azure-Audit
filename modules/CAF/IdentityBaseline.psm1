function Invoke-CAFIdentityBaseline {
    <#
    .SYNOPSIS
        Assesses CAF Identity Baseline discipline: RBAC, MFA, privileged access, service principals.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Discovery
    )

    $findings = @()

    foreach ($sub in $Discovery.Subscriptions) {
        # Check for classic administrators (legacy)
        $classicAdmins = Get-AzRoleAssignment -IncludeClassicAdministrators -ErrorAction SilentlyContinue |
            Where-Object { $_.RoleDefinitionName -match "CoAdministrator|ServiceAdministrator" }
        if ($classicAdmins.Count -gt 0) {
            $findings += New-Finding -Severity "High" -Category "Identity Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "$($classicAdmins.Count) classic administrator(s) found. Classic RBAC is deprecated." `
                -Recommendation "Migrate from classic administrators to Azure RBAC roles. Remove co-admin assignments." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10#9-architecture-standardize-on-a-single-directory-and-identity"
        }

        # Check for users with permanent Owner role (should use PIM)
        $permanentOwners = $sub.RoleAssignments | Where-Object {
            $_.RoleDefinitionName -eq "Owner" -and
            $_.ObjectType -eq "User" -and
            $_.Scope -eq "/subscriptions/$($sub.Id)"
        }
        if ($permanentOwners.Count -gt 3) {
            $findings += New-Finding -Severity "High" -Category "Identity Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "$($permanentOwners.Count) users have permanent Owner role at subscription scope." `
                -Recommendation "Use Privileged Identity Management (PIM) for just-in-time Owner access. Limit permanent assignments to 2-3 break-glass accounts." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10#4-process-update-incident-response-for-cloud"
        }

        # Check for service principals with Owner/Contributor
        $spOwners = $sub.RoleAssignments | Where-Object {
            ($_.RoleDefinitionName -eq "Owner" -or $_.RoleDefinitionName -eq "Contributor") -and
            $_.ObjectType -eq "ServicePrincipal" -and
            $_.Scope -eq "/subscriptions/$($sub.Id)"
        }
        if ($spOwners.Count -gt 5) {
            $findings += New-Finding -Severity "Medium" -Category "Identity Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "$($spOwners.Count) service principals have Owner/Contributor at subscription scope." `
                -Recommendation "Scope service principal roles to specific resource groups. Use managed identities where possible." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10#5-architecture-establish-a-single-unified-security-strategy"
        }

        # Check for custom role definitions (review for over-permission)
        $customRoles = Get-AzRoleDefinition -Custom -ErrorAction SilentlyContinue
        foreach ($role in $customRoles) {
            if ($role.Actions -contains "*") {
                $findings += New-Finding -Severity "High" -Category "Identity Baseline" `
                    -Resource $role.Name -ResourceType "CustomRole" `
                    -SubscriptionId $sub.Id `
                    -Description "Custom role '$($role.Name)' has wildcard (*) action permission." `
                    -Recommendation "Custom roles should follow least privilege. Avoid wildcard actions." `
                    -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10"
            }
        }

        # Check for guest users with high privileges
        $guestAssignments = $sub.RoleAssignments | Where-Object {
            $_.ObjectType -eq "User" -and $_.DisplayName -match "#EXT#"
        }
        $guestHighPriv = $guestAssignments | Where-Object {
            $_.RoleDefinitionName -in @("Owner", "Contributor", "User Access Administrator")
        }
        if ($guestHighPriv.Count -gt 0) {
            $findings += New-Finding -Severity "High" -Category "Identity Baseline" `
                -Resource "Subscription: $($sub.Name)" -ResourceType "Subscription" `
                -SubscriptionId $sub.Id `
                -Description "$($guestHighPriv.Count) guest user(s) have high-privilege roles (Owner/Contributor/UAA)." `
                -Recommendation "Review guest user access. External users should have minimal, time-bound permissions." `
                -CAFLink "https://learn.microsoft.com/azure/cloud-adoption-framework/secure/security-top-10"
        }
    }

    return @{
        Discipline = "Identity Baseline"
        Findings   = $findings
        Score      = Get-PillarScore -Findings $findings -TotalResources $Discovery.TotalResources
    }
}

Export-ModuleMember -Function Invoke-CAFIdentityBaseline
