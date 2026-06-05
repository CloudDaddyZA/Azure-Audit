function Connect-AzureAudit {
    <#
    .SYNOPSIS
        Authenticates to Azure and returns the auth context.
    #>
    [CmdletBinding()]
    param(
        [string]$TenantId
    )

    # Check if Az module is available
    if (-not (Get-Module -ListAvailable -Name Az.Accounts)) {
        throw "Az PowerShell module is not installed. Run: Install-Module Az -Scope CurrentUser"
    }

    # Check existing connection
    $context = Get-AzContext
    if ($context) {
        if ($TenantId -and $context.Tenant.Id -ne $TenantId) {
            Write-Verbose "Switching to tenant: $TenantId"
            $context = Set-AzContext -TenantId $TenantId
        }
    } else {
        # Connect
        $connectParams = @{}
        if ($TenantId) { $connectParams['TenantId'] = $TenantId }
        Connect-AzAccount @connectParams | Out-Null
        $context = Get-AzContext
    }

    if (-not $context) {
        throw "Failed to authenticate to Azure."
    }

    return @{
        Account  = $context.Account.Id
        TenantId = $context.Tenant.Id
        Context  = $context
    }
}

Export-ModuleMember -Function Connect-AzureAudit
