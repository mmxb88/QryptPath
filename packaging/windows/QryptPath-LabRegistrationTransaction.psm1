# Hosted-only registration compensation; never starts a service or changes data.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'QryptPath-LabService.psm1') -ErrorAction Stop

function Invoke-QryptPathRegistrationTransaction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][PSCredential]$Credential,
        [Parameter(Mandatory)][scriptblock]$PostRegistrationCheck,
        [switch]$AuthorizeSynthetic
    )
    if (-not $AuthorizeSynthetic -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted synthetic transaction required' }
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    if ((Get-QryptPathLabStatus -Plan $Plan) -ne 'NotRegistered') { throw 'Existing service refused' }
    try {
        Register-QryptPathLab -Plan $Plan -Credential $Credential -AuthorizeSynthetic
        if ((Get-QryptPathLabStatus -Plan $Plan) -ne 'Stopped') { throw 'Unexpected registration state' }
        if ((& $PostRegistrationCheck) -ne $true) { throw 'Post-registration check refused' }
        if ((Get-QryptPathLabStatus -Plan $Plan) -ne 'Stopped') { throw 'Final registration readback refused' }
        return 'registered-synthetic'
    } catch {
        # The registration call may throw after creating the service.
        # Get-QryptPathLabStatus revalidates the exact SID, command and startup mode.
        # Refuse ambiguous identities and any running service; never delete by name alone.
        try {
            $state=Get-QryptPathLabStatus -Plan $Plan
            if ($state -eq 'Stopped') { Unregister-QryptPathLab -Plan $Plan -AuthorizeSynthetic | Out-Host }
            elseif ($state -ne 'NotRegistered') { throw 'Unsafe compensation state' }
            if ((Get-QryptPathLabStatus -Plan $Plan) -ne 'NotRegistered') { throw 'Compensation readback refused' }
        } catch {
            Write-Host ('REGISTRATION_COMPENSATION_BLOCKED type='+$_.Exception.GetType().Name)
            return 'blocked-rollback'
        }
        return 'rolled-back'
    }
}
Export-ModuleMember -Function Invoke-QryptPathRegistrationTransaction
