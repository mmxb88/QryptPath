# Hosted Alpha5 registration-only bridge. No start, account provisioning or private data writes.
param(
    [Parameter(Mandatory)][ValidateSet('status','register','remove')][string]$Action,
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Pipe,
    [Parameter(Mandatory)][string]$OwnerSid,
    [Parameter(Mandatory)][string]$ClientSid
)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
Import-Module "$PSScriptRoot/QryptPath-LabService.psm1" -Force
$plan=Get-QryptPathLabPlan -Root $Root -Name $Name -Pipe $Pipe -OwnerSid $OwnerSid -ClientSid $ClientSid
if ([IO.File]::ReadAllText("$Root/private/ALPHA5-LAB") -cne 'QryptPath alpha5 synthetic v1') { throw 'Alpha5 marker required' }
if ($Action -eq 'register') {
    $credential=Import-Clixml -LiteralPath "$Root/install-control/registration-credential.xml"
    if ($credential -isnot [PSCredential]) { throw 'Credential type refused' }
    Register-QryptPathLab -Plan $plan -Credential $credential -AuthorizeSynthetic
}
if ($Action -eq 'remove') { Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic | Out-Host }
$state=Get-QryptPathLabStatus -Plan $plan
if ($state -notin @('Stopped','NotRegistered')) { throw 'Unexpected service state' }
Write-Output "STATE=$state"
