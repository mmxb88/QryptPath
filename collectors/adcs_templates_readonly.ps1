# Authorized single directory container, read-only certificate template inventory.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$')][string]$Server,
    [Parameter(Mandatory)][ValidatePattern('^CN=Configuration(,DC=[A-Za-z0-9-]{1,63}){1,16}$')][string]$ConfigurationDN,
    [switch]$AuthorizeReadOnly
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if (-not $AuthorizeReadOnly) {throw 'Explicit read-only authorization required'}
try {
    . (Join-Path $PSScriptRoot 'adcs_template_metadata.ps1')
    Import-Module ActiveDirectory -ErrorAction Stop
    $base='CN=Certificate Templates,CN=Public Key Services,CN=Services,'+$ConfigurationDN
    $objects=@(Get-ADObject -Server $Server -AuthType Negotiate -LDAPFilter '(objectClass=pKICertificateTemplate)' -SearchBase $base -SearchScope OneLevel -ResultPageSize 128 -ResultSetSize 1025 -Properties @('objectGUID','msPKI-Minimal-Key-Size','msPKI-Template-Schema-Version','msPKI-RA-Application-Policies'))
    if ($objects.Count -gt 1024) {throw 'Template count limit'}
    $rows=@(foreach ($obj in $objects) {Convert-QryptPathTemplate -Template $obj})
    if (@($rows | Group-Object -Property template_id | Where-Object {$_.Count -gt 1}).Count -ne 0) {throw 'Duplicate template'}
    [ordered]@{schema='qryptpath-adcs-templates-1';total=$rows.Count;rows=@($rows | Sort-Object -Property template_id)} | ConvertTo-Json -Depth 4 -Compress
} catch {
    [Console]::Error.WriteLine('Template collection refused; check explicit directory scope, permissions and RSAT.')
    exit 2
}
