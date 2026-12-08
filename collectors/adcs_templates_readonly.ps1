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
    # Bind to the operator-selected server only. Do not discover a domain or
    # search a configuration partition that the server does not advertise.
    $root=Get-ADRootDSE -Server $Server -AuthType Negotiate -ErrorAction Stop
    if ($null -eq $root -or $root.configurationNamingContext -isnot [string] -or
        -not [string]::Equals($root.configurationNamingContext,$ConfigurationDN,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Configuration naming context mismatch'
    }
    if ($null -eq $root.namingContexts -or -not @($root.namingContexts | Where-Object {
        $_ -is [string] -and [string]::Equals($_,$ConfigurationDN,[StringComparison]::OrdinalIgnoreCase)
    }).Count) {throw 'Configuration partition not advertised'}
    $base='CN=Certificate Templates,CN=Public Key Services,CN=Services,'+$ConfigurationDN
    # A missing container must not be interpreted as a successful empty inventory.
    $container=Get-ADObject -Server $Server -AuthType Negotiate -Identity $base -Properties @('objectClass') -ErrorAction Stop
    if ($null -eq $container -or $container.ObjectClass -ne 'container') {throw 'Template container unavailable'}
    $objects=@(Get-ADObject -Server $Server -AuthType Negotiate -LDAPFilter '(objectClass=pKICertificateTemplate)' -SearchBase $base -SearchScope OneLevel -ResultPageSize 128 -ResultSetSize 1025 -Properties @('objectGUID','msPKI-Minimal-Key-Size','msPKI-Template-Schema-Version','msPKI-RA-Application-Policies'))
    if ($objects.Count -gt 1024) {throw 'Template count limit'}
    $rows=@(foreach ($obj in $objects) {Convert-QryptPathTemplate -Template $obj})
    $seen=@{}
    foreach ($row in $rows) {
        if ($seen.ContainsKey($row.template_id)) {throw 'Duplicate template'}
        $seen[$row.template_id]=$true
    }
    [ordered]@{schema='qryptpath-adcs-templates-1';total=$rows.Count;rows=@($rows | Sort-Object -Property {$_.template_id})} | ConvertTo-Json -Depth 4 -Compress
} catch {
    [Console]::Error.WriteLine('Template collection refused; check explicit directory scope, permissions and RSAT.')
    exit 2
}
