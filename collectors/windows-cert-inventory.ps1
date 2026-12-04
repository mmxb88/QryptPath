# Experimental candidate: native Windows qualification required before use.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('CurrentUser','LocalMachine')][string]$Location,
    [Parameter(Mandatory)][ValidateSet('My','CA','Root')][string]$Store,
    [switch]$Authorized
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Authorized) { throw 'Explicit authorization required.' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required.' }
$storeObject = $null
$certificates = $null
try {
    $storeObject = [System.Security.Cryptography.X509Certificates.X509Store]::new(
        $Store, [System.Security.Cryptography.X509Certificates.StoreLocation]$Location)
    $storeObject.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
        [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
    $certificates = $storeObject.Certificates
    if ($certificates.Count -gt 4096) { throw 'Store exceeds candidate limit.' }
    $counts = @{}
    foreach ($cert in $certificates) {
        $key = $cert.GetKeyAlgorithm()
        $sig = $cert.SignatureAlgorithm.Value
        foreach ($oid in @($key, $sig)) {
            if ($oid -isnot [string] -or $oid.Length -gt 128 -or $oid -cnotmatch '\A[012](\.(0|[1-9][0-9]*)){1,31}\z') {
                throw 'Unsupported algorithm identifier.'
            }
        }
        $pair = "$key|$sig"
        if ($counts.ContainsKey($pair)) { $counts[$pair]++ } else { $counts[$pair] = 1 }
    }
    $rows = @(foreach ($pair in ($counts.Keys | Sort-Object)) {
        $parts = $pair.Split('|')
        @{public_key_oid=$parts[0]; signature_oid=$parts[1]; count=$counts[$pair]}
    })
    $report = @{schema='qryptpath-windows-store-1'; location=$Location; store=$Store;
        total=$certificates.Count; rows=$rows}
} catch {
    throw 'Certificate metadata collection failed; no report emitted.'
} finally {
    if ($null -ne $certificates) { foreach ($cert in $certificates) { $cert.Dispose() } }
    if ($null -ne $storeObject) { $storeObject.Dispose() }
}
$report | ConvertTo-Json -Depth 5 -Compress
