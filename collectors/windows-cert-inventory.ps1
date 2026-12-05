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
    . (Join-Path $PSScriptRoot 'windows-cert-metadata.ps1')
    $report = Convert-QryptPathCertificateMetadata -Certificates $certificates -Location $Location -Store $Store
} catch {
    throw 'Certificate metadata collection failed; no report emitted.'
} finally {
    if ($null -ne $certificates) { foreach ($cert in $certificates) { $cert.Dispose() } }
    if ($null -ne $storeObject) { $storeObject.Dispose() }
}
$report | ConvertTo-Json -Depth 5 -Compress
