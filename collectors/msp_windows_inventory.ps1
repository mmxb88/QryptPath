# Read-only aggregate certificate inventory. No private-key access or export.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('CurrentUser','LocalMachine')][string]$Location,
    [Parameter(Mandatory=$true)]
    [ValidateSet('My','CA','Root')][string]$Store
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$storeObject = $null
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Windows required'
    }
    $storeObject = [System.Security.Cryptography.X509Certificates.X509Store]::new(
        $Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::$Location)
    $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
             [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    $storeObject.Open($flags)
    $certs = $storeObject.Certificates
    if ($certs.Count -gt 4096) { throw 'Store exceeds inventory limit' }
    $groups = @{}
    foreach ($cert in $certs) {
        try {
            $key = [string]$cert.PublicKey.Oid.Value
            $sig = [string]$cert.SignatureAlgorithm.Value
            if ($key.Length -gt 128 -or $sig.Length -gt 128 -or
                $key -notmatch '^[0-2](\.(0|[1-9][0-9]*)){1,31}$' -or
                $sig -notmatch '^[0-2](\.(0|[1-9][0-9]*)){1,31}$') {
                throw 'Invalid algorithm metadata'
            }
            $pair = "$key|$sig"
            if (-not $groups.ContainsKey($pair)) {
                $groups[$pair] = @{public_key_oid=$key;signature_oid=$sig;count=0}
            }
            $groups[$pair].count++
        } finally { $cert.Dispose() }
    }
    $rows = @($groups.Keys | Sort-Object | ForEach-Object { $groups[$_] })
    [ordered]@{schema='qryptpath-windows-store-1';location=$Location;store=$Store;
        total=$certs.Count;rows=$rows} | ConvertTo-Json -Depth 4 -Compress
} catch {
    [Console]::Error.WriteLine('Certificate inventory refused; verify the selected existing store and permissions.')
    exit 2
} finally {
    if ($null -ne $storeObject) { $storeObject.Dispose() }
}
