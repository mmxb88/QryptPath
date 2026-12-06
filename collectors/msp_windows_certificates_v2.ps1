# Read-only, explicit one-store certificate metadata discovery.
# No private key access, subject, issuer, serial, SAN, certificate export or network calls.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('CurrentUser','LocalMachine')][string]$Location,
    [Parameter(Mandatory)][ValidateSet('My','CA','Root')][string]$Store,
    [switch]$AuthorizeReadOnly
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if (-not $AuthorizeReadOnly) { throw 'Explicit read-only authorization required' }
$storeObject=$null;$certs=$null;$hash=$null
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required' }
    $storeObject=[Security.Cryptography.X509Certificates.X509Store]::new($Store,[Security.Cryptography.X509Certificates.StoreLocation]$Location)
    $flags=[Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    $storeObject.Open($flags)
    $certs=$storeObject.Certificates
    if ($certs.Count -gt 4096) { throw 'Store exceeds discovery limit' }
    $hash=[Security.Cryptography.SHA256]::Create()
    $seen=@{}
    $rows=@(foreach ($cert in $certs) {
        # DER is public certificate material; only a digest leaves this process.
        $digest=([BitConverter]::ToString($hash.ComputeHash($cert.RawData))).Replace('-','').ToLowerInvariant()
        $key=[string]$cert.PublicKey.Oid.Value
        $sig=[string]$cert.SignatureAlgorithm.Value
        foreach ($oid in @($key,$sig)) {
            if ($oid.Length -gt 128 -or $oid -notmatch '^[0-2](\.(0|[1-9][0-9]*)){1,31}$') { throw 'Invalid algorithm metadata' }
        }
        if ($seen.ContainsKey($digest)) { throw 'Duplicate certificate fingerprint' }
        $seen[$digest]=$true
        [ordered]@{sha256=$digest;public_key_oid=$key;signature_oid=$sig}
    })
    [ordered]@{schema='qryptpath-windows-certificates-2';location=$Location;store=$Store;total=$rows.Count;rows=@($rows | Sort-Object -Property {$_.sha256})} | ConvertTo-Json -Depth 4 -Compress
} catch {
    [Console]::Error.WriteLine('Certificate discovery refused; verify store and permissions.')
    exit 2
} finally {
    if ($null -ne $hash) {$hash.Dispose()}
    if ($null -ne $certs) {foreach ($cert in $certs) {$cert.Dispose()}}
    if ($null -ne $storeObject) {$storeObject.Dispose()}
}
