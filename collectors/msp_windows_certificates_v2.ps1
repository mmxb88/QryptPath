# Read-only, explicit one-store certificate metadata discovery.
# No private key access, subject, issuer, serial, SAN, certificate export or network calls.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('CurrentUser','LocalMachine')][string]$Location,
    [Parameter(Mandatory)][ValidateSet('My','CA','Root')][string]$Store,
    [switch]$AuthorizeReadOnly,
    [switch]$ExtendedMetadata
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
        if ($seen.ContainsKey($digest)) {
            # Logical Windows stores can enumerate the same DER from multiple stores.
            # Only collapse byte-identical entries, never differing DER under one digest.
            if ([Convert]::ToBase64String($seen[$digest].RawData) -cne [Convert]::ToBase64String($cert.RawData)) {
                throw 'Conflicting certificate fingerprint'
            }
            continue
        }
        $seen[$digest]=$cert
        $row=[ordered]@{sha256=$digest;public_key_oid=$key;signature_oid=$sig}
        if ($ExtendedMetadata) {
            $bits=$null
            $public=$null
            try {
                if ($key -eq '1.2.840.113549.1.1.1') {
                    $public=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
                } elseif ($key -eq '1.2.840.10045.2.1') {
                    $public=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert)
                }
                if ($null -ne $public) {$bits=[int]$public.KeySize}
            } catch {$bits=$null} finally {if ($null -ne $public) {$public.Dispose()}}
            $ca=$null;$usage=$null
            foreach ($extension in $cert.Extensions) {
                if ($extension.Oid.Value -eq '2.5.29.19') {
                    $basic=[Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($extension,$extension.Critical)
                    if ($null -ne $ca) {throw 'Duplicate constraints'}
                    $ca=[bool]$basic.CertificateAuthority
                } elseif ($extension.Oid.Value -eq '2.5.29.15') {
                    $ku=[Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($extension,$extension.Critical)
                    if ($null -ne $usage) {throw 'Duplicate key usage'}
                    $usage=[int]$ku.KeyUsages
                }
            }
            $row['key_bits']=$bits
            $row['not_before']=$cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
            $row['not_after']=$cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
            $row['ca_declared']=$ca
            $row['key_usage_mask']=$usage
        }
        $row
    })
    $schema=if ($ExtendedMetadata) {'qryptpath-windows-pki-1'} else {'qryptpath-windows-certificates-2'}
    [ordered]@{schema=$schema;location=$Location;store=$Store;total=$rows.Count;rows=@($rows | Sort-Object -Property {$_.sha256})} | ConvertTo-Json -Depth 4 -Compress
} catch {
    [Console]::Error.WriteLine('Certificate discovery refused; verify store and permissions.')
    exit 2
} finally {
    if ($null -ne $hash) {$hash.Dispose()}
    if ($null -ne $certs) {foreach ($cert in $certs) {$cert.Dispose()}}
    if ($null -ne $storeObject) {$storeObject.Dispose()}
}
