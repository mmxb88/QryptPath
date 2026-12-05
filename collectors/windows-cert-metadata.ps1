# Internal aggregate-only transformation. Does not open any store.
function Convert-QryptPathCertificateMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Security.Cryptography.X509Certificates.X509Certificate2Collection]$Certificates,
        [Parameter(Mandatory)][ValidateSet('CurrentUser','LocalMachine')][string]$Location,
        [Parameter(Mandatory)][ValidateSet('My','CA','Root')][string]$Store
    )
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
    return @{schema='qryptpath-windows-store-1'; location=$Location; store=$Store;
        total=$certificates.Count; rows=$rows}
}
