[CmdletBinding()]
param([switch]$AuthorizeReadOnly)
$ErrorActionPreference='Stop'
if (!$AuthorizeReadOnly) { throw 'Explicit authorization is required' }
$repo=Split-Path -Parent $PSScriptRoot
$clock=[DateTime]::UtcNow
$edge=$clock.AddDays(90)
$sw=[Diagnostics.Stopwatch]::StartNew()
$collected=& (Join-Path $repo 'collectors/msp_windows_certificates_v2.ps1') -Location LocalMachine -Store Root -AuthorizeReadOnly -ExtendedMetadata | ConvertFrom-Json
$sw.Stop()
$certs=@(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root')
$source=@{}
$hash=[Security.Cryptography.SHA256]::Create()
$invariant=[Globalization.CultureInfo]::InvariantCulture
$format='yyyy-MM-ddTHH:mm:ssZ'
$counts=[ordered]@{expired=0;expires_within_90_days=0;valid_beyond_90_days=0;not_yet_valid=0}
try {
    foreach($cert in $certs) {
        $id=([BitConverter]::ToString($hash.ComputeHash($cert.RawData))).Replace('-','').ToLowerInvariant()
        $s=$cert.NotBefore.ToUniversalTime()
        $e=$cert.NotAfter.ToUniversalTime()
        if ($source.ContainsKey($id)) {
            if ($source[$id][0] -ne $s -or $source[$id][1] -ne $e) { throw 'Conflicting native dates' }
            continue
        }
        $source[$id]=@($s,$e)
        if ($e -lt $clock) { $counts.expired++ }
        elseif ($s -gt $clock) { $counts.not_yet_valid++ }
        elseif ($e -le $edge) { $counts.expires_within_90_days++ }
        else { $counts.valid_beyond_90_days++ }
    }
    $checked=@{}
    foreach($row in $collected.rows) {
        if (!$source.ContainsKey($row.sha256) -or $checked.ContainsKey($row.sha256)) { throw 'Unexpected or duplicate collector row' }
        $pair=$source[$row.sha256]
        if ($pair[0].ToString($format,$invariant) -cne $row.not_before -or $pair[1].ToString($format,$invariant) -cne $row.not_after) { throw 'Date mismatch' }
        $checked[$row.sha256]=$true
    }
    if ($checked.Count -eq 0 -or $collected.total -ne $checked.Count -or $checked.Count -ne $source.Count -or $collected.schema -ne 'qryptpath-windows-pki-1') { throw 'Incomplete inventory' }
    [ordered]@{utc=$clock.ToString('o');scope='Windows native LocalMachine Root';reference_entries=$certs.Count;reference_unique=$source.Count;reference_duplicate_entries=($certs.Count-$source.Count);matching_both_dates=$checked.Count;collector_elapsed_ms=$sw.ElapsedMilliseconds;reference_validity_counts=$counts} | ConvertTo-Json -Depth 4
} finally {
    $hash.Dispose()
    foreach($cert in $certs){$cert.Dispose()}
}