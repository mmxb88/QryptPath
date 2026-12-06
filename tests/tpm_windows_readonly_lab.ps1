# Synthetic only. No Get-Tpm or CIM query is issued.
. "$PSScriptRoot/../experimental/tpm-authority/tpm_windows_readonly.ps1"
$ErrorActionPreference = 'Stop'
$count = 0
function Assert-Report($r, [string]$status, [bool]$attempted, [bool]$reported, [bool]$ready) {
    if ($r.status -cne $status -or $r.query_attempted -ne $attempted -or
        $r.tpm2_reported -ne $reported -or $r.ready_reported -ne $ready -or
        $r.hardware_verified -ne $false -or $r.provisioning_authorized -ne $false -or
        $r.runtime_authorized -ne $false -or @($r.PSObject.Properties).Count -ne 8) {
        throw 'unexpected admission report'
    }
    $script:count++
}
$good = [pscustomobject]@{TpmPresent=$true;TpmReady=$true;OwnerAuth='synthetic-secret'}
$notReady = [pscustomobject]@{TpmPresent=$true;TpmReady=$false}
$absent = [pscustomobject]@{TpmPresent=$false;TpmReady=$false}
Assert-Report (Get-QryptTpmReport) 'not_queried' $false $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $good '2.0, 0, 1.38' $false) 'tpm2_reported_identity_unverified' $true $true $true
Assert-Report (ConvertTo-QryptTpmReport $true $good '2.0, 0, 138' $false) 'tpm2_reported_identity_unverified' $true $true $true
Assert-Report (ConvertTo-QryptTpmReport $true $notReady '2.0, 0, 138' $false) 'tpm2_reported_identity_unverified' $true $true $false
Assert-Report (ConvertTo-QryptTpmReport $true $absent $null $false) 'no_tpm_reported' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $absent '2.0, 0, 138' $false) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $good '1.2, 2, 0' $false) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $good 'Not Supported' $false) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $good $null $true) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true @($good,$good) '2.0, 0, 138' $false) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true ([pscustomobject]@{TpmPresent='True';TpmReady=$true}) '2.0, 0, 138' $false) 'capability_unverified' $true $false $false
Assert-Report (ConvertTo-QryptTpmReport $true $good '2.0, 0, 1.38 extra' $false) 'capability_unverified' $true $false $false
if ($count -ne 12) { throw 'test inventory mismatch' }
'R91_WINDOWS_SYNTHETIC 12/12'
