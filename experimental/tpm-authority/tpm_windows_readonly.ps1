# QryptPath - Maher Daoud-Brikci - MIT
# Read-only Windows capability report, not hardware attestation.
[CmdletBinding()]
param([switch]$Query)

function ConvertTo-QryptTpmReport {
    param([bool]$Attempted, $Tpm, $Spec, [bool]$Failed)
    $report = [ordered]@{
        schema = 'qryptpath-windows-tpm-discovery-v1'
        status = 'not_queried'
        query_attempted = $Attempted
        tpm2_reported = $false
        ready_reported = $false
        hardware_verified = $false
        provisioning_authorized = $false
        runtime_authorized = $false
    }
    if (-not $Attempted) { return [pscustomobject]$report }
    $report.status = 'capability_unverified'
    if ($Failed -or $null -eq $Tpm -or @($Tpm).Count -ne 1) {
        return [pscustomobject]$report
    }
    if ($Tpm.TpmPresent -isnot [bool] -or $Tpm.TpmReady -isnot [bool]) {
        return [pscustomobject]$report
    }
    if (-not $Tpm.TpmPresent) {
        if (-not $Tpm.TpmReady -and $null -eq $Spec) {
            $report.status = 'no_tpm_reported'
        }
        return [pscustomobject]$report
    }
    if ($Spec -isnot [string] -or $Spec.Length -gt 64 -or
        $Spec -cnotmatch '^2\.0, [0-9A-Fa-f]+, [0-9A-Fa-f]+(?:\.[0-9A-Fa-f]+)?\z') {
        return [pscustomobject]$report
    }
    $report.status = 'tpm2_reported_identity_unverified'
    $report.tpm2_reported = $true
    $report.ready_reported = $Tpm.TpmReady
    return [pscustomobject]$report
}

function Get-QryptTpmReport {
    param([switch]$Query)
    if (-not $Query) { return ConvertTo-QryptTpmReport $false $null $null $false }
    if ($env:OS -cne 'Windows_NT') {
        $r = ConvertTo-QryptTpmReport $false $null $null $false
        $r.status = 'unsupported_platform'
        return $r
    }
    try {
        # Never print raw Get-Tpm, which can include owner authorization.
        $tpm = @(TrustedPlatformModule\Get-Tpm -ErrorAction Stop |
            Microsoft.PowerShell.Utility\Select-Object -Property TpmPresent,TpmReady)
        if ($tpm.Count -ne 1) {
            return ConvertTo-QryptTpmReport $true $null $null $true
        }
        $spec = $null
        if ($tpm[0].TpmPresent -eq $true) {
            $rows = @(CimCmdlets\Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm -Property SpecVersion -OperationTimeoutSec 5 -ErrorAction Stop)
            if ($rows.Count -ne 1) {
                return ConvertTo-QryptTpmReport $true $null $null $true
            }
            $spec = $rows[0].SpecVersion
        }
        return ConvertTo-QryptTpmReport $true $tpm[0] $spec $false
    } catch {
        # Never expose exception text, machine name, keys or raw TPM records.
        return ConvertTo-QryptTpmReport $true $null $null $true
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Get-QryptTpmReport -Query:$Query | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress
}
