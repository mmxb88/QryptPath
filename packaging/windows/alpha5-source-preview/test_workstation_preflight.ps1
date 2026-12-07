# Native Windows read-only probe and controlled negative decision cases.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/workstation_preflight.ps1" -TargetParent $env:TEMP
function Assert([bool]$Condition,[string]$Label) { if (!$Condition) { throw $Label } }
$sample=[pscustomobject]@{Version='10.0.26100';ProductType=1;Architectures=@(9);OS64=$true;DriveType='Fixed';FileSystem='NTFS';AvailableBytes=2GB;VCRuntime='v14.40.33810.0'}
$ok=Get-Admission $sample 1024
Assert ($ok.status -eq 'basic-checks-passed' -and !$ok.installation_authorized -and !$ok.target_write_access_verified) 'baseline'
foreach ($case in @(
    @{Field='Version';Value='6.3.9600'},
    @{Field='ProductType';Value=3},
    @{Field='Architectures';Value=@(12)},
    @{Field='OS64';Value=$false},
    @{Field='DriveType';Value='Network'},
    @{Field='FileSystem';Value='FAT32'},
    @{Field='AvailableBytes';Value=1MB},
    @{Field='VCRuntime';Value='not-observed'}
)) {
    $altered=$sample.PSObject.Copy()
    $altered.($case.Field)=$case.Value
    $result=Get-Admission $altered 1024
    Assert ($result.status -eq 'blocked' -and !$result.installation_authorized) ('negative '+$case.Field)
}
foreach ($bad in @('relative','\\server\share','C:\Windows\..\Temp')) {
    $refused=$false
    try { Test-OrdinaryLocalDirectory $bad | Out-Null } catch { $refused=$true }
    Assert $refused 'unsafe path'
}
$real=Test-OrdinaryLocalDirectory $env:TEMP
$native=Get-PlatformSnapshot $real
$report=Get-Admission $native 1
Assert (!$report.installation_authorized -and !$report.system_modified -and !$report.clean_machine_qualified) 'native scope'
# Hosted runners commonly use Server editions, so blocked is an expected result.
$report | ConvertTo-Json -Depth 4
Write-Output 'ALPHA515_PREFLIGHT_OK decision_cases=9 unsafe_paths=3 native_read_only_probe=true'
