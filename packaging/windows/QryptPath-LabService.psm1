# Experimental service registration only. No account creation, rights changes or data deletion.
# Caller must pre-provision trusted package, isolated ACLs and dedicated service account.
Set-StrictMode -Version Latest
function Get-QryptPathLabPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Pipe,
        [Parameter(Mandatory)][string]$OwnerSid,
        [Parameter(Mandatory)][string]$ClientSid
    )
    if ($Name -cnotmatch '\AQryptPath-Lab-[0-9a-f]{16}\z' -or $Pipe -cnotmatch '\AQryptPath-MSP-[0-9a-f]{32}\z') { throw 'Invalid laboratory identity' }
    foreach ($id in @($OwnerSid,$ClientSid)) {
        if ($id -cnotmatch '\AS-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\z') { throw 'Invalid account SID' }
        $canonical=([Security.Principal.SecurityIdentifier]::new($id)).Value
        if ($canonical -cne $id -or [uint64]($id.Split('-')[-1]) -lt 1000) { throw 'Invalid dedicated account SID' }
    }
    if ($OwnerSid -eq $ClientSid) { throw 'Distinct accounts required' }
    # Restricted local root shape; no spaces, alternate streams, quotes, UNC or traversal.
    if ($Root -cnotmatch '\A[A-Z]:\\qp[0-9a-f]{10}\z') { throw 'Dedicated local lab root required' }
    $server=Join-Path $Root 'server\QryptPath-MSP-Server.exe'
    $private=Join-Path $Root 'private'
    foreach ($path in @($Root,(Join-Path $Root 'server'),$server,$private,(Join-Path $private 'SYNTHETIC-ONLY'))) {
        $item=Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point refused' }
    }
    if (-not (Test-Path -LiteralPath $server -PathType Leaf)) { throw 'Server missing' }
    if ([IO.File]::ReadAllText((Join-Path $private 'SYNTHETIC-ONLY')) -cne 'QryptPath disposable lab v2') { throw 'Synthetic marker required' }
    $binary='"'+$server+'" --synthetic-only --service '+$Name+' --pipe '+$Pipe+' --owner-sid '+$OwnerSid+' --client-sid '+$ClientSid+' --private '+$private
    [pscustomobject]@{Name=$Name;Pipe=$Pipe;Binary=$binary;Root=$Root;OwnerSid=$OwnerSid;ClientSid=$ClientSid}
}
function Assert-QryptPathLabIdentity {
    param($Plan,$Service)
    $configured=[string]$Service.StartName
    $local=Get-LocalUser -SID $Plan.OwnerSid -ErrorAction Stop
    if ($configured -ieq ('.\'+$local.Name)) { $configured=$env:COMPUTERNAME+'\'+$local.Name }
    if ($configured -ine ($env:COMPUTERNAME+'\'+$local.Name) -or $Service.PathName -cne $Plan.Binary -or $Service.StartMode -ne 'Manual') {
        throw 'Registered service does not match exact lab plan'
    }
}
function Register-QryptPathLab {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan,[Parameter(Mandatory)][PSCredential]$Credential,[switch]$AuthorizeSynthetic)
    if (-not $AuthorizeSynthetic) { throw 'Explicit synthetic authorization required' }
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    $local=Get-LocalUser -SID $Plan.OwnerSid -ErrorAction Stop
    $client=Get-LocalUser -SID $Plan.ClientSid -ErrorAction Stop
    if (-not $local.Enabled -or -not $client.Enabled -or $Credential.UserName -ine ($env:COMPUTERNAME+'\'+$local.Name)) { throw 'Dedicated local accounts required' }
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -in @($Plan.OwnerSid,$Plan.ClientSid) }) { throw 'Administrative identity refused' }
    if (Get-Service -Name $Plan.Name -ErrorAction SilentlyContinue) { throw 'Existing service refused' }
    # No start here. Caller verifies registration and may start separately.
    $s=New-Service -Name $Plan.Name -BinaryPathName $Plan.Binary -Credential $Credential -StartupType Manual -ErrorAction Stop
    $s.Dispose()
    Assert-QryptPathLabIdentity $Plan (Get-CimInstance Win32_Service -Filter "Name='$($Plan.Name)'")
}
function Unregister-QryptPathLab {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan,[switch]$AuthorizeSynthetic)
    if (-not $AuthorizeSynthetic) { throw 'Explicit synthetic authorization required' }
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    $svc=Get-CimInstance Win32_Service -Filter "Name='$($Plan.Name)'"
    if ($null -eq $svc) { throw 'Service not found' }
    Assert-QryptPathLabIdentity $Plan $svc
    $s=Get-Service -Name $Plan.Name -ErrorAction Stop
    try { if ($s.Status -ne 'Stopped') { throw 'Stop service before removal' } }
    finally { $s.Dispose() }
    & "$env:SystemRoot\System32\sc.exe" delete $Plan.Name
    if ($LASTEXITCODE -ne 0) { throw 'Service removal refused' }
    $limit=[DateTime]::UtcNow.AddSeconds(10)
    while (Get-CimInstance Win32_Service -Filter "Name='$($Plan.Name)'") {
        if ([DateTime]::UtcNow -ge $limit) { throw 'Service removal not confirmed' }
        Start-Sleep -Milliseconds 200
    }
    # Never delete data, keys, user accounts or rights.
}
function Get-QryptPathLabStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    $svc=Get-CimInstance Win32_Service -Filter "Name='$($Plan.Name)'"
    if ($null -eq $svc) { return 'NotRegistered' }
    Assert-QryptPathLabIdentity $Plan $svc
    $s=Get-Service -Name $Plan.Name -ErrorAction Stop
    try { return $s.Status.ToString() } finally { $s.Dispose() }
}
function Set-QryptPathLabRunning {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan,[Parameter(Mandatory)][ValidateSet('Start','Stop')][string]$Action,[switch]$AuthorizeSynthetic)
    if (-not $AuthorizeSynthetic) { throw 'Explicit synthetic authorization required' }
    $Plan=Get-QryptPathLabPlan -Root $Plan.Root -Name $Plan.Name -Pipe $Plan.Pipe -OwnerSid $Plan.OwnerSid -ClientSid $Plan.ClientSid
    $before=Get-QryptPathLabStatus -Plan $Plan
    if (($Action -eq 'Start' -and $before -ne 'Stopped') -or ($Action -eq 'Stop' -and $before -ne 'Running')) { throw 'Unexpected service state' }
    if ($Action -eq 'Start') { Start-Service -Name $Plan.Name -ErrorAction Stop;$expected='Running' }
    else { Stop-Service -Name $Plan.Name -ErrorAction Stop;$expected='Stopped' }
    $s=Get-Service -Name $Plan.Name -ErrorAction Stop
    try { $s.WaitForStatus(([System.ServiceProcess.ServiceControllerStatus]$expected),[TimeSpan]::FromSeconds(30)) }
    finally { $s.Dispose() }
    if ((Get-QryptPathLabStatus -Plan $Plan) -ne $expected) { throw 'Service state readback refused' }
    if ($expected -eq 'Stopped') {
        $svc=Get-CimInstance Win32_Service -Filter "Name='$($Plan.Name)'"
        if ($svc.ExitCode -ne 0 -or $svc.ServiceSpecificExitCode -ne 0) { throw 'Service reported failure' }
    }
    return $expected
}
Export-ModuleMember -Function Get-QryptPathLabPlan,Register-QryptPathLab,Unregister-QryptPathLab,Get-QryptPathLabStatus,Set-QryptPathLabRunning
