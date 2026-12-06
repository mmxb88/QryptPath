# Disposable hosted runner only. No live credentials or customer data.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$prefix = 'qp' + ([Guid]::NewGuid().ToString('N').Substring(0,10))
$base = Join-Path $env:SystemDrive $prefix
$accounts = @{}
$created = @()
$processes = @()
function Invoke-Acl([string]$Path,[string[]]$Rules) {
    & icacls $Path /inheritance:r /grant:r @Rules /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab ACL failed' }
}
function Start-Role([string]$Role) {
    $argsList = @('-B', '-u', 'windows_overlapped_rpc_cross_sid.py', $Role, $pipe,
        $accounts.service.sid, $accounts.client.sid, $accounts.outsider.sid, $private, $gate)
    $proc = Start-Process -FilePath "$base/python/python.exe" -ArgumentList $argsList -WorkingDirectory $base -Credential $accounts[$Role].credential -RedirectStandardOutput "$base/$Role.stdout" -RedirectStandardError "$base/$Role.stderr" -PassThru
    return $proc
}
function Assert-Role($Proc,[string]$Role,[string]$Marker) {
    if (-not $Proc.WaitForExit(45000)) { $Proc.Kill(); throw "$Role timed out" }
    $Proc.Refresh()
    $out = Get-Content "$base/$Role.stdout" -Raw
    Get-Content "$base/$Role.stderr"
    Write-Output $out
    if ($Proc.ExitCode -ne 0 -or $out -notmatch $Marker) { throw "$Role proof failed" }
}
try {
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    foreach ($role in @('service','client','outsider')) {
        $name = $prefix + $role.Substring(0,1)
        $secure = ConvertTo-SecureString ('Qp!9'+[Guid]::NewGuid().ToString('N')+'aZ') -AsPlainText -Force
        $user = New-LocalUser -Name $name -Password $secure -Description 'Disposable QryptPath cross-SID test'
        $created += $name
        $sid = $user.SID.Value
        if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object { $_.SID.Value -eq $sid })) {
            Add-LocalGroupMember -Group $users.Name -Member $user
        }
        if (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -eq $sid }) { throw 'Administrative account refused' }
        $accounts[$role] = @{sid=$sid;credential=[PSCredential]::new("$env:COMPUTERNAME\$name",$secure)}
    }
    New-Item -ItemType Directory -Path $base | Out-Null
    $runnerSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules = @("*$($runnerSid):(OI)(CI)F", '*S-1-5-18:(OI)(CI)F')
    foreach ($a in $accounts.Values) { $rules += "*$($a.sid):(OI)(CI)RX" }
    Invoke-Acl $base $rules
    $pythonHome = Split-Path (Get-Command python.exe).Source
    Copy-Item -LiteralPath $pythonHome -Destination "$base/python" -Recurse
    Copy-Item -LiteralPath qryptpath -Destination "$base/qryptpath" -Recurse
    Copy-Item -LiteralPath tests/windows_pipe_cross_sid.py -Destination "$base/windows_pipe_cross_sid.py"
    Copy-Item -LiteralPath tests/windows_overlapped_rpc_cross_sid.py -Destination "$base/windows_overlapped_rpc_cross_sid.py"
    Copy-Item -LiteralPath examples/synthetic.json -Destination "$base/synthetic.json"
    New-Item -ItemType Directory -Path "$base/private" | Out-Null
    Invoke-Acl "$base/private" @("*$($runnerSid):(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', "*$($accounts.service.sid):(OI)(CI)M")
    $private = "$base/private/marker.txt"
    [IO.File]::WriteAllText($private,'fictional-private-marker')
    $gate = "$base/go.txt"
    $pipe = 'QryptPath-MSP-' + [Guid]::NewGuid().ToString('N')
    $svc = Start-Role service
    $processes += $svc
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while (-not ((Test-Path "$base/service.stdout") -and ((Get-Content "$base/service.stdout" -Raw) -match 'OVERLAPPED_RPC_CROSS_READY'))) {
        if ($svc.HasExited -or [DateTime]::UtcNow -ge $deadline) {
            if (Test-Path "$base/service.stderr") { Get-Content "$base/service.stderr" }
            throw 'Service readiness failed'
        }
        Start-Sleep -Milliseconds 100
    }
    $outsider = Start-Role outsider
    $processes += $outsider
    Assert-Role $outsider outsider 'OVERLAPPED_RPC_CROSS_OUTSIDER_OK'
    [IO.File]::WriteAllText($gate,'go')
    $client = Start-Role client
    $processes += $client
    Assert-Role $client client 'OVERLAPPED_RPC_CROSS_CLIENT_OK'
    [IO.File]::WriteAllText($gate+'.stop','stop')
    Assert-Role $svc service 'OVERLAPPED_RPC_CROSS_SERVICE_OK'
    Write-Output 'OVERLAPPED_RPC_CROSS_ACCEPTED three_distinct_standard_accounts=true'
} finally {
    foreach ($p in $processes) {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit(5000) | Out-Null }
    }
    foreach ($name in $created) { Remove-LocalUser -Name $name }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
