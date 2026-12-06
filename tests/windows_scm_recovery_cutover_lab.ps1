# Disposable GitHub-hosted runner only. Synthetic data and random test credentials.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$prefix = 'qp' + [Guid]::NewGuid().ToString('N').Substring(0,10)
$name = 'QryptPath-Lab-' + [Guid]::NewGuid().ToString('N').Substring(0,16)
$base = Join-Path $env:SystemDrive $prefix
$accounts = @{}
$created = @()
$processes = @()
$registered = $false
$rightGranted = $false
$plan=$null
Import-Module (Join-Path $PSScriptRoot '../packaging/windows/QryptPath-LabService.psm1') -Force
function Invoke-Acl([string]$Path,[string[]]$Rules) {
    & icacls $Path /inheritance:r /grant:r @Rules /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab ACL failed' }
}
function Wait-State([string]$Expected) {
    $s = Get-Service -Name $name
    try {
        $s.WaitForStatus(([System.ServiceProcess.ServiceControllerStatus]$Expected),[TimeSpan]::FromSeconds(30))
        $s.Refresh()
        if ($s.Status.ToString() -ne $Expected) { throw 'SCM state mismatch' }
    } finally { $s.Dispose() }
}
function Invoke-Role([string]$Role,[string]$Account) {
    $argsList = @('-I','-B','-u','windows_scm_configured_rpc_lab.py',$Role,$name,$pipe,
        $accounts.service.sid,$accounts.client.sid,$accounts.outsider.sid,$private)
    $exe="$base/python/python.exe"
    if ($Role -eq 'desktop') {
        $exe="$base/frozen/QryptPath-MSP-Client.exe"
        $argsList=@('--lab-live-test',$pipe,$accounts.service.sid,$clientCredential)
    }
    $proc = Start-Process -FilePath $exe -ArgumentList $argsList -WorkingDirectory $base -Credential $accounts[$Account].credential -RedirectStandardOutput "$base/$Role.stdout" -RedirectStandardError "$base/$Role.stderr" -PassThru
    $script:processes += $proc
    if (-not $proc.WaitForExit(90000)) { $proc.Kill(); throw "$Role timed out" }
    $proc.Refresh()
    $out=Get-Content "$base/$Role.stdout" -Raw
    Get-Content "$base/$Role.stderr"
    Write-Output $out
    if ($proc.ExitCode -ne 0 -or $out -notmatch ('SCM_RPC_'+$Role.ToUpperInvariant()+'_OK')) { throw "$Role proof failed" }
    if ($Role -eq 'desktop' -and $out -notmatch 'frozen=true native_tk=true live_rpc=true') { throw 'Frozen client proof missing' }
}
function Assert-StoppedReport([int]$Events,[int]$Denied) {
    Stop-Service -Name $name
    Wait-State Stopped
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($svc.ExitCode -ne 0 -or $svc.ServiceSpecificExitCode -ne 0) { throw 'Service reported failure' }
    $r=Get-Content "$private/result.json" -Raw | ConvertFrom-Json
    if ($r.frozen -ne $true -or $r.events -ne $Events -or $r.denied -ne $Denied -or $r.unresolved -ne 0 -or $r.alpha -ne 2 -or $r.beta -ne 1) { throw 'Audit/revision result mismatch' }
    Write-Output "SCM_RPC_STOP_OK frozen_server=true audit_events=$Events denied=$Denied unresolved=0 alpha=2 beta=1"
}
try {
    $users=Get-LocalGroup -SID 'S-1-5-32-545'
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    foreach ($role in @('service','client','outsider')) {
        $accountName=$prefix+$role.Substring(0,1)
        $secure=ConvertTo-SecureString ('Qp!9'+[Guid]::NewGuid().ToString('N')+'aZ') -AsPlainText -Force
        $user=New-LocalUser -Name $accountName -Password $secure -Description 'Disposable QryptPath SCM RPC test'
        $created += $accountName
        $sid=$user.SID.Value
        if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object { $_.SID.Value -eq $sid })) {
            Add-LocalGroupMember -Group $users.Name -Member $user
        }
        if (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -eq $sid }) { throw 'Administrative account refused' }
        $accounts[$role]=@{sid=$sid;credential=[PSCredential]::new("$env:COMPUTERNAME\$accountName",$secure)}
    }
    New-Item -ItemType Directory -Path $base | Out-Null
    $runnerSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules=@("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F')
    foreach ($a in $accounts.Values) { $rules += "*$($a.sid):(OI)(CI)RX" }
    Invoke-Acl $base $rules
    Copy-Item -LiteralPath (Split-Path (Get-Command python.exe).Source) -Destination "$base/python" -Recurse
    Copy-Item -LiteralPath qryptpath -Destination "$base/qryptpath" -Recurse
    Copy-Item -LiteralPath dist/QryptPath-MSP-Client -Destination "$base/frozen" -Recurse
    Copy-Item -LiteralPath dist/QryptPath-MSP-Server -Destination "$base/server" -Recurse
    Copy-Item -LiteralPath tests/windows_pipe_cross_sid.py -Destination "$base/windows_pipe_cross_sid.py"
    Copy-Item -LiteralPath tests/windows_scm_configured_rpc_lab.py -Destination "$base/windows_scm_configured_rpc_lab.py"
    Copy-Item -LiteralPath examples/synthetic.json -Destination "$base/synthetic.json"
    $private=Join-Path $base 'private'
    New-Item -ItemType Directory -Path $private | Out-Null
    Invoke-Acl $private @("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F',"*$($accounts.service.sid):(OI)(CI)M")
    [IO.File]::WriteAllText("$private/SYNTHETIC-ONLY",'QryptPath disposable lab v2')
    $clientPrivate=Join-Path $base 'client-private'
    New-Item -ItemType Directory -Path $clientPrivate | Out-Null
    Invoke-Acl $clientPrivate @("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F',"*$($accounts.client.sid):(OI)(CI)RX")
    $clientCredential=Join-Path $clientPrivate 'analyst.json'
    $adminPassword=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $analystPassword=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $bootstrap=Join-Path $private 'bootstrap.json'
    [IO.File]::WriteAllText($bootstrap,(@{admin_password=$adminPassword;analyst_password=$analystPassword}|ConvertTo-Json -Compress))
    [IO.File]::WriteAllText($clientCredential,(@{analyst_password=$analystPassword}|ConvertTo-Json -Compress))
    $adminPassword=$null
    $analystPassword=$null
    $pipe='QryptPath-MSP-'+[Guid]::NewGuid().ToString('N')
    # Only nonsecret identifiers in command line. PSCredential passed directly to SCM provisioning.
    $plan=Get-QryptPathLabPlan -Root $base -Name $name -Pipe $pipe -OwnerSid $accounts.service.sid -ClientSid $accounts.client.sid
    python -m qryptpath.msp_windows_lab_service_right grant $accounts.service.sid
    if ($LASTEXITCODE -ne 0) { throw 'Dedicated account service logon right refused' }
    $rightGranted=$true
    Register-QryptPathLab -Plan $plan -Credential $accounts.service.credential -AuthorizeSynthetic
    $registered=$true
    $duplicateRefused=$false
    try { Register-QryptPathLab -Plan $plan -Credential $accounts.service.credential -AuthorizeSynthetic }
    catch { if ($_.Exception.Message -eq 'Existing service refused') { $duplicateRefused=$true } else { throw } }
    if (-not $duplicateRefused) { throw 'Duplicate registration not refused' }
    Write-Output 'SCM_INSTALL_DUPLICATE_REFUSED'
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    # SCM can canonicalize a local account to .\name; translate with explicit machine scope.
    $configured=[string]$svc.StartName
    $expectedName=$accounts.service.credential.UserName
    $localName=$expectedName.Split('\')[-1]
    if ($configured -ieq ('.\'+$localName)) { $configured=$env:COMPUTERNAME+'\'+$localName }
    if ($configured -ine $expectedName) { throw 'Unexpected SCM account name' }
    $serviceSid=(Get-LocalUser -Name $localName).SID.Value
    # The Python service independently checks its real process token SID before opening stores.
    Write-Output 'SCM_RPC_CONFIGURED_ACCOUNT_OK local_sid_verified=true'
    if ($svc.StartMode -ne 'Manual' -or $serviceSid -ne $accounts.service.sid) { throw 'Unexpected service identity or start mode' }
    & sc.exe start $name
    if ($LASTEXITCODE -ne 0) {
        Write-Output "SCM_START_FAILED native_exit=$LASTEXITCODE"
        Get-CimInstance Win32_Service -Filter "Name='$name'" | Select-Object State,ExitCode,ServiceSpecificExitCode | Format-List
        Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$name*" } | Select-Object -First 5 Id,Message | Format-List
        throw 'Native SCM start refused'
    }
    Wait-State Running
    if (Test-Path -LiteralPath $bootstrap) { throw 'Bootstrap not consumed' }
    Write-Output 'SCM_RPC_BOOTSTRAP_CONSUMED'
    Invoke-Role outsider outsider
    Invoke-Role client client
    Assert-StoppedReport 18 4
    Start-Service -Name $name
    Wait-State Running
    Invoke-Role restart client
    Invoke-Role desktop client
    Assert-StoppedReport 40 7
    $before=@{}
    foreach ($file in @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')) { $before[$file]=(Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash }
    Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    $registered=$false
    foreach ($file in $before.Keys) { if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Uninstall modified private data' } }
    Write-Output 'SCM_UNINSTALL_PRESERVED_DATA files=6'
    # All writers stopped and old service removed. Recovery occurs in protected staging.
    $stage=Join-Path $base 'recovery-stage'
    New-Item -ItemType Directory -Path $stage | Out-Null
    Invoke-Acl $stage @("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F')
    $rec=Join-Path $stage 'recovery.key'
    [IO.File]::WriteAllBytes($rec,[Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $backup=Join-Path $stage 'backup'
    $restored=Join-Path $stage 'restored'
    python -m qryptpath.msp_recovery_admin backup --source $private --destination $backup --key-directory $private --recovery-key $rec --confirm-offline --synthetic-only
    if ($LASTEXITCODE -ne 0) { throw 'Offline backup failed' }
    python -m qryptpath.msp_recovery_admin restore --source $backup --destination $restored --key-directory $private --recovery-key $rec --confirm-offline --synthetic-only
    if ($LASTEXITCODE -ne 0) { throw 'Offline restore failed' }
    foreach ($file in @('workspace.db','registry.db','audit.db')) {
        if ((Get-FileHash -LiteralPath (Join-Path $restored $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Recovered database mismatch' }
    }
    # Keys are deliberately absent from backup. Trusted operator stages separate copies.
    foreach ($file in @('workspace.key','registry.key','audit.key')) {
        if (Test-Path -LiteralPath (Join-Path $backup $file)) { throw 'Key in backup' }
        Copy-Item -LiteralPath (Join-Path $private $file) -Destination (Join-Path $restored $file)
    }
    [IO.File]::WriteAllText((Join-Path $restored 'SYNTHETIC-ONLY'),'QryptPath disposable lab v2')
    $original=Join-Path $stage 'original'
    Move-Item -LiteralPath $private -Destination $original
    Move-Item -LiteralPath $restored -Destination $private
    Invoke-Acl $private @("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F',"*$($accounts.service.sid):(OI)(CI)M")
    # Explicit recursive grants on moved files; no inherited client rights.
    foreach ($file in Get-ChildItem -LiteralPath $private -File) {
        Invoke-Acl $file.FullName @("*$($runnerSid):F",'*S-1-5-18:F',"*$($accounts.service.sid):M")
    }
    foreach ($file in $before.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Staged recovery mismatch' }
    }
    Register-QryptPathLab -Plan $plan -Credential $accounts.service.credential -AuthorizeSynthetic
    $registered=$true
    Start-Service -Name $name
    Wait-State Running
    Invoke-Role outsider outsider
    Invoke-Role restart client
    Invoke-Role desktop client
    Assert-StoppedReport 62 10
    Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    $registered=$false
    foreach ($file in $before.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $original $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Original changed after recovery' }
    }
    Write-Output 'SCM_RECOVERY_CUTOVER_OK original_files_unchanged=6 restored_databases=3 audit_events=62 denied=10'
} finally {
    foreach ($p in $processes) {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit(5000) | Out-Null }
        $p.Dispose()
    }
    if ($registered) {
        $s=Get-Service -Name $name
        try { if ($s.Status -ne 'Stopped') { Stop-Service -Name $name; Wait-State Stopped } }
        finally { $s.Dispose() }
        & sc.exe delete $name
        if ($LASTEXITCODE -ne 0) { throw 'Disposable service removal refused' }
        $limit=[DateTime]::UtcNow.AddSeconds(10)
        while (Get-CimInstance Win32_Service -Filter "Name='$name'") {
            if ([DateTime]::UtcNow -ge $limit) { throw 'Service removal not confirmed' }
            Start-Sleep -Milliseconds 200
        }
    }
    if ($rightGranted) {
        python -m qryptpath.msp_windows_lab_service_right revoke $accounts.service.sid
        if ($LASTEXITCODE -ne 0) { throw 'Dedicated account service logon right removal refused' }
    }
    foreach ($accountName in $created) { Remove-LocalUser -Name $accountName }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
Write-Output 'SCM_RPC_ACCEPTED cycles=3 operations=31 audit_events=62 denied=10 unresolved=0 removed=true'
