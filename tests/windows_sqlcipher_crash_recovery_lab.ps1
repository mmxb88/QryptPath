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
$rootCreated=$false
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
    $proc = Start-Process -FilePath $exe -ArgumentList $argsList -WorkingDirectory $base -Credential $accounts[$Account].credential -RedirectStandardOutput "$base/$Role.stdout" -RedirectStandardError "$base/$Role.stderr" -PassThru
    $script:processes += $proc
    if (-not $proc.WaitForExit(90000)) { $proc.Kill(); throw "$Role timed out" }
    $proc.Refresh()
    $out=Get-Content "$base/$Role.stdout" -Raw
    Get-Content "$base/$Role.stderr"
    Write-Output $out
    if ($proc.ExitCode -ne 0 -or $out -notmatch ('SCM_RPC_'+$Role.ToUpperInvariant()+'_OK')) { throw "$Role proof failed" }

}
function Assert-StoppedReport([int]$Events,[int]$Denied,[int]$Alpha=2,[int]$Gamma=0) {
    Stop-Service -Name $name
    Wait-State Stopped
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($svc.ExitCode -ne 0 -or $svc.ServiceSpecificExitCode -ne 0) { throw 'Service reported failure' }
    $r=Get-Content "$private/result.json" -Raw | ConvertFrom-Json
    if ($r.frozen -ne $true -or $r.events -ne $Events -or $r.denied -ne $Denied -or $r.unresolved -ne 0 -or $r.alpha -ne $Alpha -or $r.beta -ne 1 -or $r.gamma -ne $Gamma) { throw 'Audit/revision result mismatch' }
    Write-Output "SCM_RPC_STOP_OK frozen_server=true audit_events=$Events denied=$Denied unresolved=0 alpha=$Alpha beta=1 gamma=$Gamma"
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
    if (Test-Path -LiteralPath $base) { throw 'Existing lab root refused' }
    New-Item -ItemType Directory -Path $base | Out-Null
    $rootCreated=$true
    $runnerSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules=@("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F')
    foreach ($a in $accounts.Values) { $rules += "*$($a.sid):(OI)(CI)RX" }
    Invoke-Acl $base $rules
    Copy-Item -LiteralPath (Split-Path (Get-Command python.exe).Source) -Destination "$base/python" -Recurse
    Copy-Item -LiteralPath qryptpath -Destination "$base/qryptpath" -Recurse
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
    $adminCredential=Join-Path $clientPrivate 'admin-lab.json'
    [IO.File]::WriteAllText($adminCredential,(@{admin_password=$adminPassword;analyst_password=$analystPassword}|ConvertTo-Json -Compress))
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
    # All client requests returned, including logout. No in-flight RPC is injected.
    $keys=@{}
    foreach ($file in @('workspace.key','registry.key','audit.key')) {
        $keys[$file]=(Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash
    }
    if ((Get-QryptPathLabStatus -Plan $plan) -ne 'Running') { throw 'Service not running' }
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    $servicePid=[int]$svc.ProcessId
    if ($servicePid -le 0) { throw 'Missing service process' }
    $native=Get-CimInstance Win32_Process -Filter "ProcessId=$servicePid"
    if ($native.ExecutablePath -ine (Join-Path $base 'server\QryptPath-MSP-Server.exe') -or $native.CommandLine -cne $plan.Binary) { throw 'Exact process identity refused' }
    $proc=Get-Process -Id $servicePid -ErrorAction Stop
    try {
        $proc.Kill()
        if (-not $proc.WaitForExit(30000)) { throw 'Service process termination not confirmed' }
    } finally { $proc.Dispose() }
    Wait-State Stopped
    if (Test-Path -LiteralPath "$private/result.json") { throw 'Unexpected graceful shutdown report' }
    Write-Output 'SQLCIPHER_SERVICE_ABRUPT_EXIT_OK committed_rpc=true graceful_report=false'
    python -m tests.windows_sqlcipher_recovery_integrity $private 18
    if ($LASTEXITCODE -ne 0) { throw 'Stopped store integrity failed' }
    foreach ($file in $keys.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $keys[$file]) { throw 'Key changed' }
    }
    Set-QryptPathLabRunning -Plan $plan -Action Start -AuthorizeSynthetic | Out-Null
    Invoke-Role restart client
    Assert-StoppedReport 30 6
    python -m tests.windows_sqlcipher_recovery_integrity $private 30
    if ($LASTEXITCODE -ne 0) { throw 'Restarted store integrity failed' }
    foreach ($file in $keys.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $keys[$file]) { throw 'Key changed after restart' }
    }
    Write-Output 'SQLCIPHER_RESTART_ACCEPTED stores=3 keys_unchanged=3 events=30 denied=6 unresolved=0 alpha=2 beta=1'
    Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    $registered=$false
} finally {
    foreach ($p in $processes) {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit(5000) | Out-Null }
        $p.Dispose()
    }
    if ($null -ne $plan) {
        $state=Get-QryptPathLabStatus -Plan $plan
        if ($state -eq 'Running') { Set-QryptPathLabRunning -Plan $plan -Action Stop -AuthorizeSynthetic | Out-Null }
        $state=Get-QryptPathLabStatus -Plan $plan
        if ($state -eq 'Stopped') { Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic }
        if ((Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Unsafe cleanup state' }
    }
    if ($rightGranted) {
        python -m qryptpath.msp_windows_lab_service_right revoke $accounts.service.sid
        if ($LASTEXITCODE -ne 0) { throw 'Dedicated account service logon right removal refused' }
    }
    foreach ($accountName in $created) { Remove-LocalUser -Name $accountName }
    if ($rootCreated -and (Test-Path -LiteralPath $base)) { Remove-Item -LiteralPath $base -Recurse -Force }
}
if (Test-Path -LiteralPath $base) { throw 'Laboratory cleanup not confirmed' }
foreach ($accountName in $created) { if (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue) { throw 'Account cleanup not confirmed' } }
Write-Output 'SQLCIPHER_CRASH_LAB_ACCEPTED abrupt_exits=1 restarts=1 integrity_checks=6 keys_unchanged=3 cleanup=true'
