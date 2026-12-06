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
    if ($Role -eq 'desktop') {
        $exe="$base/frozen/QryptPath-MSP-Client.exe"
        $argsList=@('--lab-live-test',$pipe,$accounts.service.sid,$clientCredential)
    }
    if ($Role -eq 'discovery') {
        $exe="$base/frozen/QryptPath-MSP-Client.exe"
        $argsList=@('--lab-discovery-test',$pipe,$accounts.service.sid,$clientCredential)
    }
    if ($Role -in @('admin-desktop','admin-restart')) {
        $exe="$base/frozen/QryptPath-MSP-Client.exe"
        $mode=if ($Role -eq 'admin-desktop') {'--lab-admin-test'} else {'--lab-admin-restart'}
        $argsList=@($mode,$pipe,$accounts.service.sid,$adminCredential)
    }
    if ($Role -in @('tls-save','tls-restart')) {
        $exe="$base/frozen/QryptPath-MSP-Client.exe"
        $argsList=@("--lab-$Role",$pipe,$accounts.service.sid,$clientCredential,"$base/tls-cert.pem","$base/tls-key.pem")
    }
    $proc = Start-Process -FilePath $exe -ArgumentList $argsList -WorkingDirectory $base -Credential $accounts[$Account].credential -RedirectStandardOutput "$base/$Role.stdout" -RedirectStandardError "$base/$Role.stderr" -PassThru
    $script:processes += $proc
    if (-not $proc.WaitForExit(90000)) { $proc.Kill(); throw "$Role timed out" }
    $proc.Refresh()
    $out=Get-Content "$base/$Role.stdout" -Raw
    Get-Content "$base/$Role.stderr"
    Write-Output $out
    if ($proc.ExitCode -ne 0 -or $out -notmatch ('SCM_RPC_'+$Role.ToUpperInvariant()+'_OK')) { throw "$Role proof failed" }
    if ($Role -eq 'tls-save') {
        if ($out -notmatch 'SCM_RPC_TLS-SAVE_OK revision=6 evidence=(tls-[0-9a-f]{64}-kex) source_sha256=([0-9a-f]{64}) hybrid=true application_payload_bytes=0 manual_review=true') { throw 'TLS save proof missing' }
        $script:tlsReference=$Matches[1];$script:tlsDigest=$Matches[2]
    }
    if ($Role -eq 'tls-restart') {
        if ($out -notmatch 'SCM_RPC_TLS-RESTART_OK revision=6 evidence=(tls-[0-9a-f]{64}-kex) source_sha256=([0-9a-f]{64})') { throw 'TLS restart proof missing' }
        if ($Matches[1] -cne $script:tlsReference -or $Matches[2] -cne $script:tlsDigest) { throw 'TLS persisted evidence mismatch' }
    }
    if ($Role -eq 'discovery' -and ($out -notmatch 'SCM_CERT_REAL_OK count=[1-9][0-9]* stable=true no_rpc=true fingerprints_not_logged=true' -or $out -notmatch 'SCM_RPC_DISCOVERY_OK frozen=true native_tk=true real_store_read_only=true synthetic_draft=true base_preserved=true revision=5 no_real_fingerprints_saved=true')) { throw 'Discovery proof missing' }
    if ($Role -eq 'admin-restart' -and $out -notmatch 'SCM_DISCOVERY_RESTART_OK revision=5 synthetic_asset_persisted=true') { throw 'Discovery restart proof missing' }
    if ($Role -eq 'desktop' -and $out -notmatch 'frozen=true native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true dashboard=true history=true comparison=true export=true csv_import=true json_import=true revision=4') { throw 'Frozen client proof missing' }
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
    python packaging/windows/v8_pair_admission.py stage dist $base pair-manifest.json $env:PAIR_MANIFEST_SHA256
    if ($LASTEXITCODE -ne 0) { throw 'Pair staging refused' }
    Copy-Item -LiteralPath tests/windows_pipe_cross_sid.py -Destination "$base/windows_pipe_cross_sid.py"
    Copy-Item -LiteralPath tests/windows_scm_configured_rpc_lab.py -Destination "$base/windows_scm_configured_rpc_lab.py"
    Copy-Item -LiteralPath examples/synthetic.json -Destination "$base/synthetic.json"
    Copy-Item -LiteralPath tls-lab/cert.pem -Destination "$base/tls-cert.pem"
    Copy-Item -LiteralPath tls-lab/key.pem -Destination "$base/tls-key.pem"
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
    python packaging/windows/v8_pair_admission.py verify dist $base pair-manifest.json $env:PAIR_MANIFEST_SHA256
    if ($LASTEXITCODE -ne 0) { throw 'Pair verification refused before registration' }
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
    Invoke-Role admin-desktop client
    Invoke-Role discovery client
    Assert-StoppedReport 106 12 5 1
    Start-Service -Name $name
    Wait-State Running
    Invoke-Role admin-restart client
    Assert-StoppedReport 118 12 5 1
    Start-Service -Name $name
    Wait-State Running
    Invoke-Role tls-save client
    Assert-StoppedReport 130 12 6 1
    Start-Service -Name $name
    Wait-State Running
    Invoke-Role tls-restart client
    Assert-StoppedReport 138 12 6 1
    $before=@{}
    foreach ($file in @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')) { $before[$file]=(Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash }
    Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    $registered=$false
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Service still present' }
    python packaging/windows/v8_pair_admission.py verify dist $base pair-manifest.json $env:PAIR_MANIFEST_SHA256
    if ($LASTEXITCODE -ne 0) { throw 'Pair verification refused before removal' }
    foreach ($folder in @('frozen','server')) {
        $target=Join-Path $base $folder
        Remove-Item -LiteralPath $target -Recurse -Force
        if (Test-Path -LiteralPath $target) { throw 'Software removal not confirmed' }
    }
    Write-Output 'PAIR_REMOVAL_OK files=165 service_absent=true'
    foreach ($file in $before.Keys) { if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Uninstall modified private data' } }
    Write-Output 'SCM_UNINSTALL_PRESERVED_DATA files=6'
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
    if ($rootCreated -and (Test-Path -LiteralPath $base)) { Remove-Item -LiteralPath $base -Recurse -Force }
}
if (Test-Path -LiteralPath $base) { throw 'Laboratory cleanup not confirmed' }
foreach ($accountName in $created) { if (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue) { throw 'Account cleanup not confirmed' } }
Write-Output 'PAIR_LIFECYCLE_ACCEPTED cycles=5 operations=69 audit_events=138 denied=12 unresolved=0 software_files_removed=165 private_files_preserved=6 cleanup=true'
