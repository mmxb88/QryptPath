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
Import-Module (Join-Path $PSScriptRoot '../packaging/windows/QryptPath-LabSetup.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../packaging/windows/QryptPath-LabSetupGUI.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../packaging/windows/QryptPath-LabServiceGUI.psm1') -Force
$serviceWindow=$null
function Invoke-ServiceAction([string]$Action,[string]$Expected) {
    $serviceWindow.Consent.Checked=$true
    if (-not $serviceWindow.Buttons[$Action].Enabled) { throw 'Expected GUI action disabled' }
    $serviceWindow.Buttons[$Action].PerformClick()
    [Windows.Forms.Application]::DoEvents()
    if ($serviceWindow.State.Uncertain -or $serviceWindow.State.Current -ne $Expected -or $serviceWindow.Consent.Checked) { throw 'GUI action state mismatch' }
}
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
    if ($Role -eq 'desktop' -and $out -notmatch 'frozen=true native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true dashboard=true history=true comparison=true export=true csv_import=true json_import=true revision=4') { throw 'Frozen client proof missing' }
}
function Assert-StoppedReport([int]$Events,[int]$Denied,[int]$Alpha=2) {
    Invoke-ServiceAction Stop Stopped
    Wait-State Stopped
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($svc.ExitCode -ne 0 -or $svc.ServiceSpecificExitCode -ne 0) { throw 'Service reported failure' }
    $r=Get-Content "$private/result.json" -Raw | ConvertFrom-Json
    if ($r.frozen -ne $true -or $r.events -ne $Events -or $r.denied -ne $Denied -or $r.unresolved -ne 0 -or $r.alpha -ne $Alpha -or $r.beta -ne 1) { throw 'Audit/revision result mismatch' }
    Write-Output "SCM_RPC_STOP_OK frozen_server=true audit_events=$Events denied=$Denied unresolved=0 alpha=$Alpha beta=1"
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
    $clientPrivate=Join-Path $base 'client-private'
    New-Item -ItemType Directory -Path $clientPrivate | Out-Null
    Invoke-Acl $clientPrivate @("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F',"*$($accounts.client.sid):(OI)(CI)RX")
    $clientCredential=Join-Path $clientPrivate 'analyst.json'
    $adminPassword=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $analystPassword=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $params=@{Root=$base;OwnerSid=$accounts.service.sid;ClientSid=$accounts.client.sid;AdminPassword=(ConvertTo-SecureString $adminPassword -AsPlainText -Force);AnalystPassword=(ConvertTo-SecureString $analystPassword -AsPlainText -Force)}
    $denied=$false
    try { Initialize-QryptPathLabStorage @params | Out-Null } catch { if ($_.Exception.Message -eq 'Explicit synthetic authorization required') { $denied=$true } else { throw } }
    if (-not $denied -or (Test-Path -LiteralPath $private)) { throw 'Missing consent not refused' }
    $same=$params.Clone();$same.AnalystPassword=$same.AdminPassword
    $denied=$false
    try { Initialize-QryptPathLabStorage @same -AuthorizeSynthetic | Out-Null } catch { if ($_.Exception.Message -eq 'Distinct printable synthetic credentials required') { $denied=$true } else { throw } }
    if (-not $denied -or (Test-Path -LiteralPath $private)) { throw 'Equal credentials not refused' }
    $window=New-QryptPathLabSetupWindow
    try {
        $window.Form.Show()
        [Windows.Forms.Application]::DoEvents()
        if ($window.Prepare.Enabled -or $window.State.Attempted) { throw 'Unconfirmed UI must be disabled' }
        $window.Fields.Root.Text=$base
        $window.Fields.OwnerSid.Text=$accounts.service.sid
        $window.Fields.ClientSid.Text=$accounts.client.sid
        $window.Fields.AdminPassword.Text=$adminPassword
        $window.Fields.AnalystPassword.Text=$analystPassword
        if (-not $window.Fields.AdminPassword.UseSystemPasswordChar -or -not $window.Fields.AnalystPassword.UseSystemPasswordChar) { throw 'Masked credentials required' }
        $window.Consent.Checked=$true
        if (-not $window.Prepare.Enabled) { throw 'Confirmed UI unavailable' }
        $window.Prepare.PerformClick()
        [Windows.Forms.Application]::DoEvents()
        $setup=$window.State.Result
        if ($null -eq $setup -or -not $window.State.Attempted -or $window.Prepare.Enabled -or $window.Fields.AdminPassword.Text -ne '' -or $window.Fields.AnalystPassword.Text -ne '') { throw 'GUI preparation failed' }
        if ($window.Status.Text.Contains($adminPassword) -or $window.Status.Text.Contains($analystPassword)) { throw 'Credential disclosure' }
        Write-Output 'SCM_SETUP_GUI_OK native_winforms=true consent=true masked=true cleared=true single_attempt=true'
    } finally {
        $window.Form.Close()
        $window.Form.Dispose()
    }
    if ($setup.Registered -or $setup.Started -or $setup.Private -cne $private) { throw 'Setup scope mismatch' }
    $name=$setup.Name;$pipe=$setup.Pipe
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Setup registered unexpectedly' }
    $bootstrap=Join-Path $private 'bootstrap.json'
    $beforeBootstrap=(Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash
    $denied=$false
    try { Initialize-QryptPathLabStorage @params -AuthorizeSynthetic | Out-Null } catch { if ($_.Exception.Message -eq 'Existing private storage refused') { $denied=$true } else { throw } }
    if (-not $denied -or (Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash -cne $beforeBootstrap) { throw 'Existing bootstrap changed' }
    [IO.File]::WriteAllText($clientCredential,(@{analyst_password=$analystPassword}|ConvertTo-Json -Compress))
    $adminPassword=$null;$analystPassword=$null;$params=$null;$same=$null
    Write-Output 'SCM_SETUP_OK consent_required=true equal_refused=true duplicate_refused=true acl_readback=true no_service_created=true'
    # Only nonsecret identifiers in command line. PSCredential passed directly to SCM provisioning.
    $plan=Get-QryptPathLabPlan -Root $base -Name $name -Pipe $pipe -OwnerSid $accounts.service.sid -ClientSid $accounts.client.sid
    python -m qryptpath.msp_windows_lab_service_right grant $accounts.service.sid
    if ($LASTEXITCODE -ne 0) { throw 'Dedicated account service logon right refused' }
    $rightGranted=$true
    $serviceWindow=New-QryptPathLabServiceWindow -Plan $plan
    $serviceWindow.Form.Show()
    [Windows.Forms.Application]::DoEvents()
    if ($serviceWindow.State.Current -ne 'NotRegistered' -or $serviceWindow.Buttons.Register.Enabled) { throw 'Initial service GUI state refused' }
    $serviceWindow.Password.Text=$accounts.service.credential.GetNetworkCredential().Password
    Invoke-ServiceAction Register Stopped
    $registered=$true
    if ($serviceWindow.Password.Text -ne '' -or $serviceWindow.Buttons.Start.Enabled) { throw 'Credential or consent not cleared' }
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
    Invoke-ServiceAction Start Running
    Wait-State Running
    $serviceWindow.Consent.Checked=$true
    if ($serviceWindow.Buttons.Remove.Enabled -or -not $serviceWindow.Buttons.Stop.Enabled) { throw 'Running removal guard missing' }
    $serviceWindow.Consent.Checked=$false
    if (Test-Path -LiteralPath $bootstrap) { throw 'Bootstrap not consumed' }
    Write-Output 'SCM_RPC_BOOTSTRAP_CONSUMED'
    Invoke-Role outsider outsider
    Invoke-Role client client
    Assert-StoppedReport 18 4
    Invoke-ServiceAction Start Running
    Wait-State Running
    Invoke-Role restart client
    Invoke-Role desktop client
    Assert-StoppedReport 58 7 4
    $before=@{}
    foreach ($file in @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')) { $before[$file]=(Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash }
    Invoke-ServiceAction Remove NotRegistered
    $registered=$false
    Write-Output 'SCM_SERVICE_GUI_OK register=true start=true stop=true restart=true remove=true consent_per_action=true running_remove_refused=true'
    foreach ($file in $before.Keys) { if ((Get-FileHash -LiteralPath (Join-Path $private $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Uninstall modified private data' } }
    Write-Output 'SCM_UNINSTALL_PRESERVED_DATA files=6'
} finally {
    if ($null -ne $serviceWindow) { $serviceWindow.Form.Close();$serviceWindow.Form.Dispose() }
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
Write-Output 'SCM_RPC_ACCEPTED cycles=2 operations=29 audit_events=58 denied=7 unresolved=0 removed=true'
