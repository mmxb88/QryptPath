# Hosted Windows SCM test: register, inspect, compensate. Never start the placeholder.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
Import-Module "$PSScriptRoot/../packaging/windows/QryptPath-LabService.psm1" -Force
Import-Module "$PSScriptRoot/../packaging/windows/QryptPath-LabRegistrationTransaction.psm1" -Force
$prefix='qp'+[Guid]::NewGuid().ToString('N').Substring(0,10)
$root=Join-Path $env:SystemDrive $prefix
$name='QryptPath-Lab-'+[Guid]::NewGuid().ToString('N').Substring(0,16)
$created=@()
$rootCreated=$false
$plan=$null
$granted=$false
function Assert-Private {
    foreach ($file in $before.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path "$root/private" $file) -Algorithm SHA256).Hash -cne $before[$file]) { throw 'Private file changed' }
    }
}
try {
    if (Test-Path -LiteralPath $root) { throw 'Existing root refused' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $rootCreated=$true
    $runner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $root /inheritance:r /grant:r "*$($runner):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Root ACL refused' }
    $accounts=@{}
    foreach ($role in @('service','client')) {
        $accountName=$prefix+$role.Substring(0,1)
        $pw=ConvertTo-SecureString ('Qp!9'+[Guid]::NewGuid().ToString('N')+'aZ') -AsPlainText -Force
        $u=New-LocalUser -Name $accountName -Password $pw -Description 'Disposable QryptPath registration rollback test'
        $created+=$accountName
        $accounts[$role]=@{sid=$u.SID.Value;credential=[PSCredential]::new("$env:COMPUTERNAME\$accountName",$pw)}
    }
    New-Item -ItemType Directory -Path "$root/server","$root/private" | Out-Null
    [IO.File]::WriteAllText("$root/private/SYNTHETIC-ONLY",'QryptPath disposable lab v2')
    # Inert placeholder only: deliberately not executable; no start is ever requested.
    [IO.File]::WriteAllText("$root/server/QryptPath-MSP-Server.exe",'registration-only inert fixture')
    $before=@{}
    foreach ($file in @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')) {
        [IO.File]::WriteAllBytes("$root/private/$file",[Security.Cryptography.RandomNumberGenerator]::GetBytes(64))
        $before[$file]=(Get-FileHash -LiteralPath "$root/private/$file" -Algorithm SHA256).Hash
    }
    $pipe='QryptPath-MSP-'+[Guid]::NewGuid().ToString('N')
    $plan=Get-QryptPathLabPlan -Root $root -Name $name -Pipe $pipe -OwnerSid $accounts.service.sid -ClientSid $accounts.client.sid
    python -m qryptpath.msp_windows_lab_service_right grant $accounts.service.sid
    if ($LASTEXITCODE -ne 0) { throw 'Grant failed' }
    $granted=$true
    $credential=$accounts.service.credential
    $r=Invoke-QryptPathRegistrationTransaction -Plan $plan -Credential $accounts.client.credential -PostRegistrationCheck { throw 'Must not reach callback' } -AuthorizeSynthetic
    if ($r -ne 'rolled-back' -or (Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Before-mutation compensation failed' }
    Assert-Private
    Write-Output 'REGISTRATION_BEFORE_FAILURE_OK'
    $observed=@{stopped=$false}
    $r=Invoke-QryptPathRegistrationTransaction -Plan $plan -Credential $credential -PostRegistrationCheck {
        if ((Get-QryptPathLabStatus -Plan $plan) -ne 'Stopped') { throw 'Native service missing' }
        $observed.stopped=$true
        Write-Host 'REGISTRATION_NATIVE_STOPPED_OBSERVED'
        throw 'Injected after-registration failure'
    } -AuthorizeSynthetic
    $stateAfter=Get-QryptPathLabStatus -Plan $plan
    Write-Output "REGISTRATION_AFTER_READBACK observed=$($observed.stopped) scalar=$($r -is [string]) state=$stateAfter"
    if (-not $observed.stopped -or $r -isnot [string] -or $r -cne 'rolled-back' -or $stateAfter -ne 'NotRegistered') { throw 'After-mutation compensation failed' }
    Assert-Private
    Write-Output 'REGISTRATION_AFTER_FAILURE_OK'
    $r=Invoke-QryptPathRegistrationTransaction -Plan $plan -Credential $credential -PostRegistrationCheck { $true } -AuthorizeSynthetic
    if ($r -ne 'registered-synthetic' -or (Get-QryptPathLabStatus -Plan $plan) -ne 'Stopped') { throw 'Success path failed' }
    $refused=$false
    try { Invoke-QryptPathRegistrationTransaction -Plan $plan -Credential $credential -PostRegistrationCheck { $true } -AuthorizeSynthetic }
    catch { if ($_.Exception.Message -eq 'Existing service refused') { $refused=$true } else { throw } }
    if (-not $refused -or (Get-QryptPathLabStatus -Plan $plan) -ne 'Stopped') { throw 'Existing service changed' }
    $wrong=Get-QryptPathLabPlan -Root $root -Name $name -Pipe ('QryptPath-MSP-'+[Guid]::NewGuid().ToString('N')) -OwnerSid $accounts.service.sid -ClientSid $accounts.client.sid
    $refused=$false
    try { Invoke-QryptPathRegistrationTransaction -Plan $wrong -Credential $credential -PostRegistrationCheck { $true } -AuthorizeSynthetic }
    catch { if ($_.Exception.Message -eq 'Registered service does not match exact lab plan') { $refused=$true } else { throw } }
    if (-not $refused -or (Get-QryptPathLabStatus -Plan $plan) -ne 'Stopped') { throw 'Ambiguous service changed' }
    Assert-Private
    Write-Output 'REGISTRATION_EXISTING_AND_AMBIGUOUS_REFUSED'
    Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    Assert-Private
    if ((Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Service still present' }
} finally {
    if ($null -ne $plan -and (Get-QryptPathLabStatus -Plan $plan) -eq 'Stopped') {
        Unregister-QryptPathLab -Plan $plan -AuthorizeSynthetic
    }
    if ($null -ne $plan -and (Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Unsafe cleanup state; preserve lab' }
    if ($granted) {
        python -m qryptpath.msp_windows_lab_service_right revoke $accounts.service.sid
        if ($LASTEXITCODE -ne 0) { throw 'Revoke failed' }
    }
    foreach ($n in $created) { Remove-LocalUser -Name $n }
    if ($rootCreated) { Remove-Item -LiteralPath $root -Recurse -Force }
}
if (Test-Path -LiteralPath $root) { throw 'Root cleanup failed' }
foreach ($n in $created) { if (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) { throw 'Account cleanup failed' } }
Write-Output 'REGISTRATION_ROLLBACK_ACCEPTED before=1 after=1 success=1 existing_refused=1 ambiguous_refused=1 private_preserved=6 service_started=false cleanup=true'
