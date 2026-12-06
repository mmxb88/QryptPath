# Hosted Windows SCM process interruption and authenticated recovery. Never start the placeholder.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
Import-Module "$PSScriptRoot/../packaging/windows/QryptPath-LabService.psm1" -Force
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
    $credentialPath=Join-Path $root 'registration-credential.xml'
    $credential | Export-Clixml -LiteralPath $credentialPath
    $priorKey=$null
    foreach ($slot in @('before','after','undo')) {
        New-Item -ItemType Directory -Path "$root/journal-$slot" | Out-Null
        $crash=if ($slot -eq 'before') {'before'} else {'after'}
        python packaging/windows/v8_registration_recovery.py install $root $slot $name $pipe $accounts.service.sid $accounts.client.sid $crash
        if ($LASTEXITCODE -ne 71) { throw 'Expected abrupt installer exit 71' }
        $expected=if ($slot -eq 'before') {'NotRegistered'} else {'Stopped'}
        if ((Get-QryptPathLabStatus -Plan $plan) -ne $expected) { throw 'Native interrupted state mismatch' }
        if (-not (Test-Path -LiteralPath "$root/journal-$slot/intent.json") -or -not (Test-Path -LiteralPath "$root/journal-$slot/journal.key")) { throw 'Journal or key missing' }
        $keyPath=Join-Path "$root/journal-$slot" 'journal.key'
        $keyBytes=[IO.File]::ReadAllBytes($keyPath)
        $prefix=[Text.Encoding]::ASCII.GetBytes("QPK-DPAPI-1"+[char]0)
        if ($keyBytes.Length -le 32 -or [Convert]::ToBase64String($keyBytes[0..($prefix.Length-1)]) -cne [Convert]::ToBase64String($prefix)) { throw 'DPAPI envelope missing' }
        $keyHash=(Get-FileHash -LiteralPath $keyPath -Algorithm SHA256).Hash
        Write-Output "NATIVE_REGISTRATION_CRASH slot=$slot state=$expected exit=71 dpapi=true"
        if ($null -ne $priorKey) {
            try {
                [IO.File]::WriteAllBytes($keyPath,$priorKey)
                # A controlled wrong-context attempt must fail without touching SCM.
                $result=python packaging/windows/v8_registration_recovery.py recover $root $slot $name $pipe $accounts.service.sid $accounts.client.sid none 2>$null
                if ($LASTEXITCODE -eq 0 -or (Get-QryptPathLabStatus -Plan $plan) -ne $expected) { throw 'Substituted DPAPI key not refused' }
                Assert-Private
                Write-Output "DPAPI_REGISTRATION_KEY_SUBSTITUTION_REFUSED slot=$slot state=$expected"
            } finally {
                [IO.File]::WriteAllBytes($keyPath,$keyBytes)
            }
        }
        $priorKey=$keyBytes
        if ($slot -eq 'undo') {
            Remove-Item -LiteralPath $credentialPath -Force
            python packaging/windows/v8_registration_recovery.py recover $root $slot $name $pipe $accounts.service.sid $accounts.client.sid undo
            if ($LASTEXITCODE -ne 71 -or (Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Interrupted rollback not observed' }
            Write-Output 'NATIVE_REGISTRATION_UNDO_CRASH state=NotRegistered exit=71'
        }
        foreach ($attempt in 1..2) {
            $result=python packaging/windows/v8_registration_recovery.py recover $root $slot $name $pipe $accounts.service.sid $accounts.client.sid none
            if ($LASTEXITCODE -ne 0 -or $result -cne 'RECOVERY=rolled-back' -or (Get-QryptPathLabStatus -Plan $plan) -ne 'NotRegistered') { throw 'Native recovery failed' }
            Assert-Private
        }
        if ((Get-FileHash -LiteralPath $keyPath -Algorithm SHA256).Hash -cne $keyHash) { throw 'Protected key changed during recovery' }
        Write-Output "NATIVE_REGISTRATION_RECOVERED slot=$slot repeated=true private_preserved=6 dpapi_key_unchanged=true"
    }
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
Write-Output 'DPAPI_REGISTRATION_JOURNAL_ACCEPTED install_interruptions=3 rollback_interruptions=1 recoveries=6 substituted_keys_refused=2 private_preserved=6 service_started=false cleanup=true'
