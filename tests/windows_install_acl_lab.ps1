# Disposable GitHub-hosted runner only; no existing installation or customer data.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$prefix='qa'+[Guid]::NewGuid().ToString('N').Substring(0,10)
$base=Join-Path $env:SystemDrive ('qpacl'+[Guid]::NewGuid().ToString('N').Substring(0,16))
$accounts=@{}
$created=@()
$rootCreated=$false
function Set-LabAcl([string]$Path,[string[]]$Rules) {
    & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r @Rules /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic ACL setup failed' }
}
function Get-DataHashes {
    $result=@{}
    foreach ($folder in @('private','client-private')) {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $base $folder) -File -Force) {
            $result["$folder/$($file.Name)"]=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        }
    }
    return $result
}
try {
    if (Test-Path -LiteralPath $base) { throw 'Existing root refused' }
    New-Item -ItemType Directory -Path $base | Out-Null
    $rootCreated=$true
    $users=Get-LocalGroup -SID 'S-1-5-32-545'
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    foreach ($role in @('owner','client','outsider')) {
        $name=$prefix+@{owner='a';client='b';outsider='c'}[$role]
        $password=ConvertTo-SecureString ('Qp!9'+[Guid]::NewGuid().ToString('N')+'aZ') -AsPlainText -Force
        $user=New-LocalUser -Name $name -Password $password -Description 'Disposable QryptPath ACL lab'
        $created+=@($name)
        $sid=$user.SID.Value
        if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object { $_.SID.Value -eq $sid })) {
            Add-LocalGroupMember -Group $users.Name -Member $user
        }
        if (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -eq $sid }) { throw 'Admin account refused' }
        $accounts[$role]=@{sid=$sid;credential=[PSCredential]::new("$env:COMPUTERNAME\$name",$password)}
    }
    $runnerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trusted=@("*$($runnerSid):(OI)(CI)F",'*S-1-5-18:(OI)(CI)F')
    $rules=@($trusted)
    foreach ($a in $accounts.Values) { $rules+="*$($a.sid):(OI)(CI)RX" }
    Set-LabAcl $base $rules
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows_install_acl_child.ps1') -Destination "$base\child.ps1"
    foreach ($folder in @('private','client-private','logs')) {
        New-Item -ItemType Directory -Path (Join-Path $base $folder) | Out-Null
    }
    Set-LabAcl "$base\private" ($trusted+@("*$($accounts.owner.sid):(OI)(CI)M"))
    Set-LabAcl "$base\client-private" ($trusted+@("*$($accounts.client.sid):(OI)(CI)RX"))
    Set-LabAcl "$base\logs" $trusted
    foreach ($file in @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key','workspace.db-wal','workspace.db-shm')) {
        [IO.File]::WriteAllBytes("$base\private\$file",[Security.Cryptography.RandomNumberGenerator]::GetBytes(64))
    }
    [IO.File]::WriteAllBytes("$base\client-private\credential.bin",[Security.Cryptography.RandomNumberGenerator]::GetBytes(64))
    $before=Get-DataHashes
    $expected=@{
        owner='ACL_OWNER_OK read=8 write_open=8 create_delete=1 credential_denied=1'
        client='ACL_CLIENT_OK private_denied=25 credential_read=1 credential_denied=2'
        outsider='ACL_OUTSIDER_OK private_denied=25 credential_denied=1'
    }
    foreach ($role in @('owner','client','outsider')) {
        $argsList=@('-NoProfile','-NonInteractive','-File',"$base\child.ps1",$role,$accounts[$role].sid,$base)
        $proc=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argsList -WorkingDirectory $base -Credential $accounts[$role].credential -RedirectStandardOutput "$base\logs\$role.out" -RedirectStandardError "$base\logs\$role.err" -PassThru
        try {
            if (-not $proc.WaitForExit(60000)) { $proc.Kill(); $proc.WaitForExit(); throw 'ACL child timeout' }
            $proc.Refresh()
            $out=Get-Content -LiteralPath "$base\logs\$role.out" -Raw
            Get-Content -LiteralPath "$base\logs\$role.err"
            if ($proc.ExitCode -ne 0 -or $null -eq $out -or $out.Trim() -cne $expected[$role]) { throw "ACL child proof failed: $role" }
            Write-Output $out.Trim()
        } finally { if (-not $proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }; $proc.Dispose() }
        $after=Get-DataHashes
        if ($after.Count -ne 9 -or $before.Count -ne 9) { throw 'Synthetic inventory count changed' }
        foreach ($key in $before.Keys) { if ($after[$key] -cne $before[$key]) { throw 'Synthetic file changed' } }
    }
} finally {
    foreach ($name in $created) { Remove-LocalUser -Name $name -ErrorAction Stop }
    if ($rootCreated) { Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop }
}
if (Test-Path -LiteralPath $base) { throw 'Lab root cleanup not confirmed' }
foreach ($name in $created) { if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'Account cleanup not confirmed' } }
Write-Output 'ACL_LAB_OK accounts=3 denied=54 data_files_unchanged=9 cleanup=true'
