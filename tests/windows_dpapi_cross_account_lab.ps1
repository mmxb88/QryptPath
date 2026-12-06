# Disposable hosted runner only. Cross-account DPAPI proof with ciphertext readable.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$tag='qp'+[Guid]::NewGuid().ToString('N').Substring(0,10)
$root=Join-Path $env:SystemDrive $tag
$created=$false
$rootCreated=$false
try {
    if (Test-Path -LiteralPath $root) { throw 'Existing root refused' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $rootCreated=$true
    $pw=ConvertTo-SecureString ('Qp!9'+[Guid]::NewGuid().ToString('N')+'aZ') -AsPlainText -Force
    $u=New-LocalUser -Name $tag -Password $pw -Description 'Disposable DPAPI cross-account test'
    $created=$true
    $sid=$u.SID.Value
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}) { throw 'Administrative account refused' }
    $users=Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) { Add-LocalGroupMember -Group $users.Name -Member $u }
    $runner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($runner -eq $sid) { throw 'Distinct SID required' }
    & icacls $root /inheritance:r /grant:r "*$($runner):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' "*$($sid):(OI)(CI)RX" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'ACL refused' }
    $env:QP_DPAPI_FIXTURE=Join-Path $root 'cipher.bin'
    python -c "import os,sys; from pathlib import Path; sys.path.insert(0,'packaging/windows'); import v8_dpapi_key as d; key=os.urandom(32); blob=d.seal(key,b'a'*32); assert d.unseal(blob,b'a'*32)==key; Path(os.environ['QP_DPAPI_FIXTURE']).write_bytes(blob[len(d.PREFIX):])"
    if ($LASTEXITCODE -ne 0) { throw 'Owner DPAPI failed' }
    @'
param([string]$ExpectedSid,[string]$Cipher)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $ExpectedSid) { throw 'Wrong account' }
$entropy=[byte[]]::new(32)
for($i=0;$i -lt 32;$i++) { $entropy[$i]=97 }
$scope=[Security.Cryptography.DataProtectionScope]::CurrentUser
$own=[byte[]]@(1,2,3)
$test=[Security.Cryptography.ProtectedData]::Protect($own,$entropy,$scope)
$read=[Security.Cryptography.ProtectedData]::Unprotect($test,$entropy,$scope)
if ([Convert]::ToBase64String($read) -ne [Convert]::ToBase64String($own)) { throw 'Other account DPAPI unavailable' }
$blob=[IO.File]::ReadAllBytes($Cipher)
if ($blob.Length -lt 32) { throw 'Ciphertext not readable' }
$refused=$false
try { $null=[Security.Cryptography.ProtectedData]::Unprotect($blob,$entropy,$scope) }
catch {
    $e=$_.Exception
    while ($null -ne $e) {
        if ($e -is [Security.Cryptography.CryptographicException]) {$refused=$true;break}
        $e=$e.InnerException
    }
    if (-not $refused) {throw}
}
if (-not $refused) {throw 'Cross-user decryption unexpectedly succeeded'}
Write-Output 'DPAPI_OTHER_USER_REFUSED sid_verified=true ciphertext_read=true own_dpapi=true'
'@ | Set-Content -LiteralPath "$root/worker.ps1" -Encoding UTF8
    $cred=[PSCredential]::new("$env:COMPUTERNAME\$tag",$pw)
    $p=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList @('-NoProfile','-NonInteractive','-File',"$root/worker.ps1",$sid,"$root/cipher.bin") -Credential $cred -LoadUserProfile -WorkingDirectory $root -RedirectStandardOutput "$root/stdout.txt" -RedirectStandardError "$root/stderr.txt" -PassThru
    if (-not $p.WaitForExit(60000)) {$p.Kill();throw 'Cross-account test timed out'}
    $p.Refresh()
    $code=$p.ExitCode
    $p.Dispose()
    $out=Get-Content "$root/stdout.txt" -Raw
    if ($code -ne 0 -or $out -notmatch 'DPAPI_OTHER_USER_REFUSED sid_verified=true ciphertext_read=true own_dpapi=true') { throw "Cross-account proof failed exit=$code" }
    Write-Output $out
} finally {
    Remove-Item Env:QP_DPAPI_FIXTURE -ErrorAction SilentlyContinue
    if ($created) {Remove-LocalUser -Name $tag}
    if ($rootCreated) {Remove-Item -LiteralPath $root -Recurse -Force}
}
if ((Test-Path -LiteralPath $root) -or (Get-LocalUser -Name $tag -ErrorAction SilentlyContinue)) {throw 'Cleanup failed'}
Write-Output 'DPAPI_CROSS_ACCOUNT_ACCEPTED cleanup=true'
