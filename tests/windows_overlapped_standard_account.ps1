# Disposable hosted Windows runner only. Never run on an operator workstation.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$prefix = 'qp' + ([Guid]::NewGuid().ToString('N').Substring(0,10))
$name = $prefix + 'svc'
$base = Join-Path $env:SystemDrive $prefix
$created = $false
try {
    $password = 'Qp!9' + [Guid]::NewGuid().ToString('N') + 'aZ'
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    $password = $null
    $user = New-LocalUser -Name $name -Password $secure -Description 'Disposable QryptPath named-pipe test account'
    $created = $true
    $sid = $user.SID.Value
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object { $_.SID.Value -eq $sid })) {
        Add-LocalGroupMember -Group $users.Name -Member $user
    }
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -eq $sid }) { throw 'Disposable account unexpectedly administrative' }
    New-Item -ItemType Directory -Path $base | Out-Null
    $python = (Get-Command python.exe).Source
    $pythonHome = Split-Path $python
    # Use a private copy of the interpreter and source, not the runner's profile.
    Copy-Item -LiteralPath $pythonHome -Destination "$base/python" -Recurse
    Copy-Item -LiteralPath qryptpath -Destination "$base/qryptpath" -Recurse
    Copy-Item -LiteralPath tests/msp_windows_overlapped_lab.py -Destination "$base/msp_windows_overlapped_lab.py"
    & icacls $base /grant ("*"+$sid+":(OI)(CI)RX") /T /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Test source ACL refused' }
    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name",$secure)
    $stdout = Join-Path $base 'stdout.txt'
    $stderr = Join-Path $base 'stderr.txt'
    $p = Start-Process -FilePath "$base/python/python.exe" -ArgumentList '-B','-m','unittest','-v','msp_windows_overlapped_lab' -WorkingDirectory $base -Credential $credential -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    if (-not $p.WaitForExit(90000)) { $p.Kill(); throw 'Standard account test timed out' }
    $p.Refresh()
    Get-Content $stdout
    Get-Content $stderr
    if ($p.ExitCode -ne 0) { throw "Standard-account tests failed: $($p.ExitCode)" }
    $evidence = Get-Content $stderr -Raw
    if ($evidence -notmatch 'Ran 10 tests' -or $evidence -notmatch '(?m)^OK\s*$' -or $evidence -match 'skipped') { throw 'Test count or result mismatch' }
    Write-Output 'OVERLAPPED_STANDARD_ACCOUNT_TESTS_OK 10'
} finally {
    if ($created) { Remove-LocalUser -Name $name }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
