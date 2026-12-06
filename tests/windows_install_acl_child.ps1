# Child of a disposable hosted-runner ACL laboratory. No production data.
param(
    [Parameter(Mandatory)][ValidateSet('owner','client','outsider')][string]$Role,
    [Parameter(Mandatory)][string]$ExpectedSid,
    [Parameter(Mandatory)][string]$Root
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Root -cnotmatch '\A[A-Z]:\\qpacl[0-9a-f]{16}\z') { throw 'Invalid synthetic root' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $ExpectedSid) { throw 'Token SID mismatch' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Admin token refused' }
$names = @('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key','workspace.db-wal','workspace.db-shm')
function Assert-Denied([scriptblock]$Action) {
    try { & $Action }
    catch {
        $e=$_.Exception
        while ($null -ne $e.InnerException) { $e=$e.InnerException }
        if ($e -is [UnauthorizedAccessException] -and ($e.HResult -band 0xffff) -eq 5) { return }
        throw
    }
    throw 'Unexpected access granted'
}
if ($Role -eq 'owner') {
    foreach ($name in $names) {
        $p=Join-Path "$Root\private" $name
        if ([IO.File]::ReadAllBytes($p).Length -ne 64) { throw 'Synthetic data size mismatch' }
        $f=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { if (-not $f.CanWrite) { throw 'Owner write unavailable' } } finally { $f.Dispose() }
    }
    $probe=Join-Path "$Root\private" 'owner-probe'
    $f=[IO.File]::Open($probe,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.WriteByte(42); $f.Flush($true) } finally { $f.Dispose() }
    [IO.File]::Delete($probe)
    Assert-Denied { [void][IO.File]::ReadAllBytes("$Root\client-private\credential.bin") }
    Write-Output 'ACL_OWNER_OK read=8 write_open=8 create_delete=1 credential_denied=1'
} else {
    foreach ($name in $names) {
        $p=Join-Path "$Root\private" $name
        Assert-Denied { [void][IO.File]::ReadAllBytes($p) }
        Assert-Denied {
            $f=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $f.Dispose()
        }
        Assert-Denied { [IO.File]::Delete($p) }
    }
    Assert-Denied {
        $f=[IO.File]::Open("$Root\private\unauthorized-probe",[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $f.Dispose()
    }
    if ($Role -eq 'client') {
        if ([IO.File]::ReadAllBytes("$Root\client-private\credential.bin").Length -ne 64) { throw 'Client read control failed' }
        Assert-Denied {
            $f=[IO.File]::Open("$Root\client-private\credential.bin",[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $f.Dispose()
        }
        Assert-Denied { [IO.File]::Delete("$Root\client-private\credential.bin") }
        Write-Output 'ACL_CLIENT_OK private_denied=25 credential_read=1 credential_denied=2'
    } else {
        Assert-Denied { [void][IO.File]::ReadAllBytes("$Root\client-private\credential.bin") }
        Write-Output 'ACL_OUTSIDER_OK private_denied=25 credential_denied=1'
    }
}
