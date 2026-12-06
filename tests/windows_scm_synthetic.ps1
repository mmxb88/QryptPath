# Disposable hosted runner only. Synthetic SCM lifecycle, no customer data.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$name = 'QryptPath-Lab-' + [Guid]::NewGuid().ToString('N').Substring(0,16)
$base = Join-Path $env:SystemDrive $name
$created = $false
function Wait-State([string]$Expected) {
    $s = Get-Service -Name $name
    $s.WaitForStatus(([System.ServiceProcess.ServiceControllerStatus]$Expected),[TimeSpan]::FromSeconds(25))
    $s.Refresh()
    if ($s.Status.ToString() -ne $Expected) { throw 'SCM status mismatch' }
}
try {
    New-Item -ItemType Directory -Path $base | Out-Null
    $python = (Get-Command python.exe).Source
    Copy-Item -LiteralPath (Split-Path $python) -Destination "$base/python" -Recurse
    Copy-Item -LiteralPath qryptpath -Destination "$base/qryptpath" -Recurse
    Copy-Item -LiteralPath tests/windows_scm_synthetic.py -Destination "$base/windows_scm_synthetic.py"
    $owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $base /inheritance:r /grant:r ("*"+$owner+":(OI)(CI)F") '*S-1-5-18:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab ACL refused' }
    $binary = '"' + "$base\python\python.exe" + '" -I -B "' + "$base\windows_scm_synthetic.py" + '" ' + $name
    & sc.exe create $name binPath= $binary start= demand obj= 'NT AUTHORITY\LocalService'
    if ($LASTEXITCODE -ne 0) { throw 'SCM registration refused' }
    $created = $true
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($service.StartMode -ne 'Manual' -or $service.StartName -ne 'NT AUTHORITY\LocalService') { throw 'Unexpected service identity or start mode' }
    foreach ($cycle in 1..2) {
        Start-Service -Name $name
        Wait-State Running
        Stop-Service -Name $name
        Wait-State Stopped
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.ExitCode -ne 0 -or $service.ServiceSpecificExitCode -ne 0) { throw 'Service reported failure' }
        Write-Output "SCM_CYCLE_OK cycle=$cycle"
    }
} finally {
    if ($created) {
        $s = Get-Service -Name $name
        if ($s.Status -ne 'Stopped') { Stop-Service -Name $name; Wait-State Stopped }
        & sc.exe delete $name
        if ($LASTEXITCODE -ne 0) { throw 'Disposable service removal refused' }
        $limit = [DateTime]::UtcNow.AddSeconds(10)
        while (Get-CimInstance Win32_Service -Filter "Name='$name'") {
            if ([DateTime]::UtcNow -ge $limit) { throw 'Service removal not confirmed' }
            Start-Sleep -Milliseconds 200
        }
    }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
Write-Output 'SCM_LAB_OK cycles=2 manual_start=true local_service=true removed=true'
