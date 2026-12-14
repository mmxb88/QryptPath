param(
 [Parameter(Mandatory)][string]$SetupV1,
 [Parameter(Mandatory)][string]$SetupV2,
 [Parameter(Mandatory)][string]$VersionV1,
 [Parameter(Mandatory)][string]$VersionV2
)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') {
 throw 'Disposable hosted Windows runner required'
}
if ($VersionV1 -notmatch '^\d+\.\d+\.\d+$' -or $VersionV2 -notmatch '^\d+\.\d+\.\d+$' -or [version]$VersionV2 -le [version]$VersionV1) {throw 'Expected two ordered build versions.'}
$target=Join-Path $env:LOCALAPPDATA 'Programs\QryptPath-Consolidation06-Review'
$data=Join-Path $env:LOCALAPPDATA 'QryptPath-Desktop-Review05'
$link=Join-Path ([Environment]::GetFolderPath('Programs')) 'QryptPath Desktop (review).lnk'
if ((Test-Path -LiteralPath $target) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $link)) {throw 'Runner is not clean.'}
function Invoke-Setup([string]$Path,[string]$Label) {
 $full=(Resolve-Path -LiteralPath $Path).Path
 $log=Join-Path $env:RUNNER_TEMP ("c06-$Label.log")
 $p=Start-Process -FilePath $full -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',("/LOG=`"$log`"")) -WindowStyle Hidden -Wait -PassThru
 if ($p.ExitCode -ne 0) {throw "$Label failed with exit $($p.ExitCode)"}
}
function Assert-Link([string]$Version) {
 $shell=New-Object -ComObject WScript.Shell
 $item=$shell.CreateShortcut($link)
 $exe=Join-Path $target "versions\$Version\runtime\pythonw.exe"
 if (!(Test-Path -LiteralPath $link) -or $item.TargetPath -ne $exe -or $item.Arguments -ne '-B -I -m qryptpath.main' -or !(Test-Path -LiteralPath $exe)) {throw 'Unexpected shortcut target or launch command'}
}
function Snapshot([string]$Folder) {
 @(Get-ChildItem -LiteralPath $Folder -File -Recurse | Sort-Object FullName | ForEach-Object { $_.FullName + ':' + (Get-FileHash -LiteralPath $_.FullName).Hash })
}
Invoke-Setup $SetupV1 'fresh'
Assert-Link $VersionV1
$py=Join-Path $target "versions\$VersionV1\runtime\python.exe"
# No checkout path, no authentication service, and no real account.
Push-Location -LiteralPath $env:RUNNER_TEMP
try {
 @'
from pathlib import Path
import os, runpy
runpy.run_path(str(Path(os.environ["RUNNER_TEMP"])/"qualify-c06.py"))["normalize_disposable_owner"]()
from qryptpath.main import LocalProfiles, _local_root
p=LocalProfiles(_local_root())
ctx, index, reports = p.open("installer-fixture", initialize=True)
with ctx:
    assert index.verify_integrity()
print("Created real DPAPI/SQLCipher test workspace")
'@ | & $py -IB -
 if ($LASTEXITCODE -ne 0) {throw 'Creation of disposable test profile failed'}
} finally { Pop-Location }
$before=Snapshot $data
if ($before.Count -lt 2) {throw 'No native workspace data to preserve'}
Invoke-Setup $SetupV2 'upgrade'
Assert-Link $VersionV2
if (Compare-Object $before (Snapshot $data)) {throw 'Upgrade changed workspace bytes'}
$installed=Join-Path $target "versions\$VersionV2\runtime\python.exe"
Push-Location -LiteralPath $env:RUNNER_TEMP
try {
  & $installed -IB "$env:RUNNER_TEMP/qualify-c06.py"
  if ($LASTEXITCODE -ne 0) {throw 'Installed integrated Desktop qualification failed'}
} finally { Pop-Location }
$probe=Join-Path $target "versions\$VersionV2\qryptpath\main.py"
$hash=(Get-FileHash -LiteralPath $probe).Hash
# Simulate one known damaged app file, never a user file.
[IO.File]::WriteAllText($probe,'damaged test copy')
Invoke-Setup $SetupV2 'repair'
Assert-Link $VersionV2
if ((Get-FileHash -LiteralPath $probe).Hash -ne $hash) {throw 'Repair did not restore exact bytes'}
if (Compare-Object $before (Snapshot $data)) {throw 'Repair changed workspace bytes'}
$uninstaller=Join-Path $target 'unins000.exe'
Invoke-Setup $uninstaller 'uninstall'
if (Test-Path -LiteralPath $link) {throw 'Uninstall left shortcut'}
if (Test-Path -LiteralPath $probe) {throw 'Uninstall left tested application payload'}
if (Compare-Object $before (Snapshot $data)) {throw 'Uninstall changed workspace bytes'}
'Setup passed: fresh install, shortcut, DPAPI creation, upgrade, repair, uninstall, preserved user bytes.'
