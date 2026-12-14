param(
  [Parameter(Mandatory)][string]$SetupA,
  [Parameter(Mandatory)][string]$SetupB,
  [Parameter(Mandatory)][string]$SeedDataScript,
  [Parameter(Mandatory)][string]$VerifyDataScript
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or !$env:RUNNER_TEMP) { throw 'Disposable hosted Windows runner required' }
$target = Join-Path $env:LOCALAPPDATA 'Programs\QryptPath-Consolidation08-Review'
$data = Join-Path $env:LOCALAPPDATA 'QryptPath-Desktop-Review05'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'QryptPath Desktop (C08 review).lnk'
foreach ($path in @($target,$data,$link)) {
  if (Test-Path -LiteralPath $path) { throw 'Runner is not clean' }
}
$shell = New-Object -ComObject WScript.Shell
function Read-Active {
  if (!(Test-Path -LiteralPath $link)) { throw 'Missing Desktop shortcut' }
  $exe = $shell.CreateShortcut($link).TargetPath
  if (!$exe.StartsWith("$target\versions\",[StringComparison]::OrdinalIgnoreCase) -or
      !$exe.EndsWith('\runtime\pythonw.exe',[StringComparison]::OrdinalIgnoreCase) -or
      !(Test-Path -LiteralPath $exe)) { throw 'Shortcut did not resolve to expected slot' }
  return $exe
}
function Snapshot($folder) {
  if (!(Test-Path -LiteralPath $folder)) { throw 'Missing snapshot directory' }
  @(Get-ChildItem -LiteralPath $folder -Recurse -File | Sort-Object FullName | ForEach-Object {
    $_.FullName + ':' + (Get-FileHash -LiteralPath $_.FullName).Hash
  })
}
function Invoke-Setup($path,$label,$stage='',$expectRefusal='') {
  $full = (Resolve-Path -LiteralPath $path).Path
  $log = Join-Path $env:RUNNER_TEMP "c08-$label.log"
  $args = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',("/LOG=`"$log`""))
  if ($stage) { $args += "/C08HOLD=$stage" }
  $p = Start-Process -FilePath $full -ArgumentList $args -WindowStyle Hidden -PassThru
  if (!$stage) {
    if (!$p.WaitForExit(120000)) { & taskkill /PID $p.Id /T /F; throw "Setup timeout: $label" }
    if ($expectRefusal) {
      if ($p.ExitCode -eq 0 -or !(Select-String -LiteralPath $log -Pattern $expectRefusal -SimpleMatch -Quiet)) { throw "Expected ownership refusal missing: $label" }
      return
    }
    if ($p.ExitCode -ne 0) {
      if (Test-Path -LiteralPath $log) {
        Get-Content -LiteralPath $log -Tail 30 | ForEach-Object {
          $_.Replace($env:LOCALAPPDATA,'<LAB-LOCALAPPDATA>').Replace($env:RUNNER_TEMP,'<RUNNER-TEMP>')
        } | Write-Host
      } else { Write-Host "No Inno log recorded for $label" }
      throw "Setup returned $($p.ExitCode): $label"
    }
    return
  }
  $deadline = [DateTime]::UtcNow.AddSeconds(100)
  while ([DateTime]::UtcNow -lt $deadline) {
    if ($p.HasExited) { throw "Setup exited before barrier: $label ($($p.ExitCode))" }
    # Inno logs are Unicode UTF-8 with a BOM; use shared-read APIs via Get-Content.
    if ((Test-Path -LiteralPath $log) -and
        ((Get-Content -LiteralPath $log -Tail 50 -ErrorAction SilentlyContinue) -match [regex]::Escape("C08 fixture barrier: $stage"))) {
      & taskkill /PID $p.Id /T /F
      if ($LASTEXITCODE -ne 0 -or !$p.WaitForExit(10000)) { throw "Cannot interrupt installer: $label" }
      return
    }
    Start-Sleep -Milliseconds 100
  }
  & taskkill /PID $p.Id /T /F
  throw "Missing fixture barrier: $label"
}
function Desktop-Data($script) {
  $py = Join-Path (Split-Path (Read-Active)) 'python.exe'
  Push-Location -LiteralPath $env:RUNNER_TEMP
  try {
    & $py -IB $script
    if ($LASTEXITCODE -ne 0) { throw 'Native Desktop data fixture failed' }
  } finally { Pop-Location }
}
function Assert-Preserved($folder,$reference) {
  if (Compare-Object $reference (Snapshot $folder)) { throw 'Unexpected file changes after setup/repair/rollback' }
}
$seedPath=(Resolve-Path -LiteralPath $SeedDataScript).Path
$checkPath=(Resolve-Path -LiteralPath $VerifyDataScript).Path
Invoke-Setup $SetupA 'interrupt-intent' 'intent-durable'
if ((Test-Path -LiteralPath $link) -or (Test-Path -LiteralPath $data)) { throw 'Durable intent interruption caused publication or created workspace' }
$journal = Join-Path $target 'owned-slots'
$initialIntent = @(Get-ChildItem -LiteralPath $journal -File -Filter '*.intent')
if ($initialIntent.Count -ne 1) { throw 'Expected one durable initial intent' }
Invoke-Setup $SetupA 'interrupt-fresh' 'after-first-copy'
if (Test-Path -LiteralPath $initialIntent[0].FullName) { throw 'Journal-only crash was not reconciled' }
if ((Test-Path -LiteralPath $link) -or (Test-Path -LiteralPath $data)) { throw 'Interrupted fresh install published the application or created user data' }
$bound = @(Get-ChildItem -LiteralPath $journal -File -Filter '*.intent')
if ($bound.Count -ne 1) { throw 'Expected one bound intent for substitution fixture' }
$slotPath = Join-Path $target ('versions\' + $bound[0].BaseName)
$moved = $slotPath + '.fixture-hold'
Move-Item -LiteralPath $slotPath -Destination $moved
New-Item -ItemType Directory -Path $slotPath | Out-Null
$replacement = Join-Path $slotPath 'foreign.txt'
[IO.File]::WriteAllText($replacement, 'same name, different NTFS identity')
Invoke-Setup $SetupA 'refuse-substituted-path' '' 'Slot NTFS identity changed'
if (!(Test-Path -LiteralPath $replacement) -or !(Test-Path -LiteralPath $moved) -or !(Test-Path -LiteralPath $bound[0].FullName)) {
  throw 'Substitution test did not preserve path, original directory and journal'
}
# Only revert the two resources created by this test; never let production
# recovery infer who owns a replacement directory.
Remove-Item -LiteralPath $replacement
[IO.Directory]::Delete($slotPath)
Move-Item -LiteralPath $moved -Destination $slotPath
Invoke-Setup $SetupA 'fresh'
$old = Read-Active
$oldSlot = Split-Path (Split-Path $old)
$oldBytes = Snapshot $oldSlot
Desktop-Data $seedPath
$dataBytes = Snapshot $data
if ($dataBytes.Count -lt 2) { throw 'Missing DPAPI/SQLCipher fixture files' }
Invoke-Setup $SetupB 'interrupt-upgrade' 'before-publish'
if ((Read-Active) -ne $old) { throw 'Interrupted upgrade changed active shortcut' }
Assert-Preserved $oldSlot $oldBytes
Assert-Preserved $data $dataBytes
Write-Host "C08_BOUNDARY interrupted upgrade before publication: old slot and data identical"
$pending = @(Get-ChildItem -LiteralPath $journal -File -Filter '*.intent')
if ($pending.Count -ne 1) { throw 'Expected one interrupted upgrade intent' }
Invoke-Setup $SetupB 'commit-upgrade'
if (Test-Path -LiteralPath $pending[0].FullName) { throw 'Interrupted upgrade intent was not removed' }
$new = Read-Active
if ($new -eq $old) { throw 'Upgrade did not publish a new slot' }
$newSlot = Split-Path (Split-Path $new)
$newBytes = Snapshot $newSlot
Assert-Preserved $data $dataBytes
Invoke-Setup $SetupB 'interrupt-repair' 'before-publish'
if ((Read-Active) -ne $new) { throw 'Interrupted repair changed active shortcut' }
Assert-Preserved $newSlot $newBytes
Assert-Preserved $data $dataBytes
Write-Host "C08_BOUNDARY interrupted repair before publication: prior slot and data identical"
Invoke-Setup $SetupB 'interrupt-after-publication' 'after-publish'
if ((Read-Active) -eq $new) { throw 'New shortcut not observed after publication barrier' }
Assert-Preserved $newSlot $newBytes
Assert-Preserved $data $dataBytes
Desktop-Data $checkPath
Write-Host "C08_BOUNDARY interrupted after publication: complete published slot, workspace reopened"
Invoke-Setup $SetupA 'authorized-rollback-fixture'
if ((Read-Active) -eq $old -or (Read-Active) -eq $new) { throw 'Rollback reused an old slot unexpectedly' }
Assert-Preserved $data $dataBytes
Desktop-Data $checkPath
Write-Host "C08_BOUNDARY controlled rollback: workspace reopened"
# Use the product's current official uninstall registration, never guess
# unins000.exe after interrupted installation transactions.
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\QryptPath.Desktop.Consolidation08.Review_is1'
$registered=(Get-ItemProperty -LiteralPath $key -Name UninstallString).UninstallString
if ($registered -match '^"([^"]+\.exe)"$') { $name=$Matches[1] }
elseif ($registered -match '^[A-Za-z]:\\[^"\s]+\.exe$') { $name=$registered }
else { throw 'Unexpected uninstall registration command' }
$uninstaller=(Resolve-Path -LiteralPath $name).Path
if ([IO.Path]::GetDirectoryName($uninstaller) -ne $target -or
    [IO.Path]::GetFileName($uninstaller) -notmatch '^unins[0-9]{3}\.exe$' -or
    ((Get-Item -LiteralPath $uninstaller).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Uninstall registration does not name a reviewed local program file'
}
Write-Host ("C08 registered uninstall entry: " + [IO.Path]::GetFileName($uninstaller))
$foreign = Join-Path $target 'versions\not-owned'
New-Item -ItemType Directory -Path $foreign | Out-Null
$foreignFile = Join-Path $foreign 'foreign.txt'
[IO.File]::WriteAllText($foreignFile, 'unrelated sentinel')
$foreignHash = (Get-FileHash -LiteralPath $foreignFile).Hash
Invoke-Setup $uninstaller 'uninstall'
if (!(Test-Path -LiteralPath $foreignFile) -or (Get-FileHash -LiteralPath $foreignFile).Hash -ne $foreignHash) { throw 'Uninstall modified foreign content' }
Write-Host 'C08 registered uninstaller exited normally' 
if (Test-Path -LiteralPath $link) { throw 'Uninstaller retained the active shortcut' }
Assert-Preserved $data $dataBytes
$orphans = @(Get-ChildItem -LiteralPath (Join-Path $target 'versions') -Directory -ErrorAction SilentlyContinue | Where-Object Name -like 'qp8-*')
foreach ($orphan in $orphans) { "Uninstall residual owned slot: $($orphan.Name)" }
if ($orphans.Count -or (Test-Path -LiteralPath $journal)) { throw 'Owned residues remain after uninstall' }
'PASS: native interrupted boundaries recovered, zero owned slot residues, independent sentinel/data preservation'
