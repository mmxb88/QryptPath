param([Parameter(Mandatory)][string]$Setup,[Parameter(Mandatory)][string]$ExpectedSetupSha)
$ErrorActionPreference='Stop'
$Setup=(Resolve-Path -LiteralPath $Setup).Path
if((Get-FileHash -LiteralPath $Setup -Algorithm SHA256).Hash -ine $ExpectedSetupSha){throw 'Expected exact candidate'}
$lab=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'QryptPath-Installer-R7-Lab'
if(Test-Path -LiteralPath $lab){throw 'Fresh R7 lab required'}
$app=Join-Path $lab 'app'
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$history=[ordered]@{}
function RunExe($exe,$argsList,$target){
 $child=Start-Process -FilePath $exe -ArgumentList $argsList -WindowStyle Hidden -PassThru
 try{
   if(!$child.WaitForExit(75000)){
     if(!$child.HasExited){$child.Kill();$child.WaitForExit(3000)|Out-Null}
     throw 'Lab subprocess deadline'
   }
   if($child.ExitCode -ne $target){throw "Unexpected exit $($child.ExitCode) expected $target ($argsList)"}
 } finally {$child.Dispose()}
}
function SchedulerState {
 foreach($name in @('QryptPath Installer R5 - laboratoire','QryptPath UB - qualification locale 30 min','QryptPath Installer R7 - laboratoire')){
  $t=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
  if($t){
   $i=$t|Get-ScheduledTaskInfo
   [pscustomobject]@{Name=$name;State=[string]$t.State;Next=$i.NextRunTime;Last=$i.LastRunTime}
  }
 }
}
function StateBytes {
 foreach($name in @('inventory-r3.sqlite3','secure-key.dpapi')){
  (Get-FileHash -LiteralPath "$lab\app-data\$name" -Algorithm SHA256).Hash
 }
}
$beforeTasks=SchedulerState|ConvertTo-Json -Compress
RunExe $Setup '--lab-install' 0
$gate=Join-Path $lab '.qryptpath-update-r7.lock'
$dashboard=Join-Path $app 'QryptPath Dashboard.exe'
$runner=Join-Path $app 'scheduler\Run-Inventory.ps1'
function RunRunner($expected){
  & $ps -NoProfile -NonInteractive -File $runner
  if($LASTEXITCODE -ne $expected){throw "Runner exit $LASTEXITCODE expected $expected"}
}
$manifest=@(Get-Content -LiteralPath "$app\SHA256SUMS")
if($manifest.Count -ne 273){throw "App file count $($manifest.Count)"}
foreach($line in $manifest){$p=$line.Split('  ',2,[StringSplitOptions]::RemoveEmptyEntries);if($p.Count -ne 2 -or (Get-FileHash -LiteralPath "$app\$($p[1])").Hash -ine $p[0]){throw 'Installed file mismatch'}}
$history['native_setup_install_273_files']=$true
RunExe $Setup '--lab-first-scan' 0
RunExe $dashboard '--lab-gate-probe' 0
$beforeData=@(StateBytes)
$history['native_first_scan_and_dashboard_entry_pass']=$true
$reader=[IO.File]::Open($gate,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try{RunExe $Setup '--lab-repair' 4} finally {$reader.Dispose()}
$history['setup_refuses_running_reader']=$true
$writer=[IO.File]::Open($gate,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{RunExe $dashboard '--lab-gate-probe' 6;RunRunner 6;RunExe $Setup '--lab-repair' 4} finally {$writer.Dispose()}
$history['update_exclusivity_blocks_app_runner_and_second_setup']=$true
foreach($n in 'transition.pending','transition.json','backup.pending'){
 $marker=Join-Path $lab $n
 $m=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$m.WriteByte(42);$m.Flush($true)}finally{$m.Dispose()}
 try{
  RunExe $dashboard '--lab-gate-probe' 6
  RunRunner 6
  RunExe $Setup '--lab-repair' 4
  RunExe $Setup '--lab-first-scan' 4
  if(([IO.File]::ReadAllBytes($marker) -join ',') -ne '42'){throw 'Pending marker changed'}
  if(Compare-Object $beforeData @(StateBytes)){throw 'Inventory byte change'}
  $history["blocks_"+$n]=$true
 }finally{
  if((Resolve-Path -LiteralPath $marker).Path -ne $marker){throw 'Marker path changed'}
  if(([IO.File]::ReadAllBytes($marker) -join ',') -ne '42'){throw 'Marker ownership changed'}
  Remove-Item -LiteralPath $marker
 }
}
RunExe $Setup '--lab-repair' 0
RunExe $dashboard '--lab-gate-probe' 0
if(Compare-Object $beforeData @(StateBytes)){throw 'Repair altered data'}
if(Test-Path -LiteralPath "$lab\transition.pending"){throw 'Repair marker unresolved'}
$history['actual_same_release_repair_preserves_database_and_key']=$true
RunRunner 0
$py=Join-Path $app 'runtime\python.exe'
$v=& $py -I -B -m qryptpath.offline_inventory_portable_r1 | ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or $v.latest_sequence -ne 2 -or $v.unique -ne 91){throw 'Unexpected collection'}
$completed=@(StateBytes)
$history['scheduler_entry_resumes_and_publishes_generation_2']=$true
RunExe $Setup '--lab-uninstall' 0
if((Test-Path -LiteralPath $app) -or (Compare-Object $completed @(StateBytes))){throw 'Unexpected uninstall state'}
$history['native_uninstall_preserves_encrypted_inventory']=$true
$afterTasks=SchedulerState|ConvertTo-Json -Compress
if($beforeTasks -ne $afterTasks){throw 'Unrelated tasks unexpectedly differ'}
$history['preexisting_tasks_unchanged']=$true
[ordered]@{date_utc=[datetime]::UtcNow.ToString('o');native_platform='Windows 10';checks=$history;assertion_count=$history.Count;certificates=$v.unique;latest_sequence=$v.latest_sequence;setup_sha256=$ExpectedSetupSha;interactive_gui=$false;starts_registered_scheduler_task=$false;cross_version_install_update=$false}|ConvertTo-Json -Depth 5 -Compress
