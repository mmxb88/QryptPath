[CmdletBinding()]
param(
 [ValidateSet('Describe','Register','Read','Remove','Status')][string]$Mode='Describe',
 [ValidateSet(30,60,1440)][int]$Minutes=30,
 [switch]$AtLogon,
 [switch]$Lab,
 [switch]$OneTimeLab,
 [switch]$BoundedTwoTriggers
)
$ErrorActionPreference='Stop'
if($BoundedTwoTriggers -and (!$Lab -or $OneTimeLab -or $AtLogon -or $Minutes -notin 30,60,1440)){throw 'Bounded qualification requires 30-, 60- or 1440-minute lab recurrence'}
if($OneTimeLab -and !$Lab){throw 'One-time trigger is laboratory only'}
if(($Mode -eq 'Register' -or $Mode -eq 'Remove') -and !$Lab){throw 'Persistent registration not admitted on this candidate'}
$user=[Security.Principal.WindowsIdentity]::GetCurrent()
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $(if($Lab){'QryptPath-Installer-R5-Export-Lab'}else{'QryptPath-Dashboard-R9'})
$installed=Join-Path $root 'app'
$taskName=if($Lab){'QryptPath Installer R5 - laboratoire'}else{'QryptPath R9 - inventaire'}
$marker=Join-Path $root 'scheduler-owner.json'
$py=Join-Path $installed 'runtime\python.exe'
$runner=Join-Path $installed 'scheduler\Run-Inventory.ps1'
$arg='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "'+$runner+'"'
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$now=(Get-Date).AddMinutes(1)
$principal=New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
$action=New-ScheduledTaskAction -Execute $ps -Argument $arg -WorkingDirectory $installed
$triggers=@()
if($OneTimeLab){$triggers+=New-ScheduledTaskTrigger -Once -At $now}
elseif($Minutes -eq 1440){
 $daily=New-ScheduledTaskTrigger -Daily -At $now
 if($BoundedTwoTriggers){$daily.EndBoundary=$now.AddDays(1).AddMinutes(4).ToString("yyyy-MM-ddTHH:mm:ss")}
 $triggers+=$daily
}
else {
 # One day repeated on a daily trigger with an explicit repetition period.
 $daily=New-ScheduledTaskTrigger -Daily -At $now
 $repetition=(New-ScheduledTaskTrigger -Once -At $now -RepetitionInterval (New-TimeSpan -Minutes $Minutes) -RepetitionDuration (New-TimeSpan -Days 1)).Repetition
 $daily.Repetition=$repetition
 if($BoundedTwoTriggers){$daily.EndBoundary=$now.AddMinutes($Minutes+4).ToString("yyyy-MM-ddTHH:mm:ss")}
 $triggers+=$daily
}
if($AtLogon){$triggers+=New-ScheduledTaskTrigger -AtLogOn -User $user.Name}
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$draft=New-ScheduledTask -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Description 'QryptPath R9 lab: standalone inventory only'
function Validate-Owner($task){
 if(!(Test-Path -LiteralPath $marker -PathType Leaf)){throw 'Missing ownership receipt'}
 $m=Get-Content -LiteralPath $marker -Raw|ConvertFrom-Json
 if($m.sid -ne $user.User.Value -or $m.name -ne $taskName -or
      $m.wrapper -ne $arg -or $m.execute -ine $ps -or
      @($task.Actions).Count -ne 1 -or $task.Actions[0].Arguments -ne $arg -or
      $task.Actions[0].Execute -ine $ps -or $task.Actions[0].WorkingDirectory -ine $installed -or
      $task.Principal.LogonType -ne 'Interactive' -or $task.Principal.RunLevel -ne 'Limited'){
    throw 'Existing task is not the exact lab registration'
 }
}
switch($Mode) {
 'Status'{
  $d=[ordered]@{state='not_configured';last_collection_utc=$null;next_utc=$null;interval_minutes=$null;exit_code=$null;elapsed_ms=$null;error_category=$null;running=$false}
  $exists=$null
  try{$exists=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop}
  catch{if($_.CategoryInfo.Category -notin 'ObjectNotFound','InvalidArgument'){$d.state='unavailable';$d.running=$null;$d.error_category='status_unavailable'}}
  if($exists){
   try{Validate-Owner $exists}catch{$d.state='ownership_mismatch';$d.running=$null;$d.error_category='status_unavailable';$d|ConvertTo-Json -Compress;return}
   $d.state=([string]$exists.State).ToLowerInvariant()
   if($d.state -notin 'ready','running','queued','disabled'){$d.state='unavailable'}
   $d.running=$d.state -eq 'running'
   $stats=$exists|Get-ScheduledTaskInfo
   if($stats.NextRunTime -and $stats.NextRunTime.Year -ge 2000){$d.next_utc=$stats.NextRunTime.ToUniversalTime().ToString('o')}
   if($stats.LastRunTime -and $stats.LastRunTime.Year -ge 2000){$d.exit_code=[uint32]$stats.LastTaskResult}
   $daily=@($exists.Triggers|Where-Object {$_.CimClass.CimClassName -eq 'MSFT_TaskDailyTrigger'})
   if($daily.Count -eq 1 -and $daily[0].DaysInterval -eq 1){
    switch($daily[0].Repetition.Interval){
     'PT30M'{$d.interval_minutes=30};'PT1H'{$d.interval_minutes=60};default{if(!$daily[0].Repetition.Interval){$d.interval_minutes=1440}}
    }
   }
   $receipt=Join-Path $root 'last-scheduled-result.dpapi'
   if(Test-Path -LiteralPath $receipt -PathType Leaf){
    try{
     if((Get-Item -LiteralPath $receipt).Length -gt 4096){throw 'Oversized receipt'}
     Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
     $entropy=[Text.Encoding]::UTF8.GetBytes('QryptPath R7 scheduler receipt v1')
     $raw=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($receipt),$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
     $x=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
     if($x.sequence -lt 1 -or $x.elapsed_ms -lt 0 -or $x.elapsed_ms -gt 180000 -or $x.result -notin 0,3 -or (($x.result -eq 0) -ne $x.complete)){throw 'Receipt fields'}
     $d.elapsed_ms=[double]$x.elapsed_ms
     if($x.complete){$d.last_collection_utc=[DateTimeOffset]::Parse([string]$x.utc).ToUniversalTime().ToString('o')}
     else{$d.error_category='collection_incomplete'}
    }catch{$d.error_category='receipt_invalid'}
   }elseif($null -ne $d.exit_code -and $d.exit_code -notin 0,267009,267011){$d.error_category='collector_failed'}
  }
  $d|ConvertTo-Json -Compress
 }
 'Describe'{
  [ordered]@{minutes=$Minutes;atLogon=[bool]$AtLogon;oneTimeLab=[bool]$OneTimeLab;
   triggers=@($triggers|ForEach-Object{[ordered]@{type=$_.CimClass.CimClassName;interval=$_.Repetition.Interval;duration=$_.Repetition.Duration}});
   multiple=[string]$settings.MultipleInstances;startWhenAvailable=$settings.StartWhenAvailable;logon=[string]$principal.LogonType;runLevel=[string]$principal.RunLevel}|ConvertTo-Json -Depth 5 -Compress
 }
 'Register'{
  if(!(Test-Path -LiteralPath $py -PathType Leaf) -or !(Test-Path -LiteralPath $runner -PathType Leaf) -or
      !(Test-Path -LiteralPath (Join-Path $installed '.qryptpath-installer-r1') -PathType Leaf)){throw 'Exact lab install is required'}
  if((Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $marker)){throw 'Existing task/receipt preserved'}
  $json=[ordered]@{sid=$user.User.Value;name=$taskName;wrapper=$arg;execute=$ps}|ConvertTo-Json -Compress
  $stream=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$bytes=[Text.Encoding]::UTF8.GetBytes($json);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
  try{Register-ScheduledTask -TaskName $taskName -InputObject $draft -ErrorAction Stop|Out-Null}
  catch{
    if(!(Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue)){Remove-Item -LiteralPath $marker}
    throw
  }
  $t=Get-ScheduledTask -TaskName $taskName -TaskPath '\'
  Validate-Owner $t
  'registered'
 }
 'Read'{
  $t=Get-ScheduledTask -TaskName $taskName -TaskPath '\'
  Validate-Owner $t
  $info=$t|Get-ScheduledTaskInfo
  $last=$null;$next=$null
  if($info.LastRunTime -and $info.LastRunTime.Year -ge 2000){$last=$info.LastRunTime.ToUniversalTime().ToString('o')}
  if($info.NextRunTime -and $info.NextRunTime.Year -ge 2000){$next=$info.NextRunTime.ToUniversalTime().ToString('o')}
  [ordered]@{state=[string]$t.State;lastResult=$info.LastTaskResult;lastRunUtc=$last;nextRunUtc=$next}|ConvertTo-Json -Compress
 }
 'Remove'{
  $t=Get-ScheduledTask -TaskName $taskName -TaskPath '\'
  Validate-Owner $t
  if($t.State -eq 'Running'){throw 'Do not interrupt inventory'}
  Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
  if(Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue){throw 'Removal not verified'}
  Remove-Item -LiteralPath $marker
  'removed'
 }
}
