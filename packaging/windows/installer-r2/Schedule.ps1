[CmdletBinding()]
param(
 [ValidateSet('Describe','Register','Read','Remove')][string]$Mode='Describe',
 [ValidateSet(30,60,1440)][int]$Minutes=30,
 [switch]$AtLogon,
 [switch]$Lab,
 [switch]$OneTimeLab
)
$ErrorActionPreference='Stop'
if($OneTimeLab -and !$Lab){throw 'One-time trigger is laboratory only'}
if(($Mode -eq 'Register' -or $Mode -eq 'Remove') -and !$Lab){throw 'Persistent registration not admitted on this candidate'}
$user=[Security.Principal.WindowsIdentity]::GetCurrent()
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $(if($Lab){'QryptPath-Installer-R2-Schedule-Lab2'}else{'QryptPath-Dashboard-R6'})
$installed=Join-Path $root 'app'
$taskName=if($Lab){'QryptPath Installer R2 - laboratoire'}else{'QryptPath R6 - inventaire'}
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
elseif($Minutes -eq 1440){$triggers+=New-ScheduledTaskTrigger -Daily -At $now}
else {
 # One day repeated on a daily trigger with an explicit repetition period.
 $daily=New-ScheduledTaskTrigger -Daily -At $now
 $repetition=(New-ScheduledTaskTrigger -Once -At $now -RepetitionInterval (New-TimeSpan -Minutes $Minutes) -RepetitionDuration (New-TimeSpan -Days 1)).Repetition
 $daily.Repetition=$repetition
 $triggers+=$daily
}
if($AtLogon){$triggers+=New-ScheduledTaskTrigger -AtLogOn -User $user.Name}
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$draft=New-ScheduledTask -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Description 'QryptPath R6 lab: standalone inventory only'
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
