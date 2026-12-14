param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'mmxb88/QryptPath'){throw 'Authorized disposable runner only'}
$target=Join-Path $env:LOCALAPPDATA 'Programs\QryptPath-Consolidation08-Review'
$data=Join-Path $env:LOCALAPPDATA 'QryptPath-Desktop-Review05'
$link=Join-Path ([Environment]::GetFolderPath('Programs')) 'QryptPath Desktop (C08 review).lnk'
foreach($path in @($target,$data,$link)){if(Test-Path -LiteralPath $path){throw 'Runner not clean'}}
New-Item -ItemType Directory -Path $data | Out-Null
$sentinel=Join-Path $data 'c10-fixture-data.txt'
[IO.File]::WriteAllText($sentinel,'synthetic fixture; never moved or deleted')
$dataHash=(Get-FileHash -LiteralPath $sentinel).Hash
$trace=Join-Path $env:RUNNER_TEMP 'c10-pre-bind.log'
$args_=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',("/LOG=`"$trace`""),'/C08HOLD=before-identity-bind')
$p=Start-Process -FilePath $Setup -ArgumentList $args_ -WindowStyle Hidden -PassThru
$seen=$false
try {
 $deadline=[DateTime]::UtcNow.AddSeconds(90)
 do{
  if($p.HasExited){throw 'Setup exited before creating the directory'}
  if((Test-Path -LiteralPath $trace) -and (Select-String -LiteralPath $trace -SimpleMatch 'C08 fixture barrier: before-identity-bind' -Quiet)){
    $seen=$true; break
  }
  Start-Sleep -Milliseconds 200
 }while([DateTime]::UtcNow -lt $deadline)
 if(!$seen){throw 'Missing exact native Setup barrier'}
}finally{
 if(!$p.HasExited){& taskkill.exe /PID $p.Id /T /F; if($LASTEXITCODE -or !$p.WaitForExit(10000)){throw 'Interruption failed'}}
}
$intent=@(Get-ChildItem -LiteralPath "$target/owned-slots" -Filter '*.intent' -File)
if($intent.Count -ne 1 -or !(Select-String -LiteralPath $intent[0].FullName -Pattern '^unbound$' -Quiet)){throw 'Expected one unbound intent'}
$dir=Join-Path "$target/versions" $intent[0].BaseName
if(!(Test-Path -LiteralPath $dir -PathType Container) -or (Test-Path -LiteralPath $link)){throw 'Unpublished boundary not observed'}
$before=(Get-FileHash -LiteralPath $intent[0].FullName).Hash
$trace2=Join-Path $env:RUNNER_TEMP 'c10-pre-bind-retry.log'
$p=Start-Process -FilePath $Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',("/LOG=`"$trace2`"")) -WindowStyle Hidden -PassThru
if(!$p.WaitForExit(90000)){& taskkill.exe /PID $p.Id /T /F; throw 'Retry timeout'}
if($p.ExitCode -eq 0 -or !(Select-String -LiteralPath $trace2 -SimpleMatch 'Existing slot has no durable NTFS binding' -Quiet)){throw 'Expected ownership refusal absent'}
if(!(Test-Path -LiteralPath $dir -PathType Container) -or (Test-Path -LiteralPath $link) -or (Get-FileHash -LiteralPath $intent[0].FullName).Hash -ne $before -or (Get-FileHash -LiteralPath $sentinel).Hash -ne $dataHash){throw 'Recovery modified uncertain slot or unrelated data'}
'C10_NATIVE_PRE_BIND fail_closed=1 uncertain_dir_preserved=1 intent_preserved=1 user_data_preserved=1 no_publication=1 manual_reconciliation_required=1'
