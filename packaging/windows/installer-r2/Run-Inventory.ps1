$ErrorActionPreference='Stop'
$install=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$expectedParent=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'QryptPath-Installer-R2-Schedule-Lab2'
if($install -ine (Join-Path $expectedParent 'app') -or
    !(Test-Path -LiteralPath (Join-Path $install '.qryptpath-installer-r1') -PathType Leaf)){exit 4}
$manifest=Join-Path $install 'SHA256SUMS'
$py=Join-Path $install 'runtime\python.exe'
foreach($relative in @('runtime/python.exe','runtime/python314._pth','app/qryptpath/offline_inventory_portable_r1.py')){
 $rows=@(Get-Content -LiteralPath $manifest|Where-Object {$_ -match ('^[a-f0-9]{64}  '+[regex]::Escape($relative)+'$')})
 if($rows.Count -ne 1 -or $rows[0].Substring(0,64) -ne (Get-FileHash -LiteralPath (Join-Path $install $relative)).Hash.ToLowerInvariant()){exit 4}
}
$result=@(& $py -I -B -m qryptpath.offline_inventory_portable_r1 --collect)
$rc=$LASTEXITCODE
if($result.Count -ne 1 -or $rc -notin 0,3){exit 4}
$x=$result[0]|ConvertFrom-Json
if($x.sequence -lt 1 -or (($rc -eq 0) -ne $x.complete)){exit 4}
$receipt=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');sequence=$x.sequence;complete=$x.complete;count=$x.count;result=$rc}
$stage=Join-Path $expectedParent ('receipt-'+[Guid]::NewGuid().ToString('N')+'.tmp')
$dest=Join-Path $expectedParent 'last-scheduled-result.json'
[IO.File]::WriteAllText($stage,($receipt|ConvertTo-Json -Compress))
if(Test-Path -LiteralPath $dest){[IO.File]::Replace($stage,$dest,[NullString]::Value)}else{[IO.File]::Move($stage,$dest)}
exit $rc
