$ErrorActionPreference='Stop'
$install=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$expectedParent=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'QryptPath-Installer-R8-Lab'
if($install -ine (Join-Path $expectedParent 'app') -or
    !(Test-Path -LiteralPath (Join-Path $install '.qryptpath-installer-r1') -PathType Leaf)){exit 4}
$gatePath=Join-Path $expectedParent '.qryptpath-update-r7.lock'
try {
  $gateItem=Get-Item -LiteralPath $gatePath -Force
  if($gateItem.PSIsContainer -or $gateItem.Attributes -band [IO.FileAttributes]::ReparsePoint -or $gateItem.Length -ne 0){exit 6}
  $gate=[IO.File]::Open($gatePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
} catch {exit 6}
try {
 foreach($pending in @('transition.pending','transition.json','backup.pending')){
   try{[void][IO.File]::GetAttributes((Join-Path $expectedParent $pending));exit 6}
   catch [System.IO.FileNotFoundException] {}
 }
$manifest=Join-Path $install 'SHA256SUMS'
$py=Join-Path $install 'runtime\python.exe'
foreach($relative in @('runtime/python.exe','runtime/python314._pth','app/qryptpath/offline_inventory_portable_r1.py','app/qryptpath/offline_update_admission_r11.py')){
 $rows=@(Get-Content -LiteralPath $manifest|Where-Object {$_ -match ('^[a-f0-9]{64}  '+[regex]::Escape($relative)+'$')})
 if($rows.Count -ne 1 -or $rows[0].Substring(0,64) -ne (Get-FileHash -LiteralPath (Join-Path $install $relative)).Hash.ToLowerInvariant()){exit 4}
}
$clock=[Diagnostics.Stopwatch]::StartNew()
$result=@(& $py -I -B -m qryptpath.offline_inventory_portable_r1 --collect)
$rc=$LASTEXITCODE
if($result.Count -ne 1 -or $rc -notin 0,3){exit 4}
$x=$result[0]|ConvertFrom-Json
if($x.sequence -lt 1 -or (($rc -eq 0) -ne $x.complete)){exit 4}
$receipt=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');sequence=$x.sequence;complete=$x.complete;count=$x.count;result=$rc;elapsed_ms=[math]::Round($clock.Elapsed.TotalMilliseconds,2)}
$stage=Join-Path $expectedParent ('receipt-'+[Guid]::NewGuid().ToString('N')+'.tmp')
$dest=Join-Path $expectedParent 'last-scheduled-result.dpapi'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$entropy=[Text.Encoding]::UTF8.GetBytes('QryptPath R7 scheduler receipt v1')
$plain=[Text.Encoding]::UTF8.GetBytes(($receipt|ConvertTo-Json -Compress))
$sealed=[Security.Cryptography.ProtectedData]::Protect($plain,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
[IO.File]::WriteAllBytes($stage,$sealed)
if(Test-Path -LiteralPath $dest){[IO.File]::Replace($stage,$dest,[NullString]::Value)}else{[IO.File]::Move($stage,$dest)}
exit $rc

} finally {$gate.Dispose()}
