param([Parameter(Mandatory)][string]$Stage,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
if(!(Test-Path -LiteralPath $Stage -PathType Container) -or (Test-Path -LiteralPath $Output)){throw 'Staging/output conditions'}
$Stage=(Resolve-Path -LiteralPath $Stage).Path
$here=$PSScriptRoot
$win=Split-Path $here
$work=New-Item -ItemType Directory -Path $Output
$work=$work.FullName
$py=(Resolve-Path "$Stage\runtime\python.exe").Path
$runtimeSha='fc50e7da042c5afdf66de615ddeb8aeea12bbfe098edd81b82340dbd9d8d0da6'
if((Get-FileHash -LiteralPath $py).Hash.ToLowerInvariant() -ne $runtimeSha){throw 'runtime hash'}
$source=[IO.File]::ReadAllText("$win\dashboard-r4\Dashboard.cs")
$old=($source -split '\r?\n')|Where-Object {$_ -match '^\s+string (repo|py)='}
if(@($old).Count -ne 2){throw 'Desktop binding not unique'}
$source=$source.Replace($old[0],'        string repo=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);')
$source=$source.Replace($old[1],'        string py=Path.Combine(repo,"runtime","python.exe");')
$source=$source.Replace('0b471133e110cfb53a061cad528ce8e517d7b9ac41a0a396c39ad795a487fc14',$runtimeSha).Replace('-E -s -B -m qryptpath.offline_inventory_dashboard_r4','-I -B -m qryptpath.offline_inventory_portable_r1').Replace('Local\QryptPath-Dashboard-R4','Local\QryptPath-Standalone-R9')
[IO.File]::WriteAllText("$work\Dashboard.cs",$source,[Text.UTF8Encoding]::new($true))
Add-Type -AssemblyName System.Drawing.Common -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
$bmp=[Drawing.Bitmap]::new(32,32)
$g=[Drawing.Graphics]::FromImage($bmp)
try{
 $g.Clear([Drawing.Color]::FromArgb(12,24,34));$g.SmoothingMode='AntiAlias'
 $p=[Drawing.Pen]::new([Drawing.Color]::FromArgb(94,229,205),2.4)
 try{
  $g.DrawPolygon($p,[Drawing.Point[]]@([Drawing.Point]::new(6,8),[Drawing.Point]::new(16,4),[Drawing.Point]::new(26,8),[Drawing.Point]::new(25,20),[Drawing.Point]::new(16,28),[Drawing.Point]::new(7,20)))
  $g.DrawLines($p,[Drawing.Point[]]@([Drawing.Point]::new(11,16),[Drawing.Point]::new(15,20),[Drawing.Point]::new(22,12)))
  $i=[Drawing.Icon]::FromHandle($bmp.GetHicon())
  $io=[IO.File]::OpenWrite("$work\qryptpath.ico")
  try{$i.Save($io)}finally{$io.Dispose();$i.Dispose()}
 }finally{$p.Dispose()}
}finally{$g.Dispose();$bmp.Dispose()}
$mspPath=Join-Path $Stage 'app\qryptpath\msp_reader_r15.py'
Copy-Item -LiteralPath "$win\..\..\qryptpath\msp_reader_r15.py" -Destination $mspPath
$mspPin=(Get-FileHash -LiteralPath $mspPath).Hash.ToLowerInvariant()
$msp=[IO.File]::ReadAllText("$win\dashboard-r4\DashboardR15Msp.cs").Replace('__QRYPT_MSP_HELPER_SHA__',$mspPin)
[IO.File]::WriteAllText("$work\DashboardR15Msp.cs",$msp,[Text.UTF8Encoding]::new($true))
$csc="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /nologo /target:winexe /platform:x64 /optimize+ /define:QRYPTPATH_INSTALLER_R7 "/win32icon:$work\qryptpath.ico" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll /reference:System.Security.dll "/out:$Stage\QryptPath Dashboard.exe" "$work\Dashboard.cs" "$win\dashboard-r4\DashboardR5Workspace.cs" "$win\dashboard-r4\DashboardR6Access.cs" "$win\dashboard-r4\DashboardR7Summary.cs" "$win\dashboard-r4\DashboardR8Exports.cs" "$work\DashboardR15Msp.cs" "$win\dashboard-r4\DashboardR16Pq.cs" "$here\UpdateAdmission.cs"
if($LASTEXITCODE){throw 'Dashboard build'}
@('QryptPath Dashboard R9 — experimental Windows package','Unsigned app. Bundled Python 3.14.11, official PSF-signed runtime; application and setup remain unsigned.','Local setup candidate. MSP requires a provisioned reader-only profile. No Stripe activation or public deployment.','Open QryptPath Dashboard.exe after setup completes the initial local collection.') | Set-Content -Encoding utf8NoBOM "$Stage\README.txt"
Get-ChildItem $Stage -File -Recurse | Where-Object Name -ne SHA256SUMS | Sort-Object FullName | ForEach-Object{(Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant()+'  '+$_.FullName.Substring($Stage.Length+1).Replace('\','/')}|Set-Content -Encoding ascii "$Stage\SHA256SUMS"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($Stage,"$work\payload.zip",[IO.Compression.CompressionLevel]::Optimal,$false)
$hash=(Get-FileHash "$work\payload.zip").Hash.ToLowerInvariant()
('static class Payload { public const string Hash = "'+$hash+'"; }')|Set-Content -Encoding ascii "$work\Payload.cs"
& $csc /nologo /target:winexe /platform:x64 /optimize+ /define:QRYPTPATH_INSTALLER_R7 "/win32icon:$work\qryptpath.ico" /reference:System.Windows.Forms.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll /reference:Microsoft.CSharp.dll "/resource:$work\payload.zip,R1.payload" "/out:$work\QryptPath-Setup-R17-pilote.exe" "$here\Setup.cs" "$work\Payload.cs" "$here\UpdateAdmission.cs"
if($LASTEXITCODE){throw 'Setup build'}
Get-FileHash "$work\QryptPath-Setup-R17-pilote.exe","$Stage\QryptPath Dashboard.exe","$work\payload.zip"
