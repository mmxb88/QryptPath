$ErrorActionPreference='Stop'
function QRun($program, [string[]]$parameters){
  & $program @parameters
  if($LASTEXITCODE -ne 0){throw "Command failed ($LASTEXITCODE): $program"}
}
function ReadPinned($url,$file,$sha){
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri $url -OutFile $file
  if((Get-FileHash -LiteralPath $file).Hash.ToLower() -cne $sha){throw "Hash mismatch: $file"}
  Write-Host "PINNED $sha $([IO.Path]::GetFileName($file))"
}
$repo=$env:GITHUB_WORKSPACE
$root=Join-Path $env:RUNNER_TEMP 'qryptpath-c09-fix-win'
New-Item -ItemType Directory -Path $root | Out-Null
Set-Location -LiteralPath $root
$py=(Get-Command python.exe -ErrorAction Stop).Source
QRun $py @('-c','import sys,sysconfig,platform; assert sys.version_info[:3]==(3,12,10) and platform.machine().upper()=="AMD64"; print(sys.version,sysconfig.get_platform())')
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if(!$vs){throw 'Visual Studio x64 not available'}
$vcvars=Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$vars=cmd.exe /d /c ('call "{0}" >nul && set' -f $vcvars)
if($LASTEXITCODE){throw 'vcvars64 failed'}
foreach($row in $vars){
  if($row -match '^(Path|Include|Lib|LibPath|VCInstallDir|VCToolsInstallDir|VCToolsVersion|WindowsSdkDir|WindowsSDKVersion|UCRTVersion|UniversalCRTSdkDir|VSCMD_ARG_TGT_ARCH)=(.*)$'){
    [Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')
  }
}
if($env:VSCMD_ARG_TGT_ARCH -ne 'x64'){throw 'Wrong MSVC architecture'}
"MSVC=$env:VCToolsVersion SDK=$env:WindowsSDKVersion"
foreach($name in 'cl.exe','link.exe','nmake.exe','dumpbin.exe'){
 $item=Get-Item -LiteralPath (Get-Command $name -ErrorAction Stop).Source
 "$name $($item.VersionInfo.FileVersion) $((Get-FileHash -LiteralPath $item.FullName).Hash)"
}
$perl=(Get-Command perl.exe -ErrorAction Stop).Source
QRun $perl @('-e','print "$^V\n"')
Write-Host ("PERL_SHA256="+(Get-FileHash -LiteralPath $perl).Hash)
ReadPinned 'https://www.nasm.us/pub/nasm/releasebuilds/3.02/win64/nasm-3.02-win64.zip' 'nasm.zip' '161d0bfaff53c2f9e9f3e69fd0672323ebabafd1268976a5cec11be92a19aee7'
Expand-Archive -LiteralPath 'nasm.zip' -DestinationPath 'nasm'
$nasm=Get-ChildItem -LiteralPath 'nasm' -Recurse -Filter 'nasm.exe' | Select-Object -First 1
if(!$nasm -or (Get-FileHash -LiteralPath $nasm.FullName).Hash.ToLower() -cne '04ec2385879f7e1c45dbe76c4020970555de48eeb97c23f59620ede061328f51'){throw 'NASM binary pin failed'}
$env:PATH=$nasm.DirectoryName+';'+$env:PATH
QRun $nasm.FullName @('-v')
ReadPinned 'https://www.openssl.org/source/openssl-3.5.10.tar.gz' 'openssl.tar.gz' '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03'
ReadPinned 'https://files.pythonhosted.org/packages/8b/89/6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/sqlcipher3-0.6.5.tar.gz' 'sqlcipher3.tar.gz' '368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634'
ReadPinned 'https://files.pythonhosted.org/packages/a3/dc/17031897dae0efacfea57dfd3a82fdd2a2aeb58e0ff71b77b87e44edc772/setuptools-80.9.0-py3-none-any.whl' 'setuptools-80.9.0-py3-none-any.whl' '062d34222ad13e0cc312a4c02d73f059e86a4acbfbdea8f8f76b28c99f306922'
ReadPinned 'https://files.pythonhosted.org/packages/0b/2c/87f3254fd8ffd29e4c02732eee68a83a1d3c346ae39bc6822dcbcb697f2b/wheel-0.45.1-py3-none-any.whl' 'wheel-0.45.1-py3-none-any.whl' '708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248'
QRun $py @('-m','venv',(Join-Path $root 'builder'))
$buildPy=Join-Path $root 'builder\Scripts\python.exe'
QRun $buildPy @('-m','pip','install','--no-index','--no-deps','.\setuptools-80.9.0-py3-none-any.whl','.\wheel-0.45.1-py3-none-any.whl')
$crypto=Join-Path $root 'openssl'
New-Item -ItemType Directory $crypto | Out-Null
QRun tar.exe @('-xzf','openssl.tar.gz','--strip-components=1','-C',$crypto)
$env:SOURCE_DATE_EPOCH='1796083200'
$env:PYTHONHASHSEED='0'
$env:PYTHONUTF8='1'
Push-Location -LiteralPath $crypto
try {
 QRun $perl @('Configure','VC-WIN64A','no-shared','no-module',('--prefix='+$crypto+'\stage'),('--openssldir='+$crypto+'\ssl'))
 & nmake.exe /NOLOGO *> (Join-Path $root 'openssl-windows-build.log')
 if($LASTEXITCODE){Get-Content (Join-Path $root 'openssl-windows-build.log') -Tail 100;throw 'nmake OpenSSL'}
 QRun '.\apps\openssl.exe' @('version','-a')
}finally{Pop-Location}
$lib=Join-Path $crypto 'libcrypto.lib'
"STATIC_WIN_LIBCRYPTO "+(Get-FileHash -LiteralPath $lib).Hash
$env:C09_STATIC_CRYPTO=$lib
$env:C09_CRYPTO_HEADERS=Join-Path $crypto 'include'
$env:DISTUTILS_USE_SDK='1'
$env:MSSdk='1'
$refs=@{
 B=@('v4.20.0','355d4db92d3404e71faa8088d071a71d767807f4','b3aa6f0a71413a40df4c968d357bbbbee61b42cb')
 C=@('v4.21.0','367f8d64f4252a7c1dd478a56ebe4b31c66b1867','84efba483e08cd6f6bd51611c48c9f6ca3c6f23f')
}
$driver=@{}
$wheel=@{}
$hashes=@{}
$results=@{}
foreach($label in 'B','C'){
 try {
  $dest=Join-Path $root $label
  New-Item -ItemType Directory $dest | Out-Null
  $ref=$refs[$label]
  QRun git.exe @('-C',$dest,'init','-q')
  QRun git.exe @('-C',$dest,'fetch','-q','--depth=1','--no-tags','https://github.com/sqlcipher/sqlcipher.git',('refs/tags/'+$ref[0]))
  if ((git -C $dest rev-parse 'FETCH_HEAD^{commit}') -cne $ref[1] -or (git -C $dest rev-parse 'FETCH_HEAD^{tree}') -cne $ref[2]){throw 'SQLCipher source mismatch'}
  QRun git.exe @('-C',$dest,'checkout','-q','--detach',$ref[1])
  Push-Location -LiteralPath $dest
  try {
   & nmake.exe /NOLOGO /f Makefile.msc NO_TCL=1 sqlite3.c *> (Join-Path $root "$label-amalgamation.log")
   if($LASTEXITCODE){Get-Content (Join-Path $root "$label-amalgamation.log") -Tail 70;throw 'SQLCipher amalgamation'}
   $outputs=@()
   foreach($round in 'one','two'){
     Set-Location -LiteralPath $dest
     $wrapper=Join-Path $dest "wheel-$round"
     New-Item -ItemType Directory $wrapper | Out-Null
     QRun tar.exe @('-xzf',(Join-Path $root 'sqlcipher3.tar.gz'),'--strip-components=1','-C',$wrapper)
     Copy-Item -LiteralPath 'sqlite3.c','sqlite3.h' -Destination (Join-Path $wrapper 'vendor') -Force
     Set-Location -LiteralPath $wrapper
     $env:C09_REPRO_WRAPPER=$wrapper
     QRun $buildPy @((Join-Path $repo 'lab09/patch-wrapper.py'))
     & $buildPy -m pip wheel --no-deps --no-build-isolation --no-index --no-cache-dir . -w dist *> (Join-Path $root "$label-$round-wheel.log")
     if($LASTEXITCODE){Get-Content (Join-Path $root "$label-$round-wheel.log") -Tail 80;throw 'Windows extension link'}
     $w=Get-ChildItem -LiteralPath 'dist' -Filter '*-cp312-cp312-win_amd64.whl'
     if(@($w).Count -ne 1){throw 'Unexpected ABI tag'}
     $outputs+=$w.FullName
     "WIN_WHEEL $label $round $((Get-FileHash -LiteralPath $w.FullName).Hash)"
   }
   & $buildPy (Join-Path $repo 'lab09/compare-wheels.py') $label $outputs[0] $outputs[1]
   $results[$label]=($LASTEXITCODE -eq 0)
   $wheel[$label]=$outputs[0]
   $out=Join-Path $dest 'probe'
   QRun $buildPy @('-m','zipfile','-e',$wheel[$label],$out)
   $ext=Get-ChildItem -LiteralPath (Join-Path $out 'sqlcipher3') -Filter '_sqlite3*.pyd'
   if(@($ext).Count -ne 1){throw 'Missing native extension'}
   $deps=& dumpbin.exe /DEPENDENTS $ext.FullName
   if($LASTEXITCODE){throw 'dumpbin failed'}
   $hashes[$label]=(Get-FileHash -LiteralPath $ext.FullName).Hash.ToLowerInvariant()
   "WIN_NATIVE $label $($hashes[$label])"
   $deps | Where-Object {$_ -match '\.dll'}
   if($deps -match '(?i)libcrypto|libssl|sqlite3\.dll'){throw 'Unexpected external crypto or SQLite provider'}
   $driver[$label]=$out
  }finally{Pop-Location}
 }catch{Write-Host "WIN_CANDIDATE_FAILURE $label $_"}
}
if($driver.Count -ne 2){throw 'Native wheels not both available'}
$env:PYTHONNOUSERSITE='1'
$c08=Join-Path $root 'c08-source'
New-Item -ItemType Directory $c08 | Out-Null
QRun git.exe @('-C',$c08,'init','-q')
QRun git.exe @('-C',$c08,'fetch','-q','--depth=1','--no-tags','https://github.com/mmxb88/QryptPath.git','6cd252f5558d933a81f832dbd0cd4f0427916794')
QRun git.exe @('-C',$c08,'switch','-q','--detach','FETCH_HEAD')
QRun $buildPy @((Join-Path $repo 'lab09/overlay-c08.py'),$c08)
$env:QRYPTPATH_UX03_EPHEMERAL_WINDOWS='yes'
$env:QRYPTPATH_CONSOL01_EPHEMERAL_WINDOWS='yes'
$env:QRYPTPATH_CONSOL04_EPHEMERAL_WINDOWS='yes'
$env:QRYPTPATH_UX05_EPHEMERAL_WINDOWS='yes'
$app=@{}
Push-Location -LiteralPath $c08
try {
 foreach($label in 'B','C'){
  $env:Q09_PINNED_WHEEL_ROOT=$driver[$label]
  $env:Q09_PINNED_PYD_SHA256=$hashes[$label]
  $env:Q09_SQLCIPHER=$refs[$label][0].Substring(1)
  $env:PYTHONPATH=$driver[$label]+';'+$c08+';'+(Join-Path $c08 'tests')
  try {
   QRun $buildPy @('-B',(Join-Path $repo 'lab09/probe.py'))
   "WIN_C08_NATIVE $label"
   & $buildPy -B -m unittest -v test_native_ux03_sqlcipher test_asset_history_consol04 test_followup_persistence_consol04 test_windows_followup_consol04 test_backup_continuity_consol01 test_windows_rotation_consol04 test_windows_recovery_ux05 *> (Join-Path $root "$label-application.log")
   $exit_=$LASTEXITCODE
   Get-Content (Join-Path $root "$label-application.log")
   if($exit_ -ne 0){throw "Application tests exited $exit_"}
   if(!(Select-String -Quiet -LiteralPath (Join-Path $root "$label-application.log") -Pattern 'CONSOL01_NATIVE forced_process_exit=1') -or
      !(Select-String -Quiet -LiteralPath (Join-Path $root "$label-application.log") -Pattern ('C09_PARENT_CHILD_SQLCIPHER_MATCH '+$hashes[$label])) -or
      !(Select-String -Quiet -LiteralPath (Join-Path $root "$label-application.log") -Pattern 'Ran 25 tests') -or
      (Select-String -Quiet -LiteralPath (Join-Path $root "$label-application.log") -Pattern '\.\.\. skipped')){throw 'Application proof incomplete'}
   $app[$label]=$true
  } catch {"WIN_C08_APPLICATION_FAILED $label $_";$app[$label]=$false}
 }
}finally{Pop-Location}
"WIN_ADMISSION B-repro=$($results.B) C-repro=$($results.C) B-app=$($app.B) C-app=$($app.C)"
if(!$results.B -or !$results.C -or !$app.B -or !$app.C){throw 'Candidate not eligible for assembly'}
& (Join-Path $repo 'lab09/assemble-c.ps1') -Source $c08 -Inputs $root -Wheel $wheel.C -ExpectedNative $hashes.C
if(!$?){throw 'Integrated assembly failed'}
