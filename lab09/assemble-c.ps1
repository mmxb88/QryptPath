param([Parameter(Mandatory)][string]$Source,[Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$Wheel,[Parameter(Mandatory)][string]$ExpectedNative)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'mmxb88/QryptPath'){throw 'Disposable official Windows runner only'}
function Run($exe,[string[]]$args_){& $exe @args_; if($LASTEXITCODE){throw "$exe failed ($LASTEXITCODE)"}}
$entry=$env:GITHUB_WORKSPACE
$py=(Get-Command python.exe).Source
$env:PYTHONPATH=''
$dest=Join-Path $env:RUNNER_TEMP 'qryptpath desktop payload'
$assembler=Join-Path $Source 'distribution/assemble_desktop_consol05.py'
Run $py @($assembler,$Source,$dest,'--windows-runtime')
$req=Join-Path $Inputs 'requirements-without-A.txt'
$baseReq=Get-Content -LiteralPath (Join-Path $Source 'distribution/requirements-desktop-consol05.txt')
if(@($baseReq -match '^sqlcipher3==0\.6\.5 --hash=').Count -ne 1){throw 'Unexpected SQLCipher pin in baseline manifest'}
$baseReq | Where-Object {$_ -notmatch '^sqlcipher3==0\.6\.5 --hash='} | Set-Content -LiteralPath $req -Encoding ascii
$vendor=Join-Path $dest 'vendor'
Run $py @('-m','pip','install','--disable-pip-version-check','--no-compile','--only-binary=:all:','--require-hashes','--no-deps','--target',$vendor,'-r',$req)
Run $py @('-m','pip','install','--disable-pip-version-check','--no-compile','--no-index','--no-deps','--target',$vendor,$Wheel)
$noticeDir=Join-Path $dest 'notices'
New-Item -Path $noticeDir -ItemType Directory | Out-Null
Copy-Item -LiteralPath (Join-Path $Inputs 'openssl/LICENSE.txt') -Destination (Join-Path $noticeDir 'OpenSSL-3.5.10.txt')
Copy-Item -LiteralPath (Join-Path $Inputs 'C/LICENSE.md') -Destination (Join-Path $noticeDir 'SQLCipher-4.21.0.txt')
"Windows CPython 3.12 internal build; SQLCipher 4.21.0 with static OpenSSL 3.5.10. Native SHA256: $ExpectedNative" |
 Set-Content -LiteralPath (Join-Path $noticeDir 'C09-BUILD-NOTICE.txt') -Encoding ascii
Run $py @((Join-Path $Source 'distribution/normalize_vendor_consol07.py'),$dest)
Run $py @((Join-Path $Source 'distribution/omit_darkgarden_consol08.py'),$dest)
Run $py @($assembler,$Source,$dest,'--seal')
$env:Q09_PINNED_PYD_SHA256=$ExpectedNative
$env:Q09_SQLCIPHER='4.21.0'
$env:Q09_PINNED_WHEEL_ROOT=''
$exe=Join-Path $dest 'runtime/python.exe'
$cwd=Join-Path $Inputs 'empty-desktop-cwd'
New-Item -Path $cwd -ItemType Directory | Out-Null
$copied=Join-Path $env:RUNNER_TEMP 'qualify-c06.py'
Copy-Item -LiteralPath (Join-Path $Source 'tests/qualify_assembled_desktop_consol06.py') -Destination $copied
Copy-Item -LiteralPath (Join-Path $Source 'tests/qualify_maintenance_consol06.py') -Destination $env:RUNNER_TEMP
Push-Location -LiteralPath $cwd
try {
 Run $exe @('-B','-I',(Join-Path $entry 'lab09/probe.py'))
 Run $exe @('-B','-I',$copied)
}finally{Pop-Location}
$crt=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
if($crt.Installed -ne 1 -or [version]($crt.Version.TrimStart('v')) -lt [version]$env:VCToolsVersion){throw 'Hosted CRT lower than this wheel toolset, no install'}
$old=Join-Path $Source 'baseline-c06'
New-Item -Path $old -ItemType Directory | Out-Null
Run 'git.exe' @('-C',$old,'init','-q')
Run 'git.exe' @('-C',$old,'fetch','-q','--depth=1','--no-tags','https://github.com/mmxb88/QryptPath.git','c70f9efb30c8bd470a4400905a2bb817a4662543')
Run 'git.exe' @('-C',$old,'switch','-q','--detach','FETCH_HEAD')
if((git -C $old rev-parse HEAD) -cne 'c70f9efb30c8bd470a4400905a2bb817a4662543'){throw 'Wrong upgrade baseline'}
Run $py @((Join-Path $entry 'lab09/prepare-installed-proof.py'),$Source)
$env:Q09_PROBE_SCRIPT=Join-Path $entry 'lab09/probe.py'
$env:Q09_PACKAGE_PROOF=$copied
$env:GITHUB_WORKSPACE=$Source
try {
 & (Join-Path $Source 'distribution/build_and_qualify_consol08.ps1')
 if(!$?){throw 'Setup qualification failed'}
}finally{$env:GITHUB_WORKSPACE=$entry}
$bom=Join-Path $env:RUNNER_TEMP 'qp-c08-installer/inputs-0.8.2/payload.cdx.json'
Run $py @((Join-Path $entry 'lab09/sbom-static.py'),$bom,$Inputs,$ExpectedNative)
"Q09_INSTALLED_FIXTURE_ONLY; no installer uploaded; catalog remains closed"
