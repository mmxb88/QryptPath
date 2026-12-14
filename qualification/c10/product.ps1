param([Parameter(Mandatory)][string]$Source,[Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$Wheel,[Parameter(Mandatory)][string]$ExpectedNative)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'mmxb88/QryptPath' -or !$env:RUNNER_TEMP){throw 'Authorized disposable Windows runner only'}
function Run($tool,[string[]]$arguments){ & $tool @arguments; if($LASTEXITCODE -ne 0){throw "$tool failed ($LASTEXITCODE)"} }
$py=(Get-Command python.exe).Source
$here=Join-Path $Source 'qualification/c10'
$env:PYTHONPATH=''
$env:Q09_PINNED_WHEEL_ROOT=''
$req=Join-Path $Inputs 'requirements-without-A.txt'
$baseReq=Get-Content -LiteralPath (Join-Path $Source 'distribution/requirements-desktop-consol05.txt')
if(@($baseReq -match '^sqlcipher3==0\.6\.5 --hash=').Count -ne 1){throw 'Unexpected SQLCipher pin'}
$baseReq | Where-Object {$_ -notmatch '^sqlcipher3==0\.6\.5 --hash='} | Set-Content -LiteralPath $req -Encoding ascii
$is=Join-Path $Inputs 'InnoSetup-6.7.4.exe'
Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -OutFile $is
if((Get-FileHash -LiteralPath $is).Hash -ne 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'){throw 'Inno Setup hash mismatch'}
$sig=Get-AuthenticodeSignature -LiteralPath $is
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=Pyrsys B\.V\.'){throw 'Inno Setup signer mismatch'}
$tools=Join-Path $Inputs 'inno'
$p=Start-Process -FilePath $is -ArgumentList ('/CURRENTUSER /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="" /DIR="'+$tools+'"') -WindowStyle Hidden -PassThru -Wait
if($p.ExitCode -ne 0){throw 'Inno Setup bootstrap failed'}
$iscc=Join-Path $tools 'ISCC.exe'
"ISCC $((Get-FileHash -LiteralPath $iscc).Hash)"
$manifest=@(); $exes=@(); $boms=@()
foreach($label in 'one','two'){
  $stage=Join-Path $Inputs "product-$label"
  New-Item -ItemType Directory -Path $stage | Out-Null
  $dest=Join-Path $stage 'payload'
  $gen=Join-Path $stage 'inputs'
  $out=Join-Path $stage 'out'
  New-Item -ItemType Directory -Path $out | Out-Null
  Run $py @("$Source/distribution/assemble_desktop_consol05.py",$Source,$dest,'--windows-runtime')
  $vendor=Join-Path $dest 'vendor'
  Run $py @('-m','pip','install','--disable-pip-version-check','--no-compile','--no-cache-dir','--only-binary=:all:','--require-hashes','--no-deps','--target',$vendor,'-r',$req)
  Run $py @('-m','pip','install','--disable-pip-version-check','--no-compile','--no-index','--no-deps','--target',$vendor,$Wheel)
  $noticeDir=Join-Path $dest 'notices'
  New-Item -ItemType Directory -Path $noticeDir | Out-Null
  Copy-Item -LiteralPath "$Inputs/openssl/LICENSE.txt" -Destination "$noticeDir/OpenSSL-3.5.10.txt"
  Copy-Item -LiteralPath "$Inputs/C/LICENSE.md" -Destination "$noticeDir/SQLCipher-4.21.0.txt"
  "Windows CPython 3.12 internal build; SQLCipher 4.21.0 with static OpenSSL 3.5.10. Native SHA256: $ExpectedNative" | Set-Content -LiteralPath "$noticeDir/C09-BUILD-NOTICE.txt" -Encoding ascii
  Run $py @("$Source/distribution/normalize_vendor_consol07.py",$dest)
  Run $py @("$Source/distribution/omit_darkgarden_consol08.py",$dest)
  Run $py @("$Source/distribution/assemble_desktop_consol05.py",$Source,$dest,'--seal')
  Run $py @("$Source/distribution/consol08_setup_inputs.py",$dest,$gen,'0.8.2')
  Run $py @("$here/sbom-static.py","$gen/payload.cdx.json",$Inputs,$ExpectedNative)
  $manifest+=("$dest/payload-sha256.json")
  $boms+=("$gen/payload-c09.cdx.json")
  if($label -eq 'one'){
    Run "$dest/runtime/python.exe" @('-B','-I',"$here/probe.py")
    Run "$dest/runtime/python.exe" @('-B','-I',"$here/report-native-constituents.py")
  }
  $inno=@('/Qp','/DBuildVersion=0.8.2',"/DOutputPath=$out","/DPayloadFiles=$gen/payload-files.inc","/DPayloadHashes=$gen/payload-hashes.inc","/DOwnedEntries=$gen/owned-entries.inc")
  Run $iscc ($inno+@("$Source/distribution/consol08-installer.iss"))
  $exe="$out/QryptPath-C08-Review-Setup.exe"
  if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'NotSigned'){throw 'Unexpected Setup signature'}
  $exes+=$exe
  if($label -eq 'two'){
    $fixture=Join-Path $stage 'fixture'
    New-Item -ItemType Directory -Path $fixture | Out-Null
    $fargs=@($inno | Where-Object {$_ -notlike '/DOutputPath=*'})
    Run $iscc ($fargs+@("/DOutputPath=$fixture",'/DC08FixtureOnly=1',"$Source/distribution/consol08-installer.iss"))
    $identitySetup="$fixture/QryptPath-C08-Review-Setup.exe"
  }
}
& $py "$here/compare-product.py" @manifest @boms @exes
$repro=$LASTEXITCODE
& "$here/identity-gap.ps1" -Setup $identitySetup
if(!$?){throw 'Native identity gap not qualified'}
if($repro -ne 0){throw 'Full reproducibility not established'}
