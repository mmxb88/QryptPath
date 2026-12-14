# Disposable Windows runner only. No installers uploaded by this job.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'mmxb88/QryptPath') {
  throw 'Authorized Windows runner only'
}
$repo = $env:GITHUB_WORKSPACE
$root = Join-Path $env:RUNNER_TEMP 'qp-c06-installer'
New-Item -Path $root -ItemType Directory | Out-Null
$crt = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
if ($crt.Installed -ne 1) { throw 'Official Microsoft x64 CRT prerequisite not present' }
Write-Host ("Microsoft CRT prerequisite registry: " + $crt.Version)
$tool = Join-Path $root 'InnoSetup-6.7.4.exe'
Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -OutFile $tool
if ((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash -ne 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c') { throw 'Inno Setup hash mismatch' }
$signature = Get-AuthenticodeSignature -LiteralPath $tool
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'CN=Pyrsys B\.V\.') { throw 'Inno Setup publisher not verified' }
$tools = Join-Path $root 'tools'
$argsTool = '/CURRENTUSER /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="" /DIR="' + $tools + '"'
$p = Start-Process -FilePath $tool -ArgumentList $argsTool -WindowStyle Hidden -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "Inno installation refused ($($p.ExitCode))" }
$iscc = Join-Path $tools 'ISCC.exe'
if (!(Test-Path -LiteralPath $iscc -PathType Leaf)) { throw 'Expected ISCC missing' }
$base = Join-Path $repo 'baseline-c05'
$basePayload = Join-Path $root 'payload-c05'
$finalPayload = Join-Path $env:RUNNER_TEMP 'qryptpath desktop payload'
$assemble = Join-Path $repo 'distribution/assemble_desktop_consol05.py'
py -3.12 $assemble $base $basePayload --windows-runtime
if ($LASTEXITCODE) { throw 'C05 assembly failed' }
py -3.12 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: --require-hashes --no-deps --target "$basePayload/vendor" -r "$base/distribution/requirements-desktop-consol05.txt"
if ($LASTEXITCODE) { throw 'C05 dependencies refused' }
py -3.12 $assemble $base $basePayload --seal
if ($LASTEXITCODE) { throw 'C05 payload sealing failed' }
$installer = Join-Path $repo 'distribution/consol06-installer.iss'
$generator = Join-Path $repo 'distribution/consol06_setup_inputs.py'
$versions = [ordered]@{'0.6.1'=$basePayload; '0.6.2'=$finalPayload}
foreach ($v in $versions.Keys) {
  $payload = $versions[$v]
  $inputs = Join-Path $root "inputs-$v"
  $out = Join-Path $root "out-$v"
  New-Item -Path $out -ItemType Directory | Out-Null
  py -3.12 $generator $payload $inputs $v
  if ($LASTEXITCODE) { throw "Payload validation failed ($v)" }
  & $iscc '/Qp' "/DBuildVersion=$v" "/DOutputPath=$out" "/DPayloadFiles=$inputs\payload-files.inc" "/DPayloadHashes=$inputs\payload-hashes.inc" $installer
  if ($LASTEXITCODE) { throw "Setup compilation failed ($v)" }
  $exe = Join-Path $out 'QryptPath-C06-Review-Setup.exe'
  $sbom = Get-ChildItem -LiteralPath $inputs -Filter '*.json'
  foreach ($file in @((Get-Item -LiteralPath $exe)) + @($sbom)) {
    Write-Host ($v + ' ' + $file.Name + ' SHA256 ' + (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)
  }
}
& "$repo/distribution/qualify_consol06_setup.ps1" -SetupV1 "$root/out-0.6.1/QryptPath-C06-Review-Setup.exe" -SetupV2 "$root/out-0.6.2/QryptPath-C06-Review-Setup.exe" -VersionV1 '0.6.1' -VersionV2 '0.6.2'
