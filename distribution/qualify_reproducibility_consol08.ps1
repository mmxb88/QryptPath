# Disposable Windows runner only. No external publication or Authenticode signing.
param(
  [Parameter(Mandatory=$true)][string]$AssemblyA,
  [Parameter(Mandatory=$true)][string]$Iscc,
  [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version,
  [string]$Installer,
  [ValidatePattern('^[A-Za-z0-9_.-]+\.exe$')][string]$ExeName = 'QryptPath-C06-Review-Setup.exe'
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'mmxb88/QryptPath') {
  throw 'Authorized Windows runner only'
}
# Invoke after AssemblyA has been assembled, normalized and sealed. The caller
# must verify the pinned compiler source and Authenticode publisher first, as C06 did.
$repo = $env:GITHUB_WORKSPACE
$assembler = Join-Path $repo 'distribution/assemble_desktop_consol05.py'
$normalizer = Join-Path $repo 'distribution/normalize_vendor_consol07.py'
$requirements = Join-Path $repo 'distribution/requirements-desktop-consol05.txt'
$generator = Join-Path $repo 'distribution/consol08_setup_inputs.py'
if (!$Installer) { $Installer = Join-Path $repo 'distribution/consol08-installer.iss' }
$work = Join-Path $env:RUNNER_TEMP ('qp c08 repro-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $work -ItemType Directory | Out-Null
$AssemblyB = Join-Path $work 'assembly with independent path'
py -3.12 -VV
if ($LASTEXITCODE) { throw 'Python probe failed' }
py -3.12 -m pip --version
if ($LASTEXITCODE) { throw 'pip probe failed' }
Write-Host ("ISCC SHA256=" + (Get-FileHash -LiteralPath $Iscc -Algorithm SHA256).Hash)
py -3.12 $assembler $repo $AssemblyB --windows-runtime
if ($LASTEXITCODE) { throw 'Second assembly failed' }
py -3.12 -m pip install --disable-pip-version-check --no-compile --only-binary=:all: --require-hashes --no-deps --target "$AssemblyB/vendor" -r $requirements
if ($LASTEXITCODE) { throw 'Second dependency load refused' }
py -3.12 $normalizer $AssemblyB
if ($LASTEXITCODE) { throw 'Second launcher normalization refused' }
py -3.12 "$repo/distribution/omit_darkgarden_consol08.py" $AssemblyB
if ($LASTEXITCODE) { throw 'Second font normalization refused' }
py -3.12 $assembler $repo $AssemblyB --seal
if ($LASTEXITCODE) { throw 'Second payload sealing failed' }

$hashes = @()
$manifestHashes = @()
foreach ($suffix in @('A','B')) {
  $payload = if ($suffix -eq 'A') { $AssemblyA } else { $AssemblyB }
  $inputDir = Join-Path $work "inputs-$suffix"
  $outDir = Join-Path $work "out-$suffix"
  New-Item -Path $outDir -ItemType Directory | Out-Null
  # C06 generator validates every exact file and hash against the manifest,
  # rejects any extra entries, and emits Inno inputs from the verified tree.
  py -3.12 $generator $payload $inputDir $Version
  if ($LASTEXITCODE) { throw "Manifest verification refused assembly $suffix" }
  $manifest = Get-FileHash -LiteralPath (Join-Path $payload 'payload-sha256.json') -Algorithm SHA256
  $manifestHashes += $manifest.Hash
  Write-Host "Payload-$suffix manifest SHA256=$($manifest.Hash)"
  if ($manifestHashes.Count -eq 2 -and $manifestHashes[0] -ne $manifestHashes[1]) {
    throw 'Payload byte reproducibility failed (manifests differ)'
  }
  & $Iscc '/Qp' "/DBuildVersion=$Version" "/DOutputPath=$outDir" "/DPayloadFiles=$inputDir\payload-files.inc" "/DPayloadHashes=$inputDir\payload-hashes.inc" "/DOwnedEntries=$inputDir\owned-entries.inc" $Installer
  if ($LASTEXITCODE) { throw "Setup compilation failed at $suffix" }
  $exe = Join-Path $outDir $ExeName
  $signature = Get-AuthenticodeSignature -LiteralPath $exe
  if ($signature.Status -ne 'NotSigned') { throw "Expected unsigned Setup ($suffix)" }
  $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
  $hashes += $hash
  Write-Host "Unsigned Setup-$suffix SHA256=$hash"
  if ($suffix -eq 'A') { Start-Sleep -Seconds 3 }
}
Write-Host 'PAYLOAD_REPRODUCIBLE=PASS (two verified file trees)'
if ($hashes[0] -eq $hashes[1]) {
  Write-Host 'UNSIGNED_SETUP_REPRODUCIBLE=PASS (this runner/toolchain pair only)'
} else {
  Write-Host 'UNSIGNED_SETUP_REPRODUCIBLE=FAIL (raw EXE bytes differ; do not infer Setup reproducibility from payload)'
  throw 'Unsigned Setup reproducibility unresolved'
}
