param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference='Stop'
$setupSha='bf7791dcaacdfc7da3c9300c8203be9eb5564df9fe6c16906ee6b2dd7c575eab'
if((Get-FileHash -LiteralPath $Setup).Hash -ine $setupSha){throw 'Setup integrity'}
$local=[Environment]::GetFolderPath('LocalApplicationData')
$lab=Join-Path $local 'QryptPath-Installer-R8-Lab'
$renamed=Join-Path $local 'QryptPath-Installer-R8-Lab-Renamed'
$alias=Join-Path $local 'QryptPath-Installer-R8-Lab-Junction'
foreach($p in $lab,$renamed,$alias){if(Test-Path -LiteralPath $p){throw 'Fresh lab required'}}
$checks=[ordered]@{}
function Exe($p,$arg,$code){
 $x=Start-Process -FilePath $p -ArgumentList $arg -WindowStyle Hidden -PassThru
 try{if(!$x.WaitForExit(75000)){if(!$x.HasExited){$x.Kill()};throw "Process deadline $arg"};if($x.ExitCode -ne $code){throw "Exit $($x.ExitCode), expected $code ($arg)"}}
 finally{$x.Dispose()}
}
function AppProbe($root,$shouldOpen){
 $expectedDashboard=if($shouldOpen){0}else{6}
 $expectedPy=if($shouldOpen){0}else{4}
 Exe "$root\app\QryptPath Dashboard.exe" '--lab-gate-probe' $expectedDashboard
 $result=& "$root\app\runtime\python.exe" -I -B -m qryptpath.offline_inventory_portable_r1
 if($LASTEXITCODE -ne $expectedPy){throw "Inventory exit $LASTEXITCODE, expected $expectedPy"}
 if($shouldOpen){$o=$result|ConvertFrom-Json;if($o.unique -ne 91 -or $o.latest_sequence -ne 1){throw 'Wrong isolated database'}}
}
$gateName='.qryptpath-update-r7.lock'
$idName='.qryptpath-update-r12.id'
Exe $Setup '--lab-install' 0
Exe $Setup '--lab-first-scan' 0
AppProbe $lab $true
$checks['exact_Setup_provisions_real_lock_identity_and_both_clients_admit']=$true
$protect=@((Get-FileHash -LiteralPath "$lab\app-data\inventory-r3.sqlite3","$lab\app-data\secure-key.dpapi").Hash)
if((Resolve-Path -LiteralPath $lab).Path -ine $lab -or (Get-Item -LiteralPath $lab).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe rename'}
Move-Item -LiteralPath $lab -Destination $renamed
AppProbe $renamed $true
$checks['simple_root_rename_preserves_correct_identity']=$true
# A normal reader without an identity record is never a legacy fallback.
Move-Item -LiteralPath "$renamed\$idName" -Destination "$renamed\$idName.test-held"
try{AppProbe $renamed $false}finally{Move-Item -LiteralPath "$renamed\$idName.test-held" -Destination "$renamed\$idName"}
$checks['missing_legacy_profile_is_not_permissive']=$true
$marker=Join-Path $renamed 'transition.pending'
[IO.File]::WriteAllBytes($marker,[byte[]]@(42))
try{AppProbe $renamed $false;if(([IO.File]::ReadAllBytes($marker)-join ',') -ne '42'){throw 'Marker altered'}}
finally{if((Resolve-Path -LiteralPath $marker).Path -ine $marker){throw 'Marker escaped'};[IO.File]::Delete($marker)}
$checks['renamed_root_still_refuses_incomplete_transition']=$true
$gate=Join-Path $renamed $gateName
$link=Join-Path $renamed 'gate-test-link'
New-Item -ItemType HardLink -Path $link -Target $gate|Out-Null
try{AppProbe $renamed $false}finally{[IO.File]::Delete($link)}
$checks['both_clients_refuse_hard_link_count']=$true
$heldName="$gate.test-original"
Move-Item -LiteralPath $gate -Destination $heldName
[IO.File]::WriteAllBytes($gate,[byte[]]@())
try{AppProbe $renamed $false}finally{[IO.File]::Delete($gate);Move-Item -LiteralPath $heldName -Destination $gate}
$checks['both_clients_refuse_different_empty_lock']=$true
New-Item -ItemType Junction -Path $alias -Target $renamed|Out-Null
try{AppProbe $alias $false}finally{
 if(!((Get-Item -LiteralPath $alias -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Not the test junction'}
 [IO.Directory]::Delete($alias,$false)
}
$checks['both_clients_refuse_junction_in_ancestry']=$true
AppProbe $renamed $true
if((Resolve-Path -LiteralPath $renamed).Path -ine $renamed -or (Get-Item -LiteralPath $renamed).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Lab renamed again'}
Move-Item -LiteralPath $renamed -Destination $lab
Exe $Setup '--lab-uninstall' 0
if(Compare-Object $protect @((Get-FileHash -LiteralPath "$lab\app-data\inventory-r3.sqlite3","$lab\app-data\secure-key.dpapi").Hash)){throw 'Ledger bytes changed'}
$checks['encrypted_inventory_preserved_after_native_removal']=$true
[ordered]@{utc=[datetime]::UtcNow.ToString('o');platform='Windows 10';checks=$checks;assertion_count=$checks.Count;setup_sha256=$setupSha;interactive_ui=$false;registered_tasks_changed=$false;power_loss_qualified=$false;malicious_admin_protection=$false}|ConvertTo-Json -Depth 4 -Compress
