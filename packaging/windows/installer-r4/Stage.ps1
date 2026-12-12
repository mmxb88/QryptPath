param(
 [Parameter(Mandatory)][string]$PythonZip,
 [Parameter(Mandatory)][string]$Wheelhouse,
 [Parameter(Mandatory)][string]$Stage
)
$ErrorActionPreference='Stop'
if(Test-Path -LiteralPath $Stage){throw 'Fresh staging required'}
$Stage=[IO.Path]::GetFullPath($Stage)
if((Get-Item -LiteralPath $PythonZip).Length -ne 12663205 -or
   (Get-FileHash -LiteralPath $PythonZip).Hash.ToLowerInvariant() -ne '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964'){throw 'Runtime archive integrity'}
$wheels=[ordered]@{
 'cffi-2.1.1-cp314-cp314-win_amd64.whl'='3222ba5d678f80a030e6afbcc33dc1ae5cb45facabb61cee2c7016b8432fde48'
 'cryptography-51.0.1-cp311-abi3-win_amd64.whl'='4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854'
 'pycparser-3.12-py3-none-any.whl'='a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e'
}
foreach($n in $wheels.Keys){
 $f=Join-Path $Wheelhouse $n
 if((Get-FileHash -LiteralPath $f).Hash.ToLowerInvariant() -ne $wheels[$n]){throw 'Wheel integrity'}
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $PythonZip).Path,"$Stage\runtime")
foreach($n in $wheels.Keys){[IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath (Join-Path $Wheelhouse $n)).Path,"$Stage\vendor")}
[IO.File]::WriteAllLines("$Stage\runtime\python314._pth",@('python314.zip','.','..\vendor','..\app'),[Text.Encoding]::ASCII)
$root=(Resolve-Path "$PSScriptRoot\..\..\..").Path
New-Item -ItemType Directory "$Stage\app\qryptpath","$Stage\collector" | Out-Null
Copy-Item "$root\LICENSE" "$Stage\QRYPTPATH-LICENSE.txt"
Copy-Item "$root\collectors\msp_windows_certificates_v2.ps1" "$Stage\collector"
@'
import ast,shutil,sys
from pathlib import Path
src=Path(sys.argv[1])/ "qryptpath"
dst=Path(sys.argv[2])/"app"/"qryptpath"
queue=["__init__","offline_inventory_portable_r1","offline_inventory_cbom_r8","offline_pq_decisions_r9","offline_ssh_public_r9"]
seen=set()
while queue:
 n=queue.pop()
 if n in seen:continue
 seen.add(n)
 f=src/(n+".py")
 for r in ast.walk(ast.parse(f.read_text(encoding="utf-8-sig"))):
  if isinstance(r,ast.ImportFrom) and r.level==1 and r.module:
   m=r.module.split(".")[0]
   if (src/(m+".py")).is_file():queue.append(m)
 shutil.copyfile(f,dst/f.name)
print("modules",len(seen))
'@ | & "$Stage\runtime\python.exe" -I -B - $root $Stage
if($LASTEXITCODE){throw 'Application dependency closure'}

New-Item -ItemType Directory "$Stage\scheduler"|Out-Null
Copy-Item "$PSScriptRoot\Run-Inventory.ps1","$PSScriptRoot\Schedule.ps1" "$Stage\scheduler"