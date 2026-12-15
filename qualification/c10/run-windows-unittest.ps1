param([Parameter(Mandatory)][string]$Python, [Parameter(Mandatory)][string]$ModuleManifest)
$ErrorActionPreference = 'Stop'
$modules = @(Get-Content -LiteralPath $ModuleManifest)
if(!$modules.Count -or @($modules | Where-Object {$_ -cnotmatch '^test_[A-Za-z0-9_]+$'}).Count){throw 'Invalid qualification module manifest'}
if(@($modules | Sort-Object -Unique).Count -ne $modules.Count){throw 'Duplicate qualification module'}
foreach($module in $modules){
 Write-Output "C10_WINDOWS_MODULE_BEGIN $module"
 & $Python '-B' '-m' 'unittest' '-v' $module
 if($LASTEXITCODE -ne 0){throw "Qualification module failed: $module ($LASTEXITCODE)"}
 Write-Output "C10_WINDOWS_MODULE_PASS $module"
}
