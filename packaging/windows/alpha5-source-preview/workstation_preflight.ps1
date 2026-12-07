# QryptPath Alpha5.15 - read-only workstation preflight.
# No service, registry write, privilege elevation, download or installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TargetParent,
    [ValidateRange(1,4096)][int]$RequiredMiB=1024
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Test-OrdinaryLocalDirectory([string]$Path) {
    # Refuse UNC, device paths, relative paths and explicit traversal.
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path -match '(^|[\\/])\.\.([\\/]|$)') {
        throw 'local absolute path required'
    }
    $full=[IO.Path]::GetFullPath($Path)
    $current=[IO.DirectoryInfo]::new($full)
    while ($null -ne $current) {
        $current.Refresh()
        if (!$current.Exists -or ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'ordinary existing directory chain required'
        }
        $current=$current.Parent
    }
    return $full
}

function Get-PlatformSnapshot([string]$Parent) {
    $os=Get-CimInstance -ClassName Win32_OperatingSystem
    $cpu=@(Get-CimInstance -ClassName Win32_Processor)
    # Win32_Processor.Architecture 9 = x64; 12 = ARM64.
    $arch=@($cpu | ForEach-Object { [int]$_.Architecture } | Sort-Object -Unique)
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Parent))
    $vcr='not-observed'
    $key=$null;$hklm=$null
    try {
        $hklm=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
        $key=$hklm.OpenSubKey('SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64',$false)
        if ($null -ne $key -and $key.GetValue('Installed',0) -eq 1) {
            $v=[string]$key.GetValue('Version','')
            if ($v -match '^v?14\.\d+\.\d+(\.\d+)?$') { $vcr=$v }
        }
    } catch { $vcr='not-observed' }
    finally {
        if ($null -ne $key) { $key.Dispose() }
        if ($null -ne $hklm) { $hklm.Dispose() }
    }
    [pscustomobject]@{
        Version=[string]$os.Version;ProductType=[int]$os.ProductType
        Architectures=$arch;OS64=[Environment]::Is64BitOperatingSystem
        DriveType=[string]$drive.DriveType;FileSystem=$drive.DriveFormat
        AvailableBytes=[long]$drive.AvailableFreeSpace;VCRuntime=$vcr
    }
}

function Get-Admission([object]$Snapshot,[int]$NeedMiB) {
    $checks=[ordered]@{}
    $version=[version]$Snapshot.Version
    $checks['windows_workstation_10_or_later']=($version.Major -ge 10 -and $Snapshot.ProductType -eq 1)
    $checks['native_x64']=($Snapshot.OS64 -eq $true -and @($Snapshot.Architectures).Count -eq 1 -and $Snapshot.Architectures[0] -eq 9)
    $checks['local_fixed_ntfs']=($Snapshot.DriveType -eq 'Fixed' -and $Snapshot.FileSystem -eq 'NTFS')
    $checks['minimum_free_space']=($Snapshot.AvailableBytes -ge ([long]$NeedMiB*1MB))
    $checks['vc_x64_registry_observed']=($Snapshot.VCRuntime -match '^v?14\.\d+\.\d+(\.\d+)?$')
    $ok=($checks.Values -notcontains $false)
    [ordered]@{
        schema='qryptpath-alpha5-workstation-preflight-1'
        status=$(if ($ok) {'basic-checks-passed'} else {'blocked'})
        checks=$checks
        windows_version=$Snapshot.Version
        vc_runtime_registry_version=$Snapshot.VCRuntime
        required_mib=$NeedMiB
        available_mib=[math]::Floor($Snapshot.AvailableBytes/1MB)
        installation_authorized=$false
        package_verified=$false
        target_write_access_verified=$false
        native_loader_verified=$false
        clean_machine_qualified=$false
        system_modified=$false
    }
}

# Dot-sourcing exposes pure functions for tests without running preflight.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required' }
        $parent=Test-OrdinaryLocalDirectory $TargetParent
        $snapshot=Get-PlatformSnapshot $parent
        $result=Get-Admission $snapshot $RequiredMiB
        $result | ConvertTo-Json -Depth 4
        if ($result.status -ne 'basic-checks-passed') { exit 2 }
    } catch {
        [ordered]@{schema='qryptpath-alpha5-workstation-preflight-1';status='blocked';reason='prerequisite probe refused or unavailable';installation_authorized=$false;system_modified=$false} | ConvertTo-Json
        exit 2
    }
}
