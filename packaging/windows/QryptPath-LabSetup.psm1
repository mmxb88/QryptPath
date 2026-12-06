# Explicit first-run preparation on a trusted, already staged synthetic lab.
# Does not create Windows accounts, grant rights, install or start services.
Set-StrictMode -Version Latest
function Initialize-QryptPathLabStorage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$OwnerSid,
        [Parameter(Mandatory)][string]$ClientSid,
        [Parameter(Mandatory)][Security.SecureString]$AdminPassword,
        [Parameter(Mandatory)][Security.SecureString]$AnalystPassword,
        [switch]$AuthorizeSynthetic
    )
    if (-not $AuthorizeSynthetic) { throw 'Explicit synthetic authorization required' }
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated trusted operator required' }
    if ($Root -cnotmatch '\A[A-Z]:\\qp[0-9a-f]{10}\z') { throw 'Dedicated local lab root required' }
    foreach ($id in @($OwnerSid,$ClientSid)) {
        if ($id -cnotmatch '\AS-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\z' -or ([Security.Principal.SecurityIdentifier]::new($id)).Value -cne $id -or [uint64]($id.Split('-')[-1]) -lt 1000) { throw 'Invalid account SID' }
    }
    if ($OwnerSid -eq $ClientSid -or $identity.User.Value -in @($OwnerSid,$ClientSid)) { throw 'Distinct accounts required' }
    $owner=Get-LocalUser -SID $OwnerSid -ErrorAction Stop
    $client=Get-LocalUser -SID $ClientSid -ErrorAction Stop
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    if (-not $owner.Enabled -or -not $client.Enabled -or (Get-LocalGroupMember -Group $admins.Name | Where-Object { $_.SID.Value -in @($OwnerSid,$ClientSid) })) { throw 'Dedicated standard accounts required' }
    $server=Join-Path $Root 'server\QryptPath-MSP-Server.exe'
    foreach ($path in @($Root,(Join-Path $Root 'server'),$server)) {
        $item=Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point refused' }
    }
    if (-not (Test-Path -LiteralPath $server -PathType Leaf)) { throw 'Staged server required' }
    $private=Join-Path $Root 'private'
    if (Test-Path -LiteralPath $private) { throw 'Existing private storage refused' }
    # Conservative root ACL admission. No untrusted write, delete, owner or DACL rights.
    # Trusted operator must still verify staging provenance and effective token/group rights.
    $trusted=@($identity.User.Value,'S-1-5-18','S-1-5-32-544') | Select-Object -Unique
    $rootAcl=Get-Acl -LiteralPath $Root
    if (-not $rootAcl.AreAccessRulesProtected -or $rootAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Protected trusted root required' }
    $readMask=[int64][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [int64][Security.AccessControl.FileSystemRights]::Synchronize
    foreach ($rule in $rootAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or ($rule.IdentityReference.Value -notin $trusted -and ([int64]$rule.FileSystemRights -band (-bnot $readMask)) -ne 0)) { throw 'Unsafe root ACL refused' }
    }
    $a=$null;$b=$null;$ap=[IntPtr]::Zero;$bp=[IntPtr]::Zero
    try {
        $ap=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($AdminPassword)
        $bp=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($AnalystPassword)
        $a=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ap)
        $b=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($bp)
        if ($a -cnotmatch '\A[!-~]{24,128}\z' -or $b -cnotmatch '\A[!-~]{24,128}\z' -or $a -ceq $b) { throw 'Distinct printable synthetic credentials required' }
        New-Item -ItemType Directory -Path $private -ErrorAction Stop | Out-Null
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner($identity.User)
        $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        $rules=@{}
        foreach ($id in $trusted) { $rules[$id]=[Security.AccessControl.FileSystemRights]::FullControl }
        $rules[$OwnerSid]=[Security.AccessControl.FileSystemRights]::Modify
        foreach ($id in $rules.Keys) {
            $ace=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($id),$rules[$id],$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            $acl.AddAccessRule($ace)
        }
        Set-Acl -LiteralPath $private -AclObject $acl -ErrorAction Stop
        $actual=Get-Acl -LiteralPath $private
        $entries=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $identity.User.Value -or $entries.Count -ne $rules.Count) { throw 'Private ACL readback refused' }
        foreach ($entry in $entries) {
            $id=$entry.IdentityReference.Value
            if (-not $rules.ContainsKey($id) -or $entry.AccessControlType -ne 'Allow' -or $entry.IsInherited -or $entry.InheritanceFlags -ne $inherit -or $entry.PropagationFlags -ne 'None' -or [int64]$entry.FileSystemRights -ne ([int64]$rules[$id] -bor [int64][Security.AccessControl.FileSystemRights]::Synchronize)) { throw 'Private ACL readback refused' }
        }
        foreach ($pair in @(@('SYNTHETIC-ONLY','QryptPath disposable lab v2'),@('bootstrap.json',(@{admin_password=$a;analyst_password=$b}|ConvertTo-Json -Compress)))) {
            $stream=[IO.File]::Open((Join-Path $private $pair[0]),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try {
                $bytes=[Text.Encoding]::UTF8.GetBytes($pair[1])
                $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)
                [Array]::Clear($bytes,0,$bytes.Length)
            } finally { $stream.Dispose() }
        }
        [pscustomobject]@{Root=$Root;Private=$private;OwnerSid=$OwnerSid;ClientSid=$ClientSid;Name=('QryptPath-Lab-'+[Guid]::NewGuid().ToString('N').Substring(0,16));Pipe=('QryptPath-MSP-'+[Guid]::NewGuid().ToString('N'));Registered=$false;Started=$false}
    } finally {
        if ($ap -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ap) }
        if ($bp -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bp) }
        $a=$null;$b=$null
        # Managed strings cannot be reliably erased. Partial output remains isolated.
    }
}
Export-ModuleMember -Function Initialize-QryptPathLabStorage
