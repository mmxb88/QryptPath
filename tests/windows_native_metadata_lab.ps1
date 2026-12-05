# Synthetic native Windows X509Store laboratory; no real stores accessed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../collectors/windows-cert-metadata.ps1')
$name = 'QryptPath-Lab-' + [Guid]::NewGuid().ToString('N')
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new($name, 'CurrentUser')
$certs = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
function Require($condition, $reason) {
    if (-not $condition) { throw $reason }
}
try {
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    Require ($store.Certificates.Count -eq 0) 'Fresh isolated store required'
    $now = [DateTimeOffset]::UtcNow
    foreach ($i in 1,2,3) {
        if ($i -le 2) {
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                "CN=QryptPath fictional RSA $i", $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } else {
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=QryptPath fictional EC', $ec,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        }
        $private = $req.CreateSelfSigned($now.AddMinutes(-1), $now.AddDays(1))
        try {
            $public = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                $private.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
            [void]$certs.Add($public)
            Require (-not $public.HasPrivateKey) 'Public certificate only'
            $store.Add($public)
        } finally { $private.Dispose() }
    }
    $store.Close()
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
                [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
    $snapshot = $store.Certificates
    try {
        Require ($snapshot.Count -eq 3) 'Native store count'
        # Label is a synthetic parser fixture, NOT an observation of the My store.
        $report = Convert-QryptPathCertificateMetadata -Certificates $snapshot -Location CurrentUser -Store My
        Require ($report.total -eq 3 -and $report.rows.Count -eq 2) 'Aggregation'
        Require ((@($report.rows | Where-Object {$_.count -eq 2})).Count -eq 1) 'Duplicate algorithm aggregation'
        $json = $report | ConvertTo-Json -Depth 5 -Compress
        Require ($json -notmatch 'fictional|thumbprint|subject|issuer|private') 'Metadata minimization'
        $empty = Convert-QryptPathCertificateMetadata -Certificates ([System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()) -Location CurrentUser -Store My
        Require ($empty.total -eq 0 -and $empty.rows.Count -eq 0) 'Empty collection'
        $denied = $false
        try { & (Join-Path $PSScriptRoot '../collectors/windows-cert-inventory.ps1') -Location CurrentUser -Store My }
        catch { $denied = $_.Exception.Message -match 'Explicit authorization required' }
        Require $denied 'Missing authorization must deny before opening a store'
        $denied = $false
        try { & (Join-Path $PSScriptRoot '../collectors/windows-cert-inventory.ps1') -Location CurrentUser -Store $name -Authorized }
        catch { $denied = $true }
        Require $denied 'Custom store denied by public interface'
        [IO.File]::WriteAllText((Join-Path $env:RUNNER_TEMP 'qryptpath-synthetic-windows.json'),$json)
        Write-Output 'WINDOWS_NATIVE_CHECKS 6'
    } finally { foreach ($c in $snapshot) { $c.Dispose() } }
} finally {
    $store.Close()
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor
                    [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        foreach ($c in $certs) { $store.Remove($c) }
        Require ($store.Certificates.Count -eq 0) 'Fixture cleanup failed'
    } finally {
        $store.Dispose()
        foreach ($c in $certs) { $c.Dispose() }
        $rsa.Dispose()
        $ec.Dispose()
    }
}
