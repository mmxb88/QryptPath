# Convert directory template objects to minimal, pseudonymous policy metadata.
# This function does not query a directory, access a key, or export ACLs.
function Convert-QryptPathTemplate {
    param([Parameter(Mandatory)]$Template)
    $guid=[guid]$Template.ObjectGUID
    if ($guid -eq [guid]::Empty) {throw 'Missing template identity'}
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$id=([BitConverter]::ToString($hash.ComputeHash($guid.ToByteArray()))).Replace('-','').ToLowerInvariant()}
    finally {$hash.Dispose()}
    $size=$null;$version=$null;$algorithm=$null;$digest=$null
    if ($null -ne $Template.'msPKI-Minimal-Key-Size') {$size=[int]$Template.'msPKI-Minimal-Key-Size'}
    if ($null -ne $Template.'msPKI-Template-Schema-Version') {$version=[int]$Template.'msPKI-Template-Schema-Version'}
    # Only inspect exact typed triples in the CNG policy representation.
    # OID-only legacy values and unknown representations stay unknown.
    if ($version -in @(3,4)) {
        $values=@($Template.'msPKI-RA-Application-Policies' | Where-Object {$null -ne $_})
        if ($values.Count -eq 1 -and ([string]$values[0]).Length -le 32768) {
            $parts=([string]$values[0]).Split([char]96)
            if ($parts.Count -ge 4 -and $parts[-1] -eq '' -and ($parts.Count-1)%3 -eq 0) {
                $seen=@{}
                for ($i=0;$i -lt $parts.Count-1;$i+=3) {
                    $name=$parts[$i];$type=$parts[$i+1];$value=$parts[$i+2]
                    if ($seen.ContainsKey($name)) {throw 'Duplicate policy property'}
                    $seen[$name]=$true
                    if ($name -ceq 'msPKI-Asymmetric-Algorithm' -and $type -ceq 'PZPWSTR') {
                        if ($value -cmatch '^(RSA|DH|DS|ECDSA_P(256|384|521)|ECDH_P(256|384|521))$') {$algorithm=$value}
                    }
                    if ($name -ceq 'msPKI-Hash-Algorithm' -and $type -ceq 'PZPWSTR') {
                        if ($value -cmatch '^(SHA1|SHA256|SHA384|SHA512|MD5)$') {$digest=$value}
                    }
                }
            }
        }
    }
    [ordered]@{template_id=$id;schema_version=$version;minimum_key_bits=$size;asymmetric_algorithm=$algorithm;request_hash=$digest}
}
