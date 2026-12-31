<#
.SYNOPSIS
    Offline signing & verification template for a4sx Mesh Windows binaries and installer
    using Microsoft Artifact Signing (Trusted Signing) or signtool.exe with RFC 3161 timestamping.

.DESCRIPTION
    Supports two signing backends (zero hardcoded secrets, certificates, or passwords):
      - Tool 'sign'     : Microsoft Sign CLI (`sign.exe code trusted-signing`) -- recommended for
                          Azure OIDC / Managed Identity / Workload Identity in CI.
      - Tool 'signtool' : Windows SDK `signtool.exe sign` using Artifact Signing dlib
                          (-DlibPath + -DmdfPath) or a certificate store thumbprint (-CertThumbprint).

    Always timestamps with RFC 3161 (default: http://timestamp.acs.microsoft.com) using SHA-256.

    IMPORTANT SIGNING ORDER:
      1. Sign all 4 inner release .exe binaries FIRST (a4sx.exe, a4sx-ipc-proxy.exe,
         a4sx-watchdog.exe, a4sx-mesh.exe).
      2. Run tools/build_windows_installer.sh AFTER signing inner binaries so the embedded
         desktop-install.json digests and VerifyInstalledHashes match the signed binaries.
      3. Sign the compiled a4sx-mesh-<ver>-windows-x64-setup.exe.
      4. Verify signatures with -VerifyOnly (and tools/verify_authenticode.py).

    Security invariants:
      - Zero hardcoded credentials, tenant IDs, account names, or certificate thumbprints.
      - Refuses to run when A4SX_RELEASE_KEY or A4SX_RELEASE_SIGN is set (manifest key isolation).
      - Refuses UNC/device paths (\\, //, \??\) and non-PE files.
      - Validates Artifact Signing endpoint against https://<region>.codesigning.azure.net.
      - Validates RFC 3161 timestamp URL against http(s)://timestamp.acs.microsoft.com.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\sign-installer.ps1 `
        -Files D:\out\a4sx-mesh-0.1.6-windows-x64-setup.exe -VerifyOnly

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\sign-installer.ps1 `
        -Files D:\out\a4sx-mesh-0.1.6-windows-x64-setup.exe `
        -Tool sign `
        -Endpoint https://weu.codesigning.azure.net `
        -Account my-artifact-signing-account `
        -CertProfile my-cert-profile `
        -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,

    [Parameter(Mandatory = $false)]
    [ValidateSet('sign', 'signtool')]
    [string]$Tool = 'sign',

    [Parameter(Mandatory = $false)]
    [string]$ToolPath = '',

    [Parameter(Mandatory = $false)]
    [string]$Endpoint = $env:AZURE_ARTIFACT_SIGNING_ENDPOINT,

    [Parameter(Mandatory = $false)]
    [string]$Account = $env:AZURE_ARTIFACT_SIGNING_ACCOUNT,

    [Parameter(Mandatory = $false)]
    [string]$CertProfile = $env:AZURE_ARTIFACT_SIGNING_CERT_PROFILE,

    [Parameter(Mandatory = $false)]
    [string]$DlibPath = '',

    [Parameter(Mandatory = $false)]
    [string]$DmdfPath = '',

    [Parameter(Mandatory = $false)]
    [string]$CertThumbprint = '',

    [Parameter(Mandatory = $false)]
    [string]$TimestampUrl = 'http://timestamp.acs.microsoft.com',

    [Parameter(Mandatory = $false)]
    [ValidateSet('SHA256', 'SHA384', 'SHA512')]
    [string]$Digest = 'SHA256',

    [Parameter(Mandatory = $false)]
    [string]$Description = 'a4sx Mesh',

    [Parameter(Mandatory = $false)]
    [string]$DescriptionUrl = 'https://a4sx.crossvault.de',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerSubject = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerCN = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerO = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerC = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerST = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerSerial = '',

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-Refused {
    param([string]$Message)
    Write-Error "sign-installer: refused: $Message" -ErrorAction Continue
    exit 2
}

# Key-boundary isolation: never share the #2817 manifest signing key environment.
foreach ($forbiddenEnv in @('A4SX_RELEASE_KEY', 'A4SX_RELEASE_SIGN')) {
    $val = [Environment]::GetEnvironmentVariable($forbiddenEnv)
    if (-not [string]::IsNullOrEmpty($val)) {
        Stop-Refused "environment variable $forbiddenEnv is set; keep manifest keys isolated from Authenticode signing"
    }
}

if ($DryRun) {
    foreach ($secretEnv in @('AZURE_CLIENT_SECRET', 'AZURE_CLIENT_CERTIFICATE_PASSWORD', 'AZURE_ACCESS_TOKEN')) {
        $val = [Environment]::GetEnvironmentVariable($secretEnv)
        if (-not [string]::IsNullOrEmpty($val)) {
            Stop-Refused "sensitive credential env var $secretEnv must not be set during -DryRun"
        }
    }
}

function Assert-SafeLocalPath {
    param([string]$RawPath, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($RawPath)) {
        Stop-Refused "$Label is empty"
    }
    if ($RawPath.Contains("`0")) {
        Stop-Refused "$Label contains NUL byte"
    }
    if ($RawPath.StartsWith('\\') -or $RawPath.StartsWith('//') -or $RawPath.StartsWith('\??\') -or $RawPath.StartsWith('/??/')) {
        Stop-Refused "$Label must not be a UNC or Windows device path"
    }
}

function Test-PEHeader {
    param([string]$Path)
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        if ($fs.Length -lt 68) { return $false }
        $dos = New-Object byte[] 64
        if ($fs.Read($dos, 0, 64) -lt 64) { return $false }
        if ($dos[0] -ne 0x4D -or $dos[1] -ne 0x5A) { return $false }
        $peOffset = [System.BitConverter]::ToUInt32($dos, 0x3C)
        if ($peOffset -lt 0x40 -or ([int64]$peOffset + 4) -gt $fs.Length) { return $false }
        [void]$fs.Seek([int64]$peOffset, [System.IO.SeekOrigin]::Begin)
        $sig = New-Object byte[] 4
        if ($fs.Read($sig, 0, 4) -lt 4) { return $false }
        return ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0 -and $sig[3] -eq 0)
    }
    finally {
        $fs.Dispose()
    }
}

function Test-EndpointUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    try {
        $u = [System.Uri]$Url
    }
    catch {
        return $false
    }
    if ($u.Scheme -ne 'https') { return $false }
    if (-not [string]::IsNullOrEmpty($u.UserInfo)) { return $false }
    if ($u.PathAndQuery -ne '/' -and $u.PathAndQuery -ne '') { return $false }
    if (-not [string]::IsNullOrEmpty($u.Fragment)) { return $false }
    if (-not $u.IsDefaultPort) { return $false }
    return ($u.Host -match '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.codesigning\.azure\.net$')
}

function Test-TimestampServerUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    try {
        $u = [System.Uri]$Url
    }
    catch {
        return $false
    }
    if ($u.Scheme -ne 'http' -and $u.Scheme -ne 'https') { return $false }
    if (-not [string]::IsNullOrEmpty($u.UserInfo)) { return $false }
    if ($u.PathAndQuery -ne '/' -and $u.PathAndQuery -ne '') { return $false }
    if (-not [string]::IsNullOrEmpty($u.Fragment)) { return $false }
    if (-not $u.IsDefaultPort) { return $false }
    return ($u.Host.Equals('timestamp.acs.microsoft.com', [System.StringComparison]::OrdinalIgnoreCase))
}

function Test-Identifier {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value -match '^[A-Za-z0-9][A-Za-z0-9-]{1,62}[A-Za-z0-9]$')
}

function Test-DescriptionUrl {
    param([string]$Url)
    if ([string]::IsNullOrEmpty($Url)) { return $false }
    if ($Url -ne $Url.Trim()) { return $false }
    if ($Url.StartsWith('-') -or $Url.StartsWith('@')) { return $false }
    if ($Url.Contains('\')) { return $false }
    if ($Url -match '[\x00-\x1F\x7F\s]') { return $false }
    $u = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$u)) {
        return $false
    }
    if ($u.Scheme -ne 'https') { return $false }
    if ([string]::IsNullOrWhiteSpace($u.Host)) { return $false }
    if (-not [string]::IsNullOrEmpty($u.UserInfo)) { return $false }
    return $true
}

function Format-WindowsCommandLineArg {
    param([string]$Arg)
    if ($Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $esc = $Arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1'
    return '"' + $esc + '"'
}

function ConvertFrom-X500DN {
    param([string]$DistinguishedName)
    $result = @{}
    $duplicates = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) {
        return [pscustomobject]@{ Fields = $result; Duplicates = $duplicates.ToArray(); Valid = $false }
    }
    $len = $DistinguishedName.Length
    $i = 0
    while ($i -lt $len) {
        while ($i -lt $len -and [char]::IsWhiteSpace($DistinguishedName[$i])) { $i++ }
        if ($i -ge $len) { break }
        $keyStart = $i
        while ($i -lt $len -and $DistinguishedName[$i] -ne '=' -and $DistinguishedName[$i] -ne ',') { $i++ }
        if ($i -ge $len -or $DistinguishedName[$i] -ne '=') {
            return [pscustomobject]@{ Fields = $result; Duplicates = $duplicates.ToArray(); Valid = $false }
        }
        $rawKey = $DistinguishedName.Substring($keyStart, $i - $keyStart).Trim().ToUpperInvariant()
        if ([string]::IsNullOrEmpty($rawKey)) {
            return [pscustomobject]@{ Fields = $result; Duplicates = $duplicates.ToArray(); Valid = $false }
        }
        $key = switch ($rawKey) {
            'ST' { 'S' }
            'OID.2.5.4.5' { 'SERIALNUMBER' }
            default { $rawKey }
        }
        $i++ # skip '='
        while ($i -lt $len -and [char]::IsWhiteSpace($DistinguishedName[$i])) { $i++ }
        $sb = New-Object System.Text.StringBuilder
        $inQuotes = $false
        $sawClosingQuote = $false
        if ($i -lt $len -and $DistinguishedName[$i] -eq '"') {
            $inQuotes = $true
            $i++
            while ($i -lt $len) {
                $ch = $DistinguishedName[$i]
                if ($ch -eq '"' -and ($i + 1) -lt $len -and $DistinguishedName[$i + 1] -eq '"') {
                    [void]$sb.Append('"')
                    $i += 2
                    continue
                }
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($DistinguishedName[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq '"') {
                    $inQuotes = $false
                    $sawClosingQuote = $true
                    $i++
                    break
                }
                [void]$sb.Append($ch)
                $i++
            }
            if ($inQuotes -or -not $sawClosingQuote) {
                return [pscustomobject]@{ Fields = $result; Duplicates = $duplicates.ToArray(); Valid = $false }
            }
            while ($i -lt $len -and [char]::IsWhiteSpace($DistinguishedName[$i])) { $i++ }
            if ($i -lt $len -and $DistinguishedName[$i] -ne ',') {
                return [pscustomobject]@{ Fields = $result; Duplicates = $duplicates.ToArray(); Valid = $false }
            }
        }
        else {
            while ($i -lt $len) {
                $ch = $DistinguishedName[$i]
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($DistinguishedName[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq ',') { break }
                [void]$sb.Append($ch)
                $i++
            }
        }
        $val = $sb.ToString().Trim()
        if ($i -lt $len -and $DistinguishedName[$i] -eq ',') { $i++ }
        if ($result.ContainsKey($key)) {
            $duplicates.Add($key)
        }
        else {
            $result[$key] = $val
        }
    }
    return [pscustomobject]@{
        Fields     = $result
        Duplicates = $duplicates.ToArray()
        Valid      = ($result.Count -gt 0 -and $duplicates.Count -eq 0)
    }
}

function Test-SignerIdentity {
    param(
        [string]$ActualSubject,
        [hashtable]$ExpectedFields
    )
    $errors = New-Object System.Collections.Generic.List[string]
    $parsed = ConvertFrom-X500DN -DistinguishedName $ActualSubject
    if (-not $parsed.Valid) {
        $errors.Add("invalid or ambiguous signer subject DN: '$ActualSubject'")
        return [pscustomobject]@{ Match = $false; Errors = $errors.ToArray() }
    }
    foreach ($req in @('O', 'S', 'C', 'SERIALNUMBER')) {
        if (-not $ExpectedFields.ContainsKey($req) -or [string]::IsNullOrWhiteSpace([string]$ExpectedFields[$req])) {
            $errors.Add("expected signer identity is missing required field '$req'")
        }
    }
    if ($errors.Count -gt 0) {
        return [pscustomobject]@{ Match = $false; Errors = $errors.ToArray() }
    }
    foreach ($key in $ExpectedFields.Keys) {
        $want = ([string]$ExpectedFields[$key]).Trim()
        if (-not $parsed.Fields.ContainsKey($key)) {
            $errors.Add("signer DN missing field '$key' (expected '$want')")
            continue
        }
        $got = ([string]$parsed.Fields[$key]).Trim()
        $cmp = if ($key -eq 'C') { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
        if (-not $got.Equals($want, $cmp)) {
            $errors.Add("signer DN field '$key' mismatch: got '$got', expected '$want'")
        }
    }
    foreach ($idKey in @('O', 'S', 'C', 'SERIALNUMBER')) {
        if ($parsed.Fields.ContainsKey($idKey) -and -not $ExpectedFields.ContainsKey($idKey)) {
            $errors.Add("signer DN contains unexpected identity field '$idKey'='$($parsed.Fields[$idKey])'")
        }
    }
    return [pscustomobject]@{ Match = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function Build-ExpectedSignerFields {
    param(
        [string]$Subject,
        [string]$CN,
        [string]$O,
        [string]$C,
        [string]$ST,
        [string]$Serial
    )
    $anySet = (
        -not [string]::IsNullOrWhiteSpace($Subject) -or
        -not [string]::IsNullOrWhiteSpace($CN) -or
        -not [string]::IsNullOrWhiteSpace($O) -or
        -not [string]::IsNullOrWhiteSpace($C) -or
        -not [string]::IsNullOrWhiteSpace($ST) -or
        -not [string]::IsNullOrWhiteSpace($Serial)
    )
    if (-not $anySet) {
        return $null
    }
    $fields = @{}
    if (-not [string]::IsNullOrWhiteSpace($Subject)) {
        $parsed = ConvertFrom-X500DN -DistinguishedName $Subject
        if (-not $parsed.Valid) {
            Stop-Refused "-ExpectedSignerSubject is not a valid unambiguous X.500 DN"
        }
        foreach ($k in $parsed.Fields.Keys) {
            $fields[$k] = $parsed.Fields[$k]
        }
    }
    $overrides = @{
        'CN'           = $CN
        'O'            = $O
        'C'            = $C
        'S'            = $ST
        'SERIALNUMBER' = $Serial
    }
    foreach ($k in $overrides.Keys) {
        $v = $overrides[$k]
        if (-not [string]::IsNullOrWhiteSpace($v)) {
            $vt = $v.Trim()
            if ($fields.ContainsKey($k)) {
                $cmp = if ($k -eq 'C') { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
                if (-not ([string]$fields[$k]).Equals($vt, $cmp)) {
                    Stop-Refused "conflicting expected signer field '$k': '$($fields[$k])' vs '$vt'"
                }
            }
            $fields[$k] = $vt
        }
    }
    foreach ($req in @('O', 'S', 'C', 'SERIALNUMBER')) {
        if (-not $fields.ContainsKey($req) -or [string]::IsNullOrWhiteSpace([string]$fields[$req])) {
            Stop-Refused "expected signer identity must include all publisher fields (O, S/ST, C, SERIALNUMBER); missing '$req'"
        }
    }
    return $fields
}

function Resolve-SigningTool {
    param(
        [string]$ToolKind,
        [string]$ExplicitPath
    )
    $exeLeaf = if ($ToolKind -eq 'sign') { 'sign.exe' } else { 'signtool.exe' }
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        Assert-SafeLocalPath -RawPath $ExplicitPath -Label '-ToolPath'
        if (-not $ExplicitPath.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-Refused '-ToolPath must be an .exe executable'
        }
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            Stop-Refused "-ToolPath not found: $ExplicitPath"
        }
        $full = (Resolve-Path -LiteralPath $ExplicitPath).ProviderPath
        if (-not (Test-PEHeader -Path $full)) {
            Stop-Refused "-ToolPath is not a valid Windows PE executable: $full"
        }
        return $full
    }
    $cmd = Get-Command -Name $exeLeaf -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { -not [string]::IsNullOrEmpty($_.Source) -and $_.Source.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -First 1
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf) -and (Test-PEHeader -Path $cmd.Source)) {
        return $cmd.Source
    }
    if ($ToolKind -eq 'signtool' -and -not [string]::IsNullOrEmpty(${env:ProgramFiles(x86)})) {
        $kitsBin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kitsBin -PathType Container) {
            $sdkCand = Get-ChildItem -LiteralPath $kitsBin -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
                Sort-Object { [version]$_.Name } -Descending |
                ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
                Where-Object { (Test-Path -LiteralPath $_ -PathType Leaf) -and (Test-PEHeader -Path $_) } |
                Select-Object -First 1
            if ($null -ne $sdkCand) {
                return $sdkCand
            }
        }
    }
    Stop-Refused "$exeLeaf not found in PATH (or Windows SDK bin for signtool.exe); install Microsoft Sign CLI or Windows SDK signtool.exe"
}

function Invoke-VerifyOnly {
    param(
        [string[]]$TargetPaths,
        [hashtable]$ExpectedSignerFields = $null
    )
    $allValid = $true
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($p in $TargetPaths) {
        $sha = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        $signerSubj = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        $signerIss  = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Issuer } else { '' }
        $tsSubj     = if ($null -ne $sig.TimeStamperCertificate) { $sig.TimeStamperCertificate.Subject } else { '' }
        $signerMatch = $true
        $signerErrors = @()
        if ($null -ne $ExpectedSignerFields) {
            if ($null -eq $sig.SignerCertificate) {
                $signerMatch = $false
                $signerErrors = @('missing signer certificate')
            }
            else {
                $idCheck = Test-SignerIdentity -ActualSubject $signerSubj -ExpectedFields $ExpectedSignerFields
                $signerMatch = $idCheck.Match
                $signerErrors = $idCheck.Errors
            }
        }
        $ok = (
            $sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid -and
            $null -ne $sig.TimeStamperCertificate -and
            $signerMatch
        )
        if (-not $ok) { $allValid = $false }
        $results.Add([ordered]@{
            file                   = $p
            sha256                 = $sha
            status                 = [string]$sig.Status
            status_message         = [string]$sig.StatusMessage
            signer_subject         = $signerSubj
            signer_issuer          = $signerIss
            timestamp_subject      = $tsSubj
            signer_identity_match  = $signerMatch
            signer_identity_errors = $signerErrors
            valid_timestamped      = $ok
        })
    }
    Write-Output ($results | ConvertTo-Json -Depth 4)
    if (-not $allValid) { exit 1 }
    exit 0
}

# Validate optional expected signer publisher identity upfront.
$expectedSignerFields = Build-ExpectedSignerFields `
    -Subject $ExpectedSignerSubject `
    -CN $ExpectedSignerCN `
    -O $ExpectedSignerO `
    -C $ExpectedSignerC `
    -ST $ExpectedSignerST `
    -Serial $ExpectedSignerSerial

# Validate all target files first.
$resolvedFiles = New-Object System.Collections.Generic.List[string]
foreach ($f in $Files) {
    Assert-SafeLocalPath -RawPath $f -Label '-Files entry'
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
        Stop-Refused "target file not found: $f"
    }
    $full = (Resolve-Path -LiteralPath $f).ProviderPath
    if (-not (Test-PEHeader -Path $full)) {
        Stop-Refused "target file is not a valid Windows PE binary: $full"
    }
    $resolvedFiles.Add($full)
}

if ($VerifyOnly) {
    Invoke-VerifyOnly -TargetPaths $resolvedFiles.ToArray() -ExpectedSignerFields $expectedSignerFields
}

# Validate timestamp server & signing metadata.
if (-not (Test-TimestampServerUrl -Url $TimestampUrl)) {
    Stop-Refused "-TimestampUrl must be http(s)://timestamp.acs.microsoft.com"
}
if ($Description.StartsWith('@') -or $Description.StartsWith('-')) {
    Stop-Refused "-Description must not start with '@' or '-'"
}
if (-not [string]::IsNullOrEmpty($DescriptionUrl) -and -not (Test-DescriptionUrl -Url $DescriptionUrl)) {
    Stop-Refused "-DescriptionUrl must be a valid https:// URL with a non-empty host, no userinfo, no control chars, no backslashes, and no leading '-' or '@'"
}

# Build exact tool argument list.
$argList = New-Object System.Collections.Generic.List[string]
$exeName = ''

if ($Tool -eq 'sign') {
    if (-not (Test-EndpointUrl -Url $Endpoint)) {
        Stop-Refused "-Endpoint (or AZURE_ARTIFACT_SIGNING_ENDPOINT) must be https://<region>.codesigning.azure.net"
    }
    if (-not (Test-Identifier -Value $Account)) {
        Stop-Refused "-Account (or AZURE_ARTIFACT_SIGNING_ACCOUNT) must be a valid Artifact Signing account identifier"
    }
    if (-not (Test-Identifier -Value $CertProfile)) {
        Stop-Refused "-CertProfile (or AZURE_ARTIFACT_SIGNING_CERT_PROFILE) must be a valid certificate profile identifier"
    }
    $exeName = 'sign.exe'
    $argList.Add('code')
    $argList.Add('trusted-signing')
    $argList.Add('--trusted-signing-endpoint'); $argList.Add($Endpoint)
    $argList.Add('--trusted-signing-account'); $argList.Add($Account)
    $argList.Add('--trusted-signing-certificate-profile'); $argList.Add($CertProfile)
    $argList.Add('--file-digest'); $argList.Add($Digest)
    $argList.Add('--timestamp-url'); $argList.Add($TimestampUrl)
    $argList.Add('--timestamp-digest'); $argList.Add($Digest)
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        $argList.Add('--description'); $argList.Add($Description)
    }
    if (-not [string]::IsNullOrWhiteSpace($DescriptionUrl)) {
        $argList.Add('--description-url'); $argList.Add($DescriptionUrl)
    }
    foreach ($rf in $resolvedFiles) { $argList.Add($rf) }
}
else {
    $exeName = 'signtool.exe'
    $argList.Add('sign')
    $argList.Add('/v')
    $argList.Add('/fd'); $argList.Add($Digest)
    $argList.Add('/tr'); $argList.Add($TimestampUrl)
    $argList.Add('/td'); $argList.Add($Digest)
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        $argList.Add('/d'); $argList.Add($Description)
    }
    if (-not [string]::IsNullOrWhiteSpace($DescriptionUrl)) {
        $argList.Add('/du'); $argList.Add($DescriptionUrl)
    }
    $hasDlib = (-not [string]::IsNullOrWhiteSpace($DlibPath))
    $hasDmdf = (-not [string]::IsNullOrWhiteSpace($DmdfPath))
    $hasThumb = (-not [string]::IsNullOrWhiteSpace($CertThumbprint))
    if ($hasDlib -or $hasDmdf) {
        if (-not ($hasDlib -and $hasDmdf)) {
            Stop-Refused 'signtool Artifact Signing mode requires both -DlibPath and -DmdfPath'
        }
        Assert-SafeLocalPath -RawPath $DlibPath -Label '-DlibPath'
        Assert-SafeLocalPath -RawPath $DmdfPath -Label '-DmdfPath'
        $argList.Add('/dlib'); $argList.Add($DlibPath)
        $argList.Add('/dmdf'); $argList.Add($DmdfPath)
    }
    elseif ($hasThumb) {
        if ($CertThumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
            Stop-Refused '-CertThumbprint must be a 40-hex SHA-1 certificate thumbprint'
        }
        $argList.Add('/sha1'); $argList.Add($CertThumbprint)
    }
    else {
        Stop-Refused 'signtool requires either (-DlibPath and -DmdfPath) for Artifact Signing or -CertThumbprint'
    }
    foreach ($rf in $resolvedFiles) { $argList.Add($rf) }
}

if ($DryRun) {
    $plan = [ordered]@{
        schema_version = 'a4sx.sign-installer-plan/1'
        mode           = 'dry-run'
        tool           = $Tool
        executable     = if (-not [string]::IsNullOrWhiteSpace($ToolPath)) { $ToolPath } else { $exeName }
        digest         = $Digest
        timestamp_url  = $TimestampUrl
        files          = @($resolvedFiles | ForEach-Object {
            [ordered]@{
                path   = $_
                sha256 = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        })
        argv           = $argList.ToArray()
    }
    Write-Output ($plan | ConvertTo-Json -Depth 4)
    exit 0
}

# Resolve signing executable (strictly verified PE .exe, never scripts).
$resolvedTool = Resolve-SigningTool -ToolKind $Tool -ExplicitPath $ToolPath

$beforeHashes = @{}
foreach ($rf in $resolvedFiles) {
    $beforeHashes[$rf] = (Get-FileHash -LiteralPath $rf -Algorithm SHA256).Hash.ToLowerInvariant()
}

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $resolvedTool
$quotedArgs = New-Object System.Collections.Generic.List[string]
foreach ($a in $argList) {
    $quotedArgs.Add((Format-WindowsCommandLineArg -Arg $a))
}
$psi.Arguments = [string]::Join(' ', $quotedArgs)
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
$psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi
[void]$proc.Start()
$stdoutTask = $proc.StandardOutput.ReadToEndAsync()
$stderrTask = $proc.StandardError.ReadToEndAsync()
if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
    try { $proc.Kill() } catch { }
    Stop-Refused "signing tool timed out after ${TimeoutSeconds}s"
}
$proc.WaitForExit()
$stdout = $stdoutTask.Result
$stderr = $stderrTask.Result
if ($proc.ExitCode -ne 0) {
    Write-Error "sign-installer: $exeName exited with code $($proc.ExitCode)`n$stdout`n$stderr" -ErrorAction Continue
    exit $proc.ExitCode
}

# Post-sign check: verify SHA-256 changed and Authenticode signature + timestamp (+ optional signer identity) are Valid.
foreach ($rf in $resolvedFiles) {
    $after = (Get-FileHash -LiteralPath $rf -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($after -eq $beforeHashes[$rf]) {
        Stop-Refused "file SHA-256 unchanged after signing: $rf"
    }
}
Invoke-VerifyOnly -TargetPaths $resolvedFiles.ToArray() -ExpectedSignerFields $expectedSignerFields
