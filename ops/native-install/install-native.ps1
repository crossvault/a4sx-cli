# a4sx native Windows (x64) manual installer.
# Verifies our RS256-signed release.json + binaries.json manifests and archive SHA-256
# before extracting into %LOCALAPPDATA%\Programs\a4sx\native\ (off PATH, zero admin, zero modules).
# Usage (PowerShell 5.1+):  irm https://session-exchange.com/install-native.ps1 | iex
param(
  [string]$Base = '',
  [string]$Version = '',
  [string]$InstallDir = '',
  [switch]$AllowDowngrade
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Label = 'a4sx'; $DefaultBase = 'https://session-exchange.com'; $ReleaseFloor = [version]'0.59.158'
$MaxManifestBytes = 65536; $MaxArtifactBytes = 268435456; $MaxArchiveMembers = 4096; $MaxUncompressedBytes = 536870912

function Fail([string]$Msg, [string]$Hint = '') {
  if ($Hint) { throw "${Label}: $Msg $Hint Nothing was installed." }
  throw "${Label}: $Msg Nothing was installed."
}
function Get-EnvOr([string]$Val, [string]$EnvName, [string]$Fallback) {
  if ($Val) { return $Val }
  $v = [Environment]::GetEnvironmentVariable($EnvName); if ($v) { return $v }; return $Fallback
}

# Refuse elevated Administrator runs upfront (this is a per-user installer).
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) { Fail 'refusing to run elevated as Administrator.' 'Run this installer as your normal user account.' }

$Base = (Get-EnvOr $Base 'A4SX_BASE' $DefaultBase).Trim().TrimEnd('/')
$Version = (Get-EnvOr $Version 'A4SX_VERSION' '').Trim()
$InstallDir = (Get-EnvOr $InstallDir 'A4SX_NATIVE_DIR' '').Trim()
if (-not $InstallDir) {
  if (-not $env:LOCALAPPDATA) { Fail 'LOCALAPPDATA is not set and -InstallDir was not provided.' }
  $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\a4sx\native'
}
if ($InstallDir -match '^(?:\\\\|//|\\/|/\\|\\\?\?\\|/\?\?/)') {
  Fail "refusing UNC or device install path: $InstallDir."
}

# 1. Enforce HTTPS-only base URL.
if (-not $Base) { Fail 'A4SX_BASE is empty.' }
$parsedUri = $null
if (-not [Uri]::TryCreate($Base, [UriKind]::Absolute, [ref]$parsedUri)) { Fail "invalid base URL: $Base." }
if ($parsedUri.UserInfo -or $parsedUri.Query -or $parsedUri.Fragment -or ($parsedUri.AbsolutePath -and $parsedUri.AbsolutePath -ne '/')) {
  Fail "refusing base URL with credentials, path, or query: $Base."
}
if ($parsedUri.Scheme -ne 'https') {
  Fail "refusing non-HTTPS base URL: $Base." 'Only https:// URLs are accepted.'
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

# Pinned RS256 production release public keys (matches ipcproxy-go/internal/release/trust_gen.go).
$TrustKeys = @(
  [pscustomobject]@{
    KeyID = 'a4sx-cli-release-2026-12'
    N     = 'ncMW8AOiqH-lY8aauFYQksvIHyj20jkvaHVJaDiy4eesHlT5Bxw2NYn8aF2PWNQtCfoJdAEGpLLaZ4uREnnxz2JP2gDpWeqw2NF1N4jF05_Mzfiy61pVjayL6rElZnJAVfTTT9eZ_XGJ8PutZDRUCspjF01bvs2UW7uZdhsFH7ASET3l4VfMKFfDCZfApEpRZugAfN7OYM_yEiKf8BgYnp15L7YblHAzT7PNXxxqi-ZKAb1sGEtLS_RyYUXohkuviOgvdBAFcfDlPlBe5fxL3kTWJKiL1dOD7bsF9wlzOV0zyuVJtXyes2HmfFzxySrUvFYn2DvhayTNvd7jPKBTZ-jrHbZ7xQR1yWS6KTbzFcSz01LAxbC9MLYFJoMFBTgcFSiUm9MKyrMxvPt2IHj39YhFQAI2N29vecXSEwL63eVy46CGrw-e7CbLA2HuOsciJQ_9G66qHixFfF1XI6-N9t2ymBJLssfFQpTL2uKI3ZK1l5KTmjY7XhRhC8WeBsOX'
    E     = 'AQAB'
  },
  [pscustomobject]@{
    KeyID = 'a4sx-cli-release-2026-12-backup'
    N     = 'vblo8Sse5vo0WZfk3Zc4j0tm8Zz3YMgjrVgJT9AhQ2_lC5EXAEup-APw1BzV_kdVLtMFDSPQ-m1VcM2lGWvJgisL6dpk6hg0lKg2Xe7PWJsQJgYtZNRxFiTPNRX6PYqVts8qWRUFTy0vgRNPOWtUK4oaQ6iMM2dn0wieRgzPr9Z2-yrntor3_9zwgbNdPX6JUVpu08mKf9_XuXB3PORM8nk-0iR7ViaqV7NTeMhvQLf1sIQNDbijcFnMGPmY8sBtH8uuu0bvCyyNjnMgSsLh719blHVU59I4dbPDr5VWudKvpbSLnLJrTp9C5g-Uppv4MXfcSqP9Wv6Zvbw5AXZ_rzdS7P3xehsqEGfAdf0tvV0wFo6haGEFLvEpU93ONku-NU2mdhpvnGxCo4S-JOkPeAdSLb3bySQK3KDN-plyKHZUCy-bqOClR3kxYXx9ya2saQiyQMtTK6yE6Vl2cx_O-gfdFp8zWGn9E5HqpO2R61B1Am4APvz3sKUlqQKPd6lT'
    E     = 'AQAB'
  }
)

function ConvertFrom-Base64Url([string]$Text) {
  if ($Text -notmatch '^[A-Za-z0-9_-]+$') { Fail 'invalid base64url encoding.' }
  $s = $Text.Replace('-', '+').Replace('_', '/')
  switch ($s.Length % 4) { 0 { } 2 { $s += '==' } 3 { $s += '=' } default { Fail 'invalid base64url length.' } }
  return [Convert]::FromBase64String($s)
}
function Get-Sha256Hex([byte[]]$Data) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($Data)).Replace('-', '').ToLowerInvariant()) } finally { $sha.Dispose() }
}
function Get-StreamSha256Hex([IO.Stream]$Stream) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()) } finally { $sha.Dispose() }
}
function Invoke-BoundedGet([string]$Url, [long]$MaxBytes, [int]$TimeoutMs, [string]$OutFile = '') {
  $req = [System.Net.HttpWebRequest]::Create($Url)
  $req.Method = 'GET'; $req.AllowAutoRedirect = $false; $req.Timeout = $TimeoutMs; $req.ReadWriteTimeout = $TimeoutMs
  $req.Headers.Add('Cache-Control', 'no-cache'); $req.Headers.Add('Pragma', 'no-cache')
  $resp = $null
  try {
    try { $resp = [System.Net.HttpWebResponse]$req.GetResponse() }
    catch [System.Net.WebException] {
      if ($_.Exception.Response) {
        $code = [int]$_.Exception.Response.StatusCode; $_.Exception.Response.Close()
        if ($code -ge 300 -and $code -lt 400) { Fail "refused HTTP redirect ($code) from $Url." }
        Fail "server returned HTTP $code for $Url."
      }
      Fail "download failed for $Url ($($_.Exception.Message))."
    }
    $st = [int]$resp.StatusCode
    if ($st -ge 300 -and $st -lt 400) { Fail "refused HTTP redirect ($st) from $Url." }
    if ($st -ne 200) { Fail "server returned HTTP $st for $Url." }
    $stream = $resp.GetResponseStream(); $buf = New-Object byte[] 65536; $total = [long]0
    if ($OutFile) {
      $fs = [IO.File]::Open($OutFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
      try {
        while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
          $total += $n; if ($total -gt $MaxBytes) { Fail "download exceeded size limit ($MaxBytes bytes)." }; $fs.Write($buf, 0, $n)
        }
      } finally { $fs.Dispose() }
      if ($total -lt 1) { Fail "empty response from $Url." }; return $total
    }
    $ms = New-Object IO.MemoryStream
    try {
      while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
        $total += $n; if ($total -gt $MaxBytes) { Fail "manifest exceeded size limit ($MaxBytes bytes)." }; $ms.Write($buf, 0, $n)
      }
      if ($total -lt 1) { Fail "empty response from $Url." }; return ,$ms.ToArray()
    } finally { $ms.Dispose() }
  } finally { if ($resp) { $resp.Close() } }
}
function Verify-RS256Manifest([string]$Domain, [byte[]]$RawJson, [byte[]]$SigBytes) {
  if ($RawJson.Length -eq 0 -or $RawJson.Length -gt $MaxManifestBytes) { Fail 'manifest size out of bounds.' }
  $rawSig = ConvertFrom-Base64Url ([Text.Encoding]::ASCII.GetString($SigBytes).Trim())
  $dom = [Text.Encoding]::ASCII.GetBytes($Domain)
  $payload = New-Object byte[] ($dom.Length + $RawJson.Length)
  [Buffer]::BlockCopy($dom, 0, $payload, 0, $dom.Length); [Buffer]::BlockCopy($RawJson, 0, $payload, $dom.Length, $RawJson.Length)
  $oid = [Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256')
  foreach ($k in $TrustKeys) {
    $mod = ConvertFrom-Base64Url $k.N; $exp = ConvertFrom-Base64Url $k.E
    if (($mod.Length * 8) -lt 2048 -or $rawSig.Length -ne $mod.Length) { continue }
    $rp = New-Object Security.Cryptography.RSAParameters; $rp.Modulus = $mod; $rp.Exponent = $exp
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
    try { $rsa.ImportParameters($rp); if ($rsa.VerifyData($payload, $oid, $rawSig)) { return $k.KeyID } } finally { $rsa.Dispose() }
  }
  Fail 'RS256 signature verification failed.' 'The download was tampered with or signed by an untrusted key.'
}
function Assert-PrintableAscii([byte[]]$Bytes) { foreach ($b in $Bytes) { if ($b -lt 0x20 -or $b -gt 0x7e) { Fail 'manifest is not canonical printable ASCII JSON.' } } }
function Assert-CanonicalIssuedAt([string]$RawJsonText) {
  # Extract issued_at directly from canonical ASCII JSON so PowerShell 7 ConvertFrom-Json DateTime coercion cannot mask format errors.
  $m = [regex]::Match($RawJsonText, '"issued_at":"([^"]+)"')
  if (-not $m.Success) { Fail 'manifest issued_at is missing.' }
  $ts = $m.Groups[1].Value
  if ($ts -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') { Fail "manifest issued_at is malformed: $ts." }
}
function Test-ReparsePoint([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  return (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}
function Set-AndVerifyPrivateAcl([string]$DirPath) {
  if (Test-ReparsePoint $DirPath) { Fail "refusing reparse point directory: $DirPath." }
  $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $sysSid = New-Object Security.Principal.SecurityIdentifier([Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
  $curOwner = (Get-Acl -LiteralPath $DirPath).GetOwner([Security.Principal.SecurityIdentifier])
  if ($curOwner -ne $curSid) { Fail "unexpected owner ($($curOwner.Value)) on $DirPath." }
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  $inh = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
  $prop = [Security.AccessControl.PropagationFlags]::None; $allow = [Security.AccessControl.AccessControlType]::Allow; $full = [Security.AccessControl.FileSystemRights]::FullControl
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($curSid, $full, $inh, $prop, $allow)))
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sysSid, $full, $inh, $prop, $allow)))
  [IO.Directory]::SetAccessControl($DirPath, $acl)
  $check = Get-Acl -LiteralPath $DirPath
  $ownerSid = $check.GetOwner([Security.Principal.SecurityIdentifier])
  if ($ownerSid -ne $curSid) { Fail "unexpected owner ($($ownerSid.Value)) on $DirPath." }
  if (-not $check.AreAccessRulesProtected) { Fail "failed to protect private ACL on $DirPath." }
  foreach ($rule in $check.Access) {
    $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier])
    if ($sid -ne $curSid -and $sid -ne $sysSid) { Fail "unexpected non-private ACE ($($sid.Value)) on $DirPath." }
  }
  # Remove explicit ACEs on any existing children so they inherit only the private parent DACL.
  foreach ($child in @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction SilentlyContinue)) {
    if (Test-ReparsePoint $child.FullName) { Fail "refusing reparse point inside install directory: $($child.FullName)." }
    $cAcl = $child.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
    $cAcl.SetAccessRuleProtection($false, $false)
    foreach ($r in @($cAcl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) { [void]$cAcl.RemoveAccessRuleSpecific($r) }
    if ($child.PSIsContainer) { [IO.Directory]::SetAccessControl($child.FullName, $cAcl) }
    else { [IO.File]::SetAccessControl($child.FullName, $cAcl) }
  }
}
function Get-InstalledVersion([string]$ExePath) {
  if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf) -or (Test-ReparsePoint $ExePath)) { return '' }
  try {
    $psi = New-Object Diagnostics.ProcessStartInfo; $psi.FileName = $ExePath; $psi.Arguments = '__version-plain'
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($psi)
    if (-not $p.WaitForExit(5000)) { try { $p.Kill() } catch {}; return '' }
    if ($p.ExitCode -ne 0) { return '' }
    $fields = @($p.StandardOutput.ReadToEnd().Trim() -split '\s+')
    if ($fields.Count -ge 1 -and $fields[0] -match '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$') { return $fields[0] }
  } catch {}
  return ''
}
function Invoke-SelfCheck([string]$ExePath, [string]$WantVersion) {
  $psi = New-Object Diagnostics.ProcessStartInfo; $psi.FileName = $ExePath; $psi.Arguments = '__version-plain'
  $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
  $p = [Diagnostics.Process]::Start($psi)
  if (-not $p.WaitForExit(5000)) { try { $p.Kill() } catch {}; Fail "self-check timed out for $ExePath." }
  $stdout = $p.StandardOutput.ReadToEnd().Trim()
  if ($p.ExitCode -ne 0) { Fail "self-check exited $($p.ExitCode) for $ExePath." }
  $fields = @($stdout -split '\s+')
  if ($fields.Count -lt 2 -or $fields[0] -ne $WantVersion -or -not ($fields -contains 'impl:go')) {
    Fail "self-check failed for $ExePath (got '$stdout', expected '$WantVersion impl:go')."
  }
}

# 2. Resolve version, enforce release floor, and check downgrade policy.
if (-not $Version) {
  $verBytes = Invoke-BoundedGet "$Base/cli/version" 512 30000
  $Version = [string]([Text.Encoding]::UTF8.GetString($verBytes) | ConvertFrom-Json).cli
}
if ($Version -notmatch '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$') { Fail "invalid release version: $Version." }
if ([version]$Version -lt $ReleaseFloor) { Fail "refusing version $Version below security floor $ReleaseFloor." }

$absInstall = [IO.Path]::GetFullPath($InstallDir)
$existingVer = Get-InstalledVersion (Join-Path $absInstall 'a4sx.exe')
if ($existingVer -and ([version]$Version -lt [version]$existingVer) -and (-not $AllowDowngrade)) {
  Fail "refusing downgrade from $existingVer to $Version." 'Pass -AllowDowngrade to allow downgrading.'
}

# 3. Fetch & verify release.json + release.json.sig (RS256) BEFORE parsing JSON.
$Prefix = "/cli/$Version"
$relRaw = Invoke-BoundedGet "$Base$Prefix/release.json" $MaxManifestBytes 30000
$relSig = Invoke-BoundedGet "$Base$Prefix/release.json.sig" $MaxManifestBytes 30000
$relKeyId = Verify-RS256Manifest "a4sx-cli-release/v1`n" $relRaw $relSig
Assert-PrintableAscii $relRaw
$relText = [Text.Encoding]::ASCII.GetString($relRaw)
Assert-CanonicalIssuedAt $relText
$relDoc = ($relText | ConvertFrom-Json)
if ($relDoc.alg -ne 'RS256' -or $relDoc.key_id -ne $relKeyId -or $relDoc.version -ne $Version) { Fail 'release.json metadata mismatch.' }
$relSha = Get-Sha256Hex $relRaw

# 4. Fetch & verify binaries.json + binaries.json.sig (RS256) bound to release.json.
$binRaw = Invoke-BoundedGet "$Base$Prefix/binaries.json" $MaxManifestBytes 30000
$binSig = Invoke-BoundedGet "$Base$Prefix/binaries.json.sig" $MaxManifestBytes 30000
$binKeyId = Verify-RS256Manifest "a4sx-cli-binaries/v1`n" $binRaw $binSig
Assert-PrintableAscii $binRaw
$binText = [Text.Encoding]::ASCII.GetString($binRaw)
Assert-CanonicalIssuedAt $binText
$binDoc = ($binText | ConvertFrom-Json)
if ($binDoc.alg -ne 'RS256' -or $binDoc.key_id -ne $binKeyId -or $binDoc.version -ne $Version) { Fail 'binaries.json metadata mismatch.' }
if ($binDoc.release_manifest_sha256 -ne $relSha) { Fail 'binaries.json is not bound to verified release.json.' }

$artProp = $binDoc.binaries.PSObject.Properties['windows-x64']
if (-not $artProp -or -not $artProp.Value) { Fail "there's no signed a4sx download for windows-x64 yet." }
$art = $artProp.Value
if ((@($art.PSObject.Properties.Name | Sort-Object) -join ',') -ne 'sha256,size,url_path') { Fail 'binaries.json windows-x64 entry has unexpected fields.' }
$artSha = [string]$art.sha256; $artSize = [long]$art.size; $artUrlPath = [string]$art.url_path
if ($artSha -notmatch '^[0-9a-f]{64}$' -or $artSize -lt 1 -or $artSize -gt $MaxArtifactBytes -or $artUrlPath -ne "/cli/$Version/a4sx-windows-x64.zip") {
  Fail 'binaries.json windows-x64 entry failed validation.'
}

# 5. Download archive to private temp dir, hold exclusive FileShare.None handle across SHA-256 + ZipArchive (zero TOCTOU).
$tmpBase = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Temp' } else { [IO.Path]::GetTempPath() }
New-Item -ItemType Directory -Force -Path $tmpBase | Out-Null
$tmpDir = Join-Path $tmpBase ('a4sx-native-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir | Out-Null
try {
  Set-AndVerifyPrivateAcl $tmpDir
  $zipPath = Join-Path $tmpDir 'a4sx-windows-x64.zip'
  Write-Host "${Label}: downloading a4sx $Version for Windows (x64)..."
  $gotSize = Invoke-BoundedGet "$Base$artUrlPath" $artSize 600000 $zipPath

  $stageDir = Join-Path $tmpDir 'stage'; New-Item -ItemType Directory -Path $stageDir | Out-Null
  $stageRoot = [IO.Path]::GetFullPath($stageDir).TrimEnd('\') + '\'
  $extractedFiles = New-Object Collections.ArrayList

  $zipFs = [IO.File]::Open($zipPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
  try {
    $gotSha = Get-StreamSha256Hex $zipFs
    if ($zipFs.Length -ne $artSize -or $gotSize -ne $artSize -or $gotSha -ne $artSha) {
      Fail "archive checksum mismatch (expected $artSha/$artSize, got $gotSha/$($zipFs.Length))."
    }
    $zipFs.Position = 0

    # 6. Strictly inspect EVERY zip entry (B-5/B-8) BEFORE extracting a single byte.
    $zip = New-Object System.IO.Compression.ZipArchive($zipFs, [System.IO.Compression.ZipArchiveMode]::Read, $true)
    try {
      if ($zip.Entries.Count -lt 1 -or $zip.Entries.Count -gt $MaxArchiveMembers) { Fail "zip member count out of bounds ($($zip.Entries.Count))." }
      $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
      $seenFold = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
      $hasCli = $false; $totalDeclared = [long]0
      foreach ($ent in $zip.Entries) {
        $rawName = $ent.FullName
        if (-not $rawName -or $rawName.Contains(':') -or $rawName.Contains([char]0) -or $rawName.StartsWith('/') -or $rawName.StartsWith('\')) { Fail "refused unsafe zip entry path: $rawName." }
        if ((($ent.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { Fail "refused symlink entry in zip: $rawName." }
        $norm = $rawName.Replace('\', '/').TrimEnd('/'); if (-not $norm) { continue }
        foreach ($p in $norm.Split('/')) { if (-not $p -or $p -eq '.' -or $p -eq '..') { Fail "refused path traversal zip entry: $rawName." } }
        if (-not $seen.Add($norm) -or -not $seenFold.Add($norm)) { Fail "refused duplicate or case-colliding zip entry: $rawName." }
        $dst = [IO.Path]::GetFullPath((Join-Path $stageDir ($norm.Replace('/', '\'))))
        if (-not $dst.StartsWith($stageRoot, [StringComparison]::OrdinalIgnoreCase)) { Fail "refused zip entry escaping staging root: $rawName." }
        if (-not $rawName.EndsWith('/')) {
          $totalDeclared += $ent.Length; if ($totalDeclared -gt $MaxUncompressedBytes) { Fail 'zip uncompressed size exceeds limit.' }
          if ($norm.ToLowerInvariant() -eq 'a4sx.exe') { $hasCli = $true }
        }
      }
      if (-not $hasCli) { Fail 'zip archive is missing a4sx.exe.' }

      $totalWritten = [long]0; $buf = New-Object byte[] 65536
      foreach ($ent in $zip.Entries) {
        $rawName = $ent.FullName; $norm = $rawName.Replace('\', '/').TrimEnd('/'); if (-not $norm) { continue }
        $relWin = $norm.Replace('/', '\'); $dst = [IO.Path]::GetFullPath((Join-Path $stageDir $relWin))
        if ($rawName.EndsWith('/')) { New-Item -ItemType Directory -Force -Path $dst | Out-Null; continue }
        $parent = [IO.Path]::GetDirectoryName($dst); if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        $inS = $ent.Open()
        try {
          $outS = [IO.File]::Open($dst, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
          try {
            while (($n = $inS.Read($buf, 0, $buf.Length)) -gt 0) {
              $totalWritten += $n; if ($totalWritten -gt $MaxUncompressedBytes) { Fail 'zip extraction exceeded byte limit.' }; $outS.Write($buf, 0, $n)
            }
          } finally { $outS.Dispose() }
        } finally { $inS.Dispose() }
        [void]$extractedFiles.Add($relWin)
      }
    } finally { $zip.Dispose() }
  } finally { $zipFs.Dispose() }

  # 7. Run __version-plain self-check on staged a4sx.exe BEFORE touching install directory.
  Invoke-SelfCheck (Join-Path $stageDir 'a4sx.exe') $Version

  # 8. Install into %LOCALAPPDATA%\Programs\a4sx\native\ (off PATH) with verified private DACL.
  if (Test-ReparsePoint $absInstall) { Fail "refusing reparse point install directory: $absInstall." }
  New-Item -ItemType Directory -Force -Path $absInstall | Out-Null
  Set-AndVerifyPrivateAcl $absInstall

  $swapped = New-Object Collections.ArrayList
  try {
    foreach ($rel in $extractedFiles) {
      $src = Join-Path $stageDir $rel; $dst = Join-Path $absInstall $rel
      $dstParent = [IO.Path]::GetDirectoryName($dst); if ($dstParent -and -not (Test-Path -LiteralPath $dstParent)) { New-Item -ItemType Directory -Force -Path $dstParent | Out-Null }
      if (Test-ReparsePoint $dst) { Fail "refusing reparse point target file: $dst." }
      $tmpDst = "$dst.new." + [Guid]::NewGuid().ToString('N').Substring(0, 8)
      [IO.File]::Copy($src, $tmpDst, $false)
      $prev = ''
      if (Test-Path -LiteralPath $dst) { $prev = "$dst.prev." + [Guid]::NewGuid().ToString('N').Substring(0, 8); [IO.File]::Move($dst, $prev) }
      try { [IO.File]::Move($tmpDst, $dst) }
      catch { Remove-Item -LiteralPath $tmpDst -Force -ErrorAction SilentlyContinue; if ($prev -and (Test-Path -LiteralPath $prev)) { [IO.File]::Move($prev, $dst) }; throw }
      [void]$swapped.Add([pscustomobject]@{ Dst = $dst; Prev = $prev })
    }
  } catch {
    foreach ($s in $swapped) {
      Remove-Item -LiteralPath $s.Dst -Force -ErrorAction SilentlyContinue
      if ($s.Prev -and (Test-Path -LiteralPath $s.Prev)) { try { [IO.File]::Move($s.Prev, $s.Dst) } catch {} }
    }
    throw
  }
  foreach ($s in $swapped) { if ($s.Prev) { Remove-Item -LiteralPath $s.Prev -Force -ErrorAction SilentlyContinue } }

  $installedCli = Join-Path $absInstall 'a4sx.exe'
  Invoke-SelfCheck $installedCli $Version

  $manifestObj = [ordered]@{ v = 1; installed_at = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); install_dir = $absInstall; exe_path = $installedCli; files = @('a4sx.exe', 'a4sx-watchdog.exe', 'a4sx-mesh.exe' | Where-Object { $extractedFiles -contains $_ } | ForEach-Object { Join-Path $absInstall $_ }) }
  $mTmp = Join-Path $absInstall ('install-manifest.json.tmp.' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
  $mPath = Join-Path $absInstall 'install-manifest.json'
  [IO.File]::WriteAllText($mTmp, ($manifestObj | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
  if (Test-Path -LiteralPath $mPath) { Remove-Item -Force -LiteralPath $mPath }
  [IO.File]::Move($mTmp, $mPath)
  # The proxy has its own record: older a4sx versions refuse an install-manifest.json that lists it.
  $proxyExe = Join-Path $absInstall 'a4sx-ipc-proxy.exe'
  if ($extractedFiles -contains 'a4sx-ipc-proxy.exe') {
    $dTmp = "$mTmp.d"; $dPath = Join-Path $absInstall 'desktop-install.json'
    [IO.File]::WriteAllText($dTmp, ([ordered]@{ v = 1; cli_version = $Version; extra_files = @($proxyExe) } | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
    if (Test-Path -LiteralPath $dPath) { Remove-Item -Force -LiteralPath $dPath }
    [IO.File]::Move($dTmp, $dPath)
  }

  Write-Host "${Label}: verified RS256 signature ($relKeyId) and archive SHA-256."
  Write-Host "${Label}: installed a4sx $Version -> $absInstall"
  Write-Host "${Label}: start the desktop app at $(Join-Path $absInstall 'a4sx-mesh.exe') or run $installedCli --version"
} finally {
  Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
