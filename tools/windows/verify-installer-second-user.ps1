<#
.SYNOPSIS
    Automated second-Windows-user verification harness for the a4sx Mesh per-user installer.

.DESCRIPTION
    What it checks:
      1. Safety guard: refuses to run (exit code 2) in any account listed in -RefuseCurrentUser
         (default: 'exampleuser') unless -DryRun is specified.
      2. Pre-flight check: verifies non-admin execution, installer PE header, and optional
         installer-build-info.json SHA-256 digest.
      3. Fresh silent install (/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=...).
      4. Verifies all 4 binaries + SHA-256 digests against installer-build-info.json and
         desktop-install.json.
      5. Validates install-manifest.json (v1, strict 3-binary allowlist) and desktop-install.json.
      6. Verifies Windows Settings -> Apps & Features entry under
         HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx.
      7. Verifies HKCU\Software\Microsoft\Windows\CurrentVersion\Run\a4sx exact value.
      8. Verifies per-user Scheduled Task \a4sx\host-watchdog-<12-hex-sha256-of-UPPER-SID>.
      9. Simulates 0.1.5-beta -> target upgrade preserving dummy user data (cells.json, keys\,
         settings.json), plugin/shortcut manifest metadata, and cleaning legacy Run\a4sx-mesh.
     10. Verifies silent downgrade refusal (without /ALLOWDOWNGRADE).
     11. Performs clean silent uninstall (unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART)
         and asserts zero leftovers while user data and pre-existing sibling a4sx.cmd remain.
     12. Writes structured JSON (verify-report.json) and Markdown (verify-report.md) reports.

    Never run this script without -DryRun inside the live exampleuser account.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\verify-installer-second-user.ps1 `
        -InstallerPath C:\Temp\a4sx-mesh-0.1.6-windows-x64-setup.exe -DryRun

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\verify-installer-second-user.ps1 `
        -InstallerPath C:\Temp\a4sx-mesh-0.1.6-windows-x64-setup.exe `
        -ReportDir C:\Temp\a4sx-verify-report
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$InstallerPath = '',

    [Parameter(Mandatory = $false)]
    [string]$DowngradeInstallerPath = '',

    [Parameter(Mandatory = $false)]
    [string]$BuildInfoPath = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedVersion = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedCLIVersion = '',

    [Parameter(Mandatory = $false)]
    [string]$ReportDir = '',

    [Parameter(Mandatory = $false)]
    [string[]]$RefuseCurrentUser = @('exampleuser'),

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$SkipUpgradeSimulation,

    [Parameter(Mandatory = $false)]
    [switch]$SkipDowngradeCheck,

    [Parameter(Mandatory = $false)]
    [switch]$SkipUninstall,

    [Parameter(Mandatory = $false)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Constants matching tools/windows/a4sx-mesh.iss and ipcproxy-go/internal/install.
$ARP_REG_PATH        = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx'
$RUN_REG_PATH        = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$STARTUP_APP_PATH    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$RUN_VALUE_NAME      = 'a4sx'
$LEGACY_RUN_NAME     = 'a4sx-mesh'
$CORE_BINARIES       = @('a4sx.exe', 'a4sx-ipc-proxy.exe', 'a4sx-watchdog.exe', 'a4sx-mesh.exe')
$MANIFEST_ALLOW_BINS = @('a4sx.exe', 'a4sx-mesh.exe', 'a4sx-watchdog.exe')
$ALLOWED_MANIFEST_KEYS = @(
    'v', 'installed_at', 'install_dir', 'exe_path', 'files',
    'shortcut_path', 'plugin_dir', 'marketplace_dir',
    'plugin_registered', 'plugin_pre_existing',
    'registry_values', 'scheduled_task'
)

function Get-CurrentUserNames {
    $names = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        $names.Add($env:USERNAME.Trim())
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($null -ne $identity -and -not [string]::IsNullOrWhiteSpace($identity.Name)) {
        $full = $identity.Name.Trim()
        $names.Add($full)
        $parts = $full.Split('\')
        if ($parts.Length -gt 1) {
            $leaf = $parts[$parts.Length - 1].Trim()
            if (-not [string]::IsNullOrWhiteSpace($leaf)) {
                $names.Add($leaf)
            }
        }
    }
    return $names
}

function Get-RefusedUserMatch {
    param(
        [string[]]$RefusedList
    )
    $current = Get-CurrentUserNames
    foreach ($entry in $RefusedList) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        # Support comma-separated list passed as a single string from CLI.
        foreach ($token in ($entry -split ',')) {
            $norm = $token.Trim()
            if ([string]::IsNullOrEmpty($norm)) { continue }
            foreach ($u in $current) {
                if ($u.Equals($norm, [System.StringComparison]::OrdinalIgnoreCase)) {
                    return $u
                }
            }
        }
    }
    return $null
}

function Get-IsElevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-CurrentUserSID {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return $identity.User.Value
}

function Get-WatchdogTaskNameForSID {
    param([string]$UserSID)
    $upper = $UserSID.Trim().ToUpperInvariant()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($upper)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
    }
    finally {
        $sha.Dispose()
    }
    $hex = ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    return '\a4sx\host-watchdog-' + $hex.Substring(0, 12)
}

function Get-FileSHA256Lower {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-PEHeader {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        if ($fs.Length -lt 64) { return $false }
        $buf = New-Object byte[] 2
        $read = $fs.Read($buf, 0, 2)
        return ($read -eq 2 -and $buf[0] -eq 0x4D -and $buf[1] -eq 0x5A)
    }
    finally {
        $fs.Dispose()
    }
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Get-ObjProp {
    param(
        [object]$Obj,
        [string]$Name,
        [object]$Default = $null
    )
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

function Get-RegValueOrNull {
    param(
        [string]$KeyPath,
        [string]$ValueName
    )
    if (-not (Test-Path -LiteralPath $KeyPath)) {
        return $null
    }
    $item = Get-Item -LiteralPath $KeyPath
    if ($null -eq $item.GetValue($ValueName, $null)) {
        return $null
    }
    return $item.GetValue($ValueName, $null)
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

function Invoke-ProcessWithTimeout {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [int]$TimeoutSec
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quoted = New-Object System.Collections.Generic.List[string]
    foreach ($arg in $ArgumentList) {
        $quoted.Add((Format-WindowsCommandLineArg -Arg $arg))
    }
    $psi.Arguments = [string]::Join(' ', $quoted)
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
    $finished = $proc.WaitForExit($TimeoutSec * 1000)
    if (-not $finished) {
        try { $proc.Kill() } catch { }
        throw "Process timed out after ${TimeoutSec}s: $FilePath $($psi.Arguments)"
    }
    $proc.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

# --- Safety Guard (MUST run before any file/registry/task mutation!) ---
$matchedRefusedUser = Get-RefusedUserMatch -RefusedList $RefuseCurrentUser
$currentSID = Get-CurrentUserSID
$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$expectedTaskName = Get-WatchdogTaskNameForSID -UserSID $currentSID

if (-not $DryRun -and $null -ne $matchedRefusedUser) {
    $msg = "REFUSED: verify-installer-second-user.ps1 must NOT run for real in account '$matchedRefusedUser' (current identity: '$currentIdentity'). Use a dedicated non-admin second Windows user, or pass -DryRun."
    Write-Error $msg -ErrorAction Continue
    exit 2
}

if ([string]::IsNullOrWhiteSpace($ReportDir)) {
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $ReportDir = Join-Path ([System.IO.Path]::GetTempPath()) ("a4sx-installer-verify-" + $stamp)
}
if (-not (Test-Path -LiteralPath $ReportDir)) {
    [void](New-Item -ItemType Directory -Path $ReportDir -Force)
}

$installRoot = Join-Path $env:LOCALAPPDATA 'Programs\a4sx'
$installDir  = Join-Path $installRoot 'native'
$userDataDir = Join-Path $env:LOCALAPPDATA 'a4sx'
$startMenuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'a4sx Mesh.lnk'
$desktopLnk   = Join-Path ([Environment]::GetFolderPath('Desktop')) 'a4sx Mesh.lnk'

$checks = New-Object System.Collections.Generic.List[object]

function Add-CheckResult {
    param(
        [string]$Id,
        [string]$Name,
        [string]$Status,   # PASS, FAIL, SKIP, PLANNED
        [string]$Detail
    )
    $checks.Add([pscustomobject]@{
        id     = $Id
        name   = $Name
        status = $Status
        detail = $Detail
    })
    $prefix = "[$Status]"
    Write-Host ("{0,-9} {1}: {2} - {3}" -f $prefix, $Id, $Name, $Detail)
}

# Load optional installer-build-info.json.
$buildInfo = $null
if ([string]::IsNullOrWhiteSpace($BuildInfoPath) -and -not [string]::IsNullOrWhiteSpace($InstallerPath)) {
    $candidate = Join-Path (Split-Path -Parent $InstallerPath) 'installer-build-info.json'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $BuildInfoPath = $candidate
    }
}
if (-not [string]::IsNullOrWhiteSpace($BuildInfoPath) -and (Test-Path -LiteralPath $BuildInfoPath -PathType Leaf)) {
    $buildInfo = Get-Content -LiteralPath $BuildInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $biDesktopVer = [string](Get-ObjProp -Obj $buildInfo -Name 'desktop_version' -Default '')
    $biCliVer = [string](Get-ObjProp -Obj $buildInfo -Name 'cli_version' -Default '')
    if ([string]::IsNullOrWhiteSpace($ExpectedVersion) -and -not [string]::IsNullOrWhiteSpace($biDesktopVer)) {
        $ExpectedVersion = $biDesktopVer
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedCLIVersion) -and -not [string]::IsNullOrWhiteSpace($biCliVer)) {
        $ExpectedCLIVersion = $biCliVer
    }
}
if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
    $ExpectedVersion = '0.1.6'
}

# --- Report Writer ---
function Write-Reports {
    param(
        [string]$Mode,
        [string]$OverallStatus
    )
    $passed  = @($checks | Where-Object { $_.status -eq 'PASS' }).Count
    $failed  = @($checks | Where-Object { $_.status -eq 'FAIL' }).Count
    $skipped = @($checks | Where-Object { $_.status -eq 'SKIP' }).Count
    $planned = @($checks | Where-Object { $_.status -eq 'PLANNED' }).Count

    $report = [ordered]@{
        schema_version   = 'a4sx.installer-verify/1'
        timestamp_utc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        mode             = $Mode
        status           = $OverallStatus
        current_user     = $currentIdentity
        current_sid      = $currentSID
        refused_match    = $matchedRefusedUser
        is_elevated      = (Get-IsElevated)
        installer_path   = $InstallerPath
        expected_version = $ExpectedVersion
        expected_cli     = $ExpectedCLIVersion
        install_dir      = $installDir
        watchdog_task    = $expectedTaskName
        summary          = [ordered]@{
            total   = $checks.Count
            passed  = $passed
            failed  = $failed
            skipped = $skipped
            planned = $planned
        }
        checks           = $checks
    }

    $jsonPath = Join-Path $ReportDir 'verify-report.json'
    $mdPath   = Join-Path $ReportDir 'verify-report.md'
    $jsonText = ($report | ConvertTo-Json -Depth 6) + "`n"
    Write-Utf8NoBom -Path $jsonPath -Content $jsonText

    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# a4sx Mesh Second-User Installer Verification Report')
    [void]$md.AppendLine('')
    [void]$md.AppendLine("- **Mode:** ``$Mode``")
    [void]$md.AppendLine("- **Status:** ``$OverallStatus``")
    [void]$md.AppendLine("- **Timestamp (UTC):** ``$($report.timestamp_utc)``")
    [void]$md.AppendLine("- **User:** ``$currentIdentity`` (elevated: ``$($report.is_elevated)``)")
    [void]$md.AppendLine("- **Installer:** ``$InstallerPath``")
    [void]$md.AppendLine("- **Expected Version:** ``$ExpectedVersion`` (CLI: ``$ExpectedCLIVersion``)")
    [void]$md.AppendLine("- **Install Dir:** ``$installDir``")
    [void]$md.AppendLine("- **Watchdog Task:** ``$expectedTaskName``")
    [void]$md.AppendLine("- **Summary:** $passed passed, $failed failed, $skipped skipped, $planned planned")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| ID | Check | Status | Detail |')
    [void]$md.AppendLine('| --- | --- | --- | --- |')
    foreach ($c in $checks) {
        $safeDetail = ($c.detail -replace '\|', '\|' -replace "`r?`n", ' ')
        [void]$md.AppendLine("| $($c.id) | $($c.name) | ``$($c.status)`` | $safeDetail |")
    }
    Write-Utf8NoBom -Path $mdPath -Content $md.ToString()
    Write-Host "Reports written: $jsonPath and $mdPath"
}

# --- DryRun Mode ---
if ($DryRun) {
    $noteUser = if ($null -ne $matchedRefusedUser) { "matches refused user '$matchedRefusedUser', allowed only because -DryRun is set" } else { "not in RefuseCurrentUser" }
    Add-CheckResult -Id 'PRE-01' -Name 'Safety guard' -Status 'PLANNED' -Detail "Would enforce RefuseCurrentUser=[$($RefuseCurrentUser -join ', ')] ($noteUser)"
    Add-CheckResult -Id 'PRE-02' -Name 'Non-admin check' -Status 'PLANNED' -Detail "Current elevation=$(Get-IsElevated); would require non-elevated second user"
    if (-not [string]::IsNullOrWhiteSpace($InstallerPath)) {
        $exists = Test-Path -LiteralPath $InstallerPath -PathType Leaf
        $isPe = if ($exists) { Test-PEHeader -Path $InstallerPath } else { $false }
        Add-CheckResult -Id 'PRE-03' -Name 'Installer PE check' -Status 'PLANNED' -Detail "Path='$InstallerPath' exists=$exists pe_mz=$isPe"
    }
    else {
        Add-CheckResult -Id 'PRE-03' -Name 'Installer PE check' -Status 'PLANNED' -Detail 'Would require -InstallerPath and verify MZ header + SHA-256 against installer-build-info.json'
    }
    Add-CheckResult -Id 'INS-01' -Name 'Fresh silent install' -Status 'PLANNED' -Detail "Would run /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=<ReportDir>\fresh-install.log and expect exit code 0"
    Add-CheckResult -Id 'BIN-01' -Name '4-binary SHA-256 check' -Status 'PLANNED' -Detail "Would verify SHA-256 for $($CORE_BINARIES -join ', ') under $installDir"
    Add-CheckResult -Id 'MAN-01' -Name 'install-manifest.json schema' -Status 'PLANNED' -Detail 'Would verify v=1, allowed keys only, strict 3-binary files list, scheduled_task allowlist'
    Add-CheckResult -Id 'MAN-02' -Name 'desktop-install.json schema' -Status 'PLANNED' -Detail "Would verify v=1, app_version=$ExpectedVersion, 4 file_hashes, extra_files=[a4sx-ipc-proxy.exe]"
    Add-CheckResult -Id 'ARP-01' -Name 'Apps & Features registration' -Status 'PLANNED' -Detail "Would verify $ARP_REG_PATH values (DisplayName, DisplayVersion, Publisher, InstallLocation, UninstallString, QuietUninstallString, NoModify, NoRepair, EstimatedSize, InstallDate)"
    Add-CheckResult -Id 'REG-01' -Name 'HKCU Run autostart' -Status 'PLANNED' -Detail "Would verify $RUN_REG_PATH\$RUN_VALUE_NAME = `"$installDir\a4sx-mesh.exe`" --hidden --signin"
    Add-CheckResult -Id 'SHC-01' -Name 'Start Menu shortcut' -Status 'PLANNED' -Detail "Would verify Start Menu shortcut exists at $startMenuLnk"
    Add-CheckResult -Id 'TSK-01' -Name 'Watchdog scheduled task' -Status 'PLANNED' -Detail "Would query $expectedTaskName and verify InteractiveToken, LeastPrivilege, PT2M, IgnoreNew, PT0S, Priority=7"
    if (-not $SkipUpgradeSimulation) {
        Add-CheckResult -Id 'UPG-01' -Name '0.1.5-beta upgrade simulation' -Status 'PLANNED' -Detail 'Would seed dummy cells.json, keys\, settings.json, plugin fields, legacy Run\a4sx-mesh, upgrade, and confirm data/fields preserved'
    }
    if (-not $SkipDowngradeCheck) {
        Add-CheckResult -Id 'DWN-01' -Name 'Downgrade refusal check' -Status 'PLANNED' -Detail 'Would verify older installer (or seeded 99.0.0 desktop-install.json) refuses silent downgrade without /ALLOWDOWNGRADE'
    }
    if (-not $SkipUninstall) {
        Add-CheckResult -Id 'UNI-01' -Name 'Clean silent uninstall' -Status 'PLANNED' -Detail "Would run unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=<ReportDir>\uninstall.log and expect exit code 0"
        Add-CheckResult -Id 'UNI-02' -Name 'Zero leftovers & user data preserved' -Status 'PLANNED' -Detail 'Would verify binaries, sidecars, manifests, shortcuts, Run\a4sx, task, ARP key, and empty dirs removed while user data remains'
    }
    Write-Reports -Mode 'dry-run' -OverallStatus 'dry-run'
    exit 0
}

# --- Real Execution (Dedicated non-admin second Windows user ONLY) ---
$anyFail = $false
function Record-Check {
    param([string]$Id, [string]$Name, [bool]$Ok, [string]$Detail)
    if ($Ok) {
        Add-CheckResult -Id $Id -Name $Name -Status 'PASS' -Detail $Detail
    }
    else {
        $script:anyFail = $true
        Add-CheckResult -Id $Id -Name $Name -Status 'FAIL' -Detail $Detail
    }
}

# Pre-flight checks
Record-Check -Id 'PRE-01' -Name 'Safety guard' -Ok ($null -eq $matchedRefusedUser) -Detail "Running as '$currentIdentity' (not in RefuseCurrentUser)"
Record-Check -Id 'PRE-02' -Name 'Non-admin check' -Ok (-not (Get-IsElevated)) -Detail "is_elevated=$(Get-IsElevated)"

if ([string]::IsNullOrWhiteSpace($InstallerPath) -or -not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
    Record-Check -Id 'PRE-03' -Name 'Installer file check' -Ok $false -Detail "InstallerPath missing or not found: '$InstallerPath'"
    Write-Reports -Mode 'live' -OverallStatus 'fail'
    exit 1
}

$peOk = Test-PEHeader -Path $InstallerPath
$installerSha = Get-FileSHA256Lower -Path $InstallerPath
$shaMatch = $true
$biSha = [string](Get-ObjProp -Obj $buildInfo -Name 'sha256' -Default '')
if (-not [string]::IsNullOrWhiteSpace($biSha)) {
    $shaMatch = ($installerSha -eq $biSha.ToLowerInvariant())
}
Record-Check -Id 'PRE-03' -Name 'Installer PE & SHA-256' -Ok ($peOk -and $shaMatch) -Detail "pe_mz=$peOk sha256=$installerSha build_info_match=$shaMatch"
if (-not ($peOk -and $shaMatch)) {
    Write-Reports -Mode 'live' -OverallStatus 'fail'
    exit 1
}

# Refuse to clobber an existing installation unless it does not exist yet.
$preExistingInstall = Test-Path -LiteralPath $installDir
$preExistingSiblingCmd = Test-Path -LiteralPath (Join-Path $installRoot 'a4sx.cmd')
if ($preExistingInstall) {
    Record-Check -Id 'PRE-04' -Name 'Clean starting state' -Ok $false -Detail "$installDir already exists; start from a clean second-user account"
    Write-Reports -Mode 'live' -OverallStatus 'fail'
    exit 1
}
Record-Check -Id 'PRE-04' -Name 'Clean starting state' -Ok $true -Detail "$installDir absent; sibling a4sx.cmd present=$preExistingSiblingCmd"

# 1. Fresh silent install
$freshLog = Join-Path $ReportDir 'fresh-install.log'
$res = Invoke-ProcessWithTimeout -FilePath $InstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$freshLog") -TimeoutSec $TimeoutSeconds
Record-Check -Id 'INS-01' -Name 'Fresh silent install' -Ok ($res.ExitCode -eq 0 -and (Test-Path -LiteralPath $installDir)) -Detail "exit=$($res.ExitCode) log=$freshLog"

# 2. Verify all 4 binaries + SHA-256
$binErrors = New-Object System.Collections.Generic.List[string]
$desktopPath = Join-Path $installDir 'desktop-install.json'
$desktopObj = $null
if (Test-Path -LiteralPath $desktopPath -PathType Leaf) {
    $desktopObj = Get-Content -LiteralPath $desktopPath -Raw -Encoding UTF8 | ConvertFrom-Json
}
foreach ($exe in $CORE_BINARIES) {
    $p = Join-Path $installDir $exe
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        $binErrors.Add("missing $exe")
        continue
    }
    $got = Get-FileSHA256Lower -Path $p
    $biBins = Get-ObjProp -Obj $buildInfo -Name 'binaries' -Default $null
    if ($null -ne $biBins) {
        $exp = [string](Get-ObjProp -Obj $biBins -Name $exe -Default '')
        if (-not [string]::IsNullOrEmpty($exp) -and ($got -ne $exp.ToLowerInvariant())) {
            $binErrors.Add("$exe build-info sha mismatch: $got != $exp")
        }
    }
    $deskHashes = Get-ObjProp -Obj $desktopObj -Name 'file_hashes' -Default $null
    if ($null -ne $deskHashes) {
        $expD = [string](Get-ObjProp -Obj $deskHashes -Name $exe -Default '')
        if ([string]::IsNullOrEmpty($expD) -or ($got -ne $expD.ToLowerInvariant())) {
            $binErrors.Add("$exe desktop-install sha mismatch: $got != $expD")
        }
    }
}
Record-Check -Id 'BIN-01' -Name '4-binary SHA-256 check' -Ok ($binErrors.Count -eq 0) -Detail $(if ($binErrors.Count -eq 0) { 'All 4 binaries present and SHA-256 verified' } else { $binErrors -join '; ' })

# 3. Validate install-manifest.json
$manifestPath = Join-Path $installDir 'install-manifest.json'
$manErrors = New-Object System.Collections.Generic.List[string]
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    $manErrors.Add('install-manifest.json missing')
}
else {
    try {
        $man = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $manV = Get-ObjProp -Obj $man -Name 'v' -Default $null
        if ($manV -ne 1) { $manErrors.Add("v=$manV != 1") }
        foreach ($prop in $man.PSObject.Properties) {
            if ($ALLOWED_MANIFEST_KEYS -notcontains $prop.Name) {
                $manErrors.Add("unknown key: $($prop.Name)")
            }
        }
        $files = @(Get-ObjProp -Obj $man -Name 'files' -Default @())
        if ($files.Count -ne 3) { $manErrors.Add("files count=$($files.Count) != 3") }
        foreach ($f in $files) {
            $leaf = [System.IO.Path]::GetFileName([string]$f)
            if ($MANIFEST_ALLOW_BINS -notcontains $leaf) {
                $manErrors.Add("disallowed file in manifest: $f")
            }
        }
        $manTask = [string](Get-ObjProp -Obj $man -Name 'scheduled_task' -Default '')
        if (-not [string]::IsNullOrEmpty($manTask) -and ($manTask -ne $expectedTaskName)) {
            $manErrors.Add("scheduled_task='$manTask' != '$expectedTaskName'")
        }
    }
    catch {
        $manErrors.Add("parse error: $($_.Exception.Message)")
    }
}
Record-Check -Id 'MAN-01' -Name 'install-manifest.json schema' -Ok ($manErrors.Count -eq 0) -Detail $(if ($manErrors.Count -eq 0) { 'Valid v1 schema with strict 3-binary allowlist' } else { $manErrors -join '; ' })

# 4. Validate desktop-install.json
$deskErrors = New-Object System.Collections.Generic.List[string]
if ($null -eq $desktopObj) {
    $deskErrors.Add('desktop-install.json missing or unreadable')
}
else {
    $deskV = Get-ObjProp -Obj $desktopObj -Name 'v' -Default $null
    $deskAppVer = [string](Get-ObjProp -Obj $desktopObj -Name 'app_version' -Default '')
    $deskCliVer = [string](Get-ObjProp -Obj $desktopObj -Name 'cli_version' -Default '')
    if ($deskV -ne 1) { $deskErrors.Add("v=$deskV != 1") }
    if ($deskAppVer -ne $ExpectedVersion) { $deskErrors.Add("app_version='$deskAppVer' != '$ExpectedVersion'") }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedCLIVersion) -and $deskCliVer -ne $ExpectedCLIVersion) {
        $deskErrors.Add("cli_version='$deskCliVer' != '$ExpectedCLIVersion'")
    }
    $wantProxy = Join-Path $installDir 'a4sx-ipc-proxy.exe'
    $extras = @(Get-ObjProp -Obj $desktopObj -Name 'extra_files' -Default @())
    if ($extras.Count -ne 1 -or -not ([string]$extras[0]).Equals($wantProxy, [System.StringComparison]::OrdinalIgnoreCase)) {
        $deskErrors.Add("extra_files invalid: $($extras -join ', ')")
    }
}
Record-Check -Id 'MAN-02' -Name 'desktop-install.json schema' -Ok ($deskErrors.Count -eq 0) -Detail $(if ($deskErrors.Count -eq 0) { "Valid v1 schema (app_version=$ExpectedVersion)" } else { $deskErrors -join '; ' })

# 5. ARP entry
$arpErrors = New-Object System.Collections.Generic.List[string]
$requiredARP = @('DisplayName', 'DisplayVersion', 'Publisher', 'InstallLocation', 'DisplayIcon', 'UninstallString', 'QuietUninstallString', 'InstallDate', 'NoModify', 'NoRepair', 'EstimatedSize')
if (-not (Test-Path -LiteralPath $ARP_REG_PATH)) {
    $arpErrors.Add("missing key $ARP_REG_PATH")
}
else {
    foreach ($val in $requiredARP) {
        $v = Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName $val
        if ($null -eq $v -or "$v" -eq '') {
            $arpErrors.Add("missing $val")
        }
    }
    if ((Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName 'DisplayVersion') -ne $ExpectedVersion) {
        $arpErrors.Add('DisplayVersion mismatch')
    }
    if ((Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName 'Publisher') -ne 'crossVault GmbH') {
        $arpErrors.Add('Publisher mismatch')
    }
    if ([int](Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName 'NoModify') -ne 1) {
        $arpErrors.Add('NoModify != 1')
    }
    if ([int](Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName 'NoRepair') -ne 1) {
        $arpErrors.Add('NoRepair != 1')
    }
}
Record-Check -Id 'ARP-01' -Name 'Apps & Features registration' -Ok ($arpErrors.Count -eq 0) -Detail $(if ($arpErrors.Count -eq 0) { "$ARP_REG_PATH verified" } else { $arpErrors -join '; ' })

# 6. HKCU\Run\a4sx
$wantRunVal = '"' + (Join-Path $installDir 'a4sx-mesh.exe') + '" --hidden --signin'
$gotRunVal = Get-RegValueOrNull -KeyPath $RUN_REG_PATH -ValueName $RUN_VALUE_NAME
Record-Check -Id 'REG-01' -Name 'HKCU Run autostart' -Ok ($gotRunVal -eq $wantRunVal) -Detail "got='$gotRunVal' expected='$wantRunVal'"

# 6b. Start Menu shortcut
$startMenuExists = Test-Path -LiteralPath $startMenuLnk -PathType Leaf
Record-Check -Id 'SHC-01' -Name 'Start Menu shortcut' -Ok $startMenuExists -Detail "path='$startMenuLnk' exists=$startMenuExists"

# 7. Watchdog Scheduled Task
$taskErrors = New-Object System.Collections.Generic.List[string]
$schtasks = Join-Path ([Environment]::GetFolderPath('System')) 'schtasks.exe'
$taskQuery = Invoke-ProcessWithTimeout -FilePath $schtasks -ArgumentList @('/Query', '/TN', $expectedTaskName, '/XML') -TimeoutSec 30
if ($taskQuery.ExitCode -ne 0) {
    $taskErrors.Add("schtasks /Query failed exit=$($taskQuery.ExitCode)")
}
else {
    try {
        [xml]$tx = $taskQuery.StdOut
        $ns = New-Object System.Xml.XmlNamespaceManager($tx.NameTable)
        $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
        $logon = $tx.SelectSingleNode('//t:Principals/t:Principal/t:LogonType', $ns)
        $runLvl = $tx.SelectSingleNode('//t:Principals/t:Principal/t:RunLevel', $ns)
        $interval = $tx.SelectSingleNode('//t:Triggers/t:LogonTrigger/t:Repetition/t:Interval', $ns)
        $multi = $tx.SelectSingleNode('//t:Settings/t:MultipleInstancesPolicy', $ns)
        $limit = $tx.SelectSingleNode('//t:Settings/t:ExecutionTimeLimit', $ns)
        $prio = $tx.SelectSingleNode('//t:Settings/t:Priority', $ns)
        $cmd = $tx.SelectSingleNode('//t:Actions/t:Exec/t:Command', $ns)
        if ($null -eq $logon -or $logon.InnerText -ne 'InteractiveToken') { $taskErrors.Add('LogonType != InteractiveToken') }
        if ($null -eq $runLvl -or $runLvl.InnerText -ne 'LeastPrivilege') { $taskErrors.Add('RunLevel != LeastPrivilege') }
        if ($null -eq $interval -or $interval.InnerText -ne 'PT2M') { $taskErrors.Add('Interval != PT2M') }
        if ($null -eq $multi -or $multi.InnerText -ne 'IgnoreNew') { $taskErrors.Add('MultipleInstancesPolicy != IgnoreNew') }
        if ($null -eq $limit -or $limit.InnerText -ne 'PT0S') { $taskErrors.Add('ExecutionTimeLimit != PT0S') }
        if ($null -eq $prio -or $prio.InnerText -ne '7') { $taskErrors.Add('Priority != 7') }
        $wantCmd = Join-Path $installDir 'a4sx-watchdog.exe'
        $gotCmd = if ($null -ne $cmd) { [string]$cmd.InnerText } else { '' }
        if ($null -eq $cmd -or -not $gotCmd.Equals($wantCmd, [System.StringComparison]::OrdinalIgnoreCase)) {
            $taskErrors.Add("Command='$gotCmd' != '$wantCmd'")
        }
    }
    catch {
        $taskErrors.Add("XML parse error: $($_.Exception.Message)")
    }
}
Record-Check -Id 'TSK-01' -Name 'Watchdog scheduled task' -Ok ($taskErrors.Count -eq 0) -Detail $(if ($taskErrors.Count -eq 0) { "$expectedTaskName verified" } else { $taskErrors -join '; ' })

# 8. 0.1.5-beta Upgrade Simulation
$seededDataFiles = @{}
if (-not $SkipUpgradeSimulation) {
    $keysDir = Join-Path $userDataDir 'keys'
    [void](New-Item -ItemType Directory -Path $keysDir -Force)
    $cellsFile = Join-Path $userDataDir 'cells.json'
    $keyFile   = Join-Path $keysDir 'verify-dummy.key'
    $setFile   = Join-Path $userDataDir 'settings.json'
    Write-Utf8NoBom -Path $cellsFile -Content '{"verify_dummy": true}'
    Write-Utf8NoBom -Path $keyFile   -Content 'dummy-key-material-not-real'
    Write-Utf8NoBom -Path $setFile   -Content '{"theme": "dark"}'
    foreach ($df in @($cellsFile, $keyFile, $setFile)) {
        $seededDataFiles[$df] = Get-FileSHA256Lower -Path $df
    }

    # Seed 0.1.5-beta desktop-install.json + plugin/shortcut fields + legacy Run\a4sx-mesh.
    $oldDesk = [ordered]@{
        v           = 1
        cli_version = '1.0.5'
        app_version = '0.1.5-beta'
        file_hashes = @{}
        extra_files = @((Join-Path $installDir 'a4sx-ipc-proxy.exe'))
    }
    Write-Utf8NoBom -Path $desktopPath -Content (($oldDesk | ConvertTo-Json -Depth 4) + "`n")

    $dummyPlugin = Join-Path $userDataDir 'claude-code-plugin\a4sx-mesh'
    $dummyMkt    = Join-Path $userDataDir 'claude-code-plugin'
    $dummyLnk    = Join-Path ([Environment]::GetFolderPath('Programs')) 'a4sx.lnk'
    $oldMan = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $oldMan | Add-Member -NotePropertyName 'shortcut_path' -NotePropertyValue $dummyLnk -Force
    $oldMan | Add-Member -NotePropertyName 'plugin_dir' -NotePropertyValue $dummyPlugin -Force
    $oldMan | Add-Member -NotePropertyName 'marketplace_dir' -NotePropertyValue $dummyMkt -Force
    $oldMan | Add-Member -NotePropertyName 'plugin_registered' -NotePropertyValue $true -Force
    $oldMan | Add-Member -NotePropertyName 'plugin_pre_existing' -NotePropertyValue $true -Force
    Write-Utf8NoBom -Path $manifestPath -Content (($oldMan | ConvertTo-Json -Depth 6) + "`n")

    Set-ItemProperty -LiteralPath $RUN_REG_PATH -Name $LEGACY_RUN_NAME -Value ('"' + (Join-Path $installDir 'a4sx-mesh.exe') + '" --hidden') -Type String

    $upgLog = Join-Path $ReportDir 'upgrade.log'
    $upgRes = Invoke-ProcessWithTimeout -FilePath $InstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$upgLog") -TimeoutSec $TimeoutSeconds
    $upgErrors = New-Object System.Collections.Generic.List[string]
    if ($upgRes.ExitCode -ne 0) { $upgErrors.Add("exit=$($upgRes.ExitCode)") }
    $afterDesk = Get-Content -LiteralPath $desktopPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $afterAppVer = [string](Get-ObjProp -Obj $afterDesk -Name 'app_version' -Default '')
    if ($afterAppVer -ne $ExpectedVersion) { $upgErrors.Add("app_version='$afterAppVer' != '$ExpectedVersion'") }
    $afterMan = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string](Get-ObjProp -Obj $afterMan -Name 'shortcut_path' -Default '') -ne $dummyLnk) { $upgErrors.Add('shortcut_path not preserved') }
    if ([string](Get-ObjProp -Obj $afterMan -Name 'plugin_dir' -Default '') -ne $dummyPlugin) { $upgErrors.Add('plugin_dir not preserved') }
    if ([string](Get-ObjProp -Obj $afterMan -Name 'marketplace_dir' -Default '') -ne $dummyMkt) { $upgErrors.Add('marketplace_dir not preserved') }
    if (-not [bool](Get-ObjProp -Obj $afterMan -Name 'plugin_registered' -Default $false)) { $upgErrors.Add('plugin_registered not preserved') }
    if (-not [bool](Get-ObjProp -Obj $afterMan -Name 'plugin_pre_existing' -Default $false)) { $upgErrors.Add('plugin_pre_existing not preserved') }
    if ($null -ne (Get-RegValueOrNull -KeyPath $RUN_REG_PATH -ValueName $LEGACY_RUN_NAME)) {
        $upgErrors.Add('legacy Run\a4sx-mesh was not removed')
    }
    foreach ($kv in $seededDataFiles.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $kv.Key -PathType Leaf) -or (Get-FileSHA256Lower -Path $kv.Key) -ne $kv.Value) {
            $upgErrors.Add("user data modified/deleted: $($kv.Key)")
        }
    }
    Record-Check -Id 'UPG-01' -Name '0.1.5-beta upgrade simulation' -Ok ($upgErrors.Count -eq 0) -Detail $(if ($upgErrors.Count -eq 0) { 'Upgrade succeeded; user data, plugin fields preserved; legacy Run removed' } else { $upgErrors -join '; ' })
}
else {
    Add-CheckResult -Id 'UPG-01' -Name '0.1.5-beta upgrade simulation' -Status 'SKIP' -Detail 'Skipped by -SkipUpgradeSimulation'
}

# 9. Downgrade refusal check
if (-not $SkipDowngradeCheck) {
    $dwnLog = Join-Path $ReportDir 'downgrade-refusal.log'
    if (-not [string]::IsNullOrWhiteSpace($DowngradeInstallerPath) -and (Test-Path -LiteralPath $DowngradeInstallerPath -PathType Leaf)) {
        $dwnRes = Invoke-ProcessWithTimeout -FilePath $DowngradeInstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$dwnLog") -TimeoutSec $TimeoutSeconds
        $curVer = (Get-Content -LiteralPath $desktopPath -Raw -Encoding UTF8 | ConvertFrom-Json).app_version
        Record-Check -Id 'DWN-01' -Name 'Downgrade refusal check' -Ok ($dwnRes.ExitCode -ne 0 -and $curVer -eq $ExpectedVersion) -Detail "older installer exit=$($dwnRes.ExitCode) remaining_version=$curVer"
    }
    else {
        # Backup current desktop-install.json, seed newer 99.0.0, run current installer without /ALLOWDOWNGRADE.
        $origDeskRaw = Get-Content -LiteralPath $desktopPath -Raw -Encoding UTF8
        try {
            $newer = $origDeskRaw | ConvertFrom-Json
            $newer.app_version = '99.0.0'
            Write-Utf8NoBom -Path $desktopPath -Content (($newer | ConvertTo-Json -Depth 6) + "`n")
            $dwnRes = Invoke-ProcessWithTimeout -FilePath $InstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$dwnLog") -TimeoutSec $TimeoutSeconds
            $stillVer = (Get-Content -LiteralPath $desktopPath -Raw -Encoding UTF8 | ConvertFrom-Json).app_version
            Record-Check -Id 'DWN-01' -Name 'Downgrade refusal check' -Ok ($dwnRes.ExitCode -ne 0 -and $stillVer -eq '99.0.0') -Detail "simulated 99.0.0 downgrade exit=$($dwnRes.ExitCode) remaining_version=$stillVer log=$dwnLog"
        }
        finally {
            Write-Utf8NoBom -Path $desktopPath -Content $origDeskRaw
        }
    }
}
else {
    Add-CheckResult -Id 'DWN-01' -Name 'Downgrade refusal check' -Status 'SKIP' -Detail 'Skipped by -SkipDowngradeCheck'
}

# 10. Clean silent uninstall & zero leftovers
if (-not $SkipUninstall) {
    $uninsExe = Join-Path $installDir 'unins000.exe'
    $uniLog = Join-Path $ReportDir 'uninstall.log'
    if (-not (Test-Path -LiteralPath $uninsExe -PathType Leaf)) {
        Record-Check -Id 'UNI-01' -Name 'Clean silent uninstall' -Ok $false -Detail "unins000.exe not found at $uninsExe"
    }
    else {
        $uniRes = Invoke-ProcessWithTimeout -FilePath $uninsExe -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$uniLog") -TimeoutSec $TimeoutSeconds
        Record-Check -Id 'UNI-01' -Name 'Clean silent uninstall' -Ok ($uniRes.ExitCode -eq 0) -Detail "exit=$($uniRes.ExitCode) log=$uniLog"
    }

    $leftoverDeadline = (Get-Date).AddSeconds(30)
    do {
        $leftovers = New-Object System.Collections.Generic.List[string]
        if (Test-Path -LiteralPath $installDir) { $leftovers.Add("dir still exists: $installDir") }
        if (-not $preExistingSiblingCmd -and (Test-Path -LiteralPath $installRoot)) {
            $leftovers.Add("empty parent dir still exists: $installRoot")
        }
        if ($preExistingSiblingCmd -and -not (Test-Path -LiteralPath (Join-Path $installRoot 'a4sx.cmd'))) {
            $leftovers.Add('pre-existing sibling a4sx.cmd was removed!')
        }
        if (Test-Path -LiteralPath $ARP_REG_PATH) { $leftovers.Add("ARP key still exists: $ARP_REG_PATH") }
        if ($null -ne (Get-RegValueOrNull -KeyPath $RUN_REG_PATH -ValueName $RUN_VALUE_NAME)) {
            $leftovers.Add('HKCU\Run\a4sx still exists')
        }
        if ($null -ne (Get-RegValueOrNull -KeyPath $STARTUP_APP_PATH -ValueName $RUN_VALUE_NAME)) {
            $leftovers.Add('HKCU\StartupApproved\Run\a4sx still exists')
        }
        if ($null -ne (Get-RegValueOrNull -KeyPath $STARTUP_APP_PATH -ValueName $LEGACY_RUN_NAME)) {
            $leftovers.Add('HKCU\StartupApproved\Run\a4sx-mesh still exists')
        }
        if (Test-Path -LiteralPath $startMenuLnk) { $leftovers.Add("Start Menu shortcut still exists: $startMenuLnk") }
        if (Test-Path -LiteralPath $desktopLnk) { $leftovers.Add("Desktop shortcut still exists: $desktopLnk") }
        $tqAfter = Invoke-ProcessWithTimeout -FilePath $schtasks -ArgumentList @('/Query', '/TN', $expectedTaskName) -TimeoutSec 20
        if ($tqAfter.ExitCode -eq 0) { $leftovers.Add("Watchdog task still exists: $expectedTaskName") }
        if ($leftovers.Count -eq 0) { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $leftoverDeadline)
    foreach ($kv in $seededDataFiles.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $kv.Key -PathType Leaf) -or (Get-FileSHA256Lower -Path $kv.Key) -ne $kv.Value) {
            $leftovers.Add("user data missing/changed after uninstall: $($kv.Key)")
        }
    }
    Record-Check -Id 'UNI-02' -Name 'Zero leftovers & user data preserved' -Ok ($leftovers.Count -eq 0) -Detail $(if ($leftovers.Count -eq 0) { 'All installer artifacts removed; user data preserved' } else { $leftovers -join '; ' })

    # Clean up our own seeded dummy user data files after verifying they survived uninstall.
    foreach ($df in $seededDataFiles.Keys) {
        if (Test-Path -LiteralPath $df) { Remove-Item -LiteralPath $df -Force -ErrorAction SilentlyContinue }
    }
    $keysDirClean = Join-Path $userDataDir 'keys'
    if ((Test-Path -LiteralPath $keysDirClean) -and @(Get-ChildItem -LiteralPath $keysDirClean -Force).Count -eq 0) {
        Remove-Item -LiteralPath $keysDirClean -Force -ErrorAction SilentlyContinue
    }
    if ((Test-Path -LiteralPath $userDataDir) -and @(Get-ChildItem -LiteralPath $userDataDir -Force).Count -eq 0) {
        Remove-Item -LiteralPath $userDataDir -Force -ErrorAction SilentlyContinue
    }
}
else {
    Add-CheckResult -Id 'UNI-01' -Name 'Clean silent uninstall' -Status 'SKIP' -Detail 'Skipped by -SkipUninstall'
    Add-CheckResult -Id 'UNI-02' -Name 'Zero leftovers & user data preserved' -Status 'SKIP' -Detail 'Skipped by -SkipUninstall'
}

$finalStatus = if ($anyFail) { 'fail' } else { 'pass' }
Write-Reports -Mode 'live' -OverallStatus $finalStatus
if ($anyFail) { exit 1 }
exit 0
