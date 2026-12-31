<#
.SYNOPSIS
    Read-only artifact and state-snapshot validator for the a4sx Mesh per-user Windows installer.

.DESCRIPTION
    Validates post-install, post-upgrade, and post-uninstall state either:
      1. Offline against a JSON state snapshot (-StateJson) without touching the live registry,
         filesystem install dirs, or Scheduled Tasks (safe to run inside any account).
      2. Live read-only inspection (-Live) inside a dedicated non-admin second Windows user.
         Refuses (exit code 2) when the current user matches -RefuseCurrentUser (default: 'exampleuser').

    This script never installs, uninstalls, modifies registry keys, alters Scheduled Tasks, or
    deletes user data.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\check-installer-artifacts.ps1 `
        -StateJson .\snapshot-post-upgrade.json -Phase post-upgrade

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\check-installer-artifacts.ps1 `
        -Live -Phase post-install -ExpectedVersion 0.1.6 -ExpectedCLIVersion 1.0.6
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$StateJson = '',

    [Parameter(Mandatory = $false)]
    [switch]$Live,

    [Parameter(Mandatory = $false)]
    [ValidateSet('', 'post-install', 'post-upgrade', 'post-uninstall')]
    [string]$Phase = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedVersion = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedCLIVersion = '',

    [Parameter(Mandatory = $false)]
    [string]$ExpectedUserSID = '',

    [Parameter(Mandatory = $false)]
    [string]$ReportPath = '',

    [Parameter(Mandatory = $false)]
    [string[]]$RefuseCurrentUser = @('exampleuser')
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
$REQUIRED_ARP_VALUES = @(
    'DisplayName', 'DisplayVersion', 'Publisher', 'InstallLocation',
    'DisplayIcon', 'UninstallString', 'QuietUninstallString',
    'InstallDate', 'NoModify', 'NoRepair', 'EstimatedSize'
)
$PRESERVABLE_MANIFEST_FIELDS = @(
    'shortcut_path', 'plugin_dir', 'marketplace_dir',
    'plugin_registered', 'plugin_pre_existing'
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
    param([string[]]$RefusedList)
    $current = Get-CurrentUserNames
    foreach ($entry in $RefusedList) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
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

function Has-ObjProp {
    param(
        [object]$Obj,
        [string]$Name
    )
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [System.Collections.IDictionary]) {
        return $Obj.Contains($Name)
    }
    return ($null -ne $Obj.PSObject.Properties[$Name])
}

function Get-ObjPropertyNames {
    param([object]$Obj)
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Obj) { return $out }
    if ($Obj -is [System.Collections.IDictionary]) {
        foreach ($k in $Obj.Keys) { $out.Add([string]$k) }
        return $out
    }
    foreach ($p in $Obj.PSObject.Properties) { $out.Add([string]$p.Name) }
    return $out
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

function Get-LeafWindowsPath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $norm = $Path.Replace('/', '\').TrimEnd('\')
    $idx = $norm.LastIndexOf('\')
    if ($idx -lt 0) { return $norm }
    return $norm.Substring($idx + 1)
}

function Get-FileSHA256Lower {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Read-Utf8JsonFile {
    param([string]$Path)
    $enc = New-Object System.Text.UTF8Encoding($false)
    $raw = [System.IO.File]::ReadAllText($Path, $enc)
    if ($raw.Length -gt 0 -and [int]$raw[0] -eq 0xFEFF) {
        $raw = $raw.Substring(1)
    }
    return ($raw | ConvertFrom-Json)
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Get-RegValueOrNull {
    param([string]$KeyPath, [string]$ValueName)
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $null }
    $item = Get-Item -LiteralPath $KeyPath
    return $item.GetValue($ValueName, $null)
}

function Read-LiveStateSnapshot {
    param([string]$PhaseHint)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $userSID = $identity.User.Value
    $installRoot = Join-Path $env:LOCALAPPDATA 'Programs\a4sx'
    $installDir = Join-Path $installRoot 'native'
    $startMenuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'a4sx Mesh.lnk'
    $desktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'a4sx Mesh.lnk'
    $taskName = Get-WatchdogTaskNameForSID -UserSID $userSID

    $bins = [ordered]@{}
    $sidecars = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $installDir -PathType Container) {
        foreach ($exe in $CORE_BINARIES) {
            $p = Join-Path $installDir $exe
            if (Test-Path -LiteralPath $p -PathType Leaf) {
                $bins[$exe] = (Get-FileSHA256Lower -Path $p)
            }
        }
        foreach ($entry in (Get-ChildItem -LiteralPath $installDir -Force)) {
            $nl = $entry.Name.ToLowerInvariant()
            if ($nl -like '*.old.*' -or $nl -like '*.prev.*' -or $nl -like '*.failed.*' -or
                $nl -eq 'install-manifest.json' -or $nl -eq 'desktop-install.json' -or $nl -eq 'update.lock') {
                $sidecars.Add($entry.Name)
            }
        }
    }

    $parentSiblings = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $installRoot -PathType Container) {
        foreach ($entry in (Get-ChildItem -LiteralPath $installRoot -Force)) {
            if (-not $entry.Name.Equals('native', [System.StringComparison]::OrdinalIgnoreCase)) {
                $parentSiblings.Add($entry.Name)
            }
        }
    }

    $manifestObj = $null
    $manifestPath = Join-Path $installDir 'install-manifest.json'
    if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        $manifestObj = Read-Utf8JsonFile -Path $manifestPath
    }

    $desktopObj = $null
    $desktopPath = Join-Path $installDir 'desktop-install.json'
    if (Test-Path -LiteralPath $desktopPath -PathType Leaf) {
        $desktopObj = Read-Utf8JsonFile -Path $desktopPath
    }

    $arpObj = $null
    if (Test-Path -LiteralPath $ARP_REG_PATH) {
        $arpHash = [ordered]@{}
        foreach ($valName in $REQUIRED_ARP_VALUES) {
            $v = Get-RegValueOrNull -KeyPath $ARP_REG_PATH -ValueName $valName
            if ($null -ne $v) { $arpHash[$valName] = $v }
        }
        $arpObj = [pscustomobject]$arpHash
    }

    $taskObj = $null
    $schtasks = Join-Path ([Environment]::GetFolderPath('System')) 'schtasks.exe'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $schtasks
    $psi.Arguments = '/Query /TN "' + $taskName + '" /XML'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $null = $proc.StandardError.ReadToEndAsync()
    $finished = $proc.WaitForExit(30000)
    if (-not $finished) {
        try { $proc.Kill() } catch { }
    }
    else {
        $proc.WaitForExit()
        if ($proc.ExitCode -eq 0) {
            $xmlText = $outTask.Result
            [xml]$tx = $xmlText
            $ns = New-Object System.Xml.XmlNamespaceManager($tx.NameTable)
            $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
            $nLogon = $tx.SelectSingleNode('//t:Principals/t:Principal/t:LogonType', $ns)
            $nRun = $tx.SelectSingleNode('//t:Principals/t:Principal/t:RunLevel', $ns)
            $nInt = $tx.SelectSingleNode('//t:Triggers/t:LogonTrigger/t:Repetition/t:Interval', $ns)
            $nMul = $tx.SelectSingleNode('//t:Settings/t:MultipleInstancesPolicy', $ns)
            $nLim = $tx.SelectSingleNode('//t:Settings/t:ExecutionTimeLimit', $ns)
            $nPri = $tx.SelectSingleNode('//t:Settings/t:Priority', $ns)
            $nCmd = $tx.SelectSingleNode('//t:Actions/t:Exec/t:Command', $ns)
            $taskObj = [pscustomobject]@{
                name                      = $taskName
                logon_type                = $(if ($null -ne $nLogon) { $nLogon.InnerText } else { '' })
                run_level                 = $(if ($null -ne $nRun) { $nRun.InnerText } else { '' })
                interval                  = $(if ($null -ne $nInt) { $nInt.InnerText } else { '' })
                multiple_instances_policy = $(if ($null -ne $nMul) { $nMul.InnerText } else { '' })
                execution_time_limit      = $(if ($null -ne $nLim) { $nLim.InnerText } else { '' })
                priority                  = $(if ($null -ne $nPri) { $nPri.InnerText } else { '' })
                command                   = $(if ($null -ne $nCmd) { $nCmd.InnerText } else { '' })
            }
        }
    }

    $approvedVal = Get-RegValueOrNull -KeyPath $STARTUP_APP_PATH -ValueName $RUN_VALUE_NAME
    $approvedPresent = ($null -ne $approvedVal)
    $approvedDisabled = $false
    if ($approvedPresent -and $approvedVal -is [byte[]] -and $approvedVal.Length -ge 1) {
        $approvedDisabled = ($approvedVal[0] -band 1) -eq 1
    }
    $legacyApprovedPresent = ($null -ne (Get-RegValueOrNull -KeyPath $STARTUP_APP_PATH -ValueName $LEGACY_RUN_NAME))

    return [pscustomobject]@{
        phase                             = $PhaseHint
        user_sid                          = $userSID
        install_root                      = $installRoot
        install_dir                       = $installDir
        install_dir_exists                = (Test-Path -LiteralPath $installDir -PathType Container)
        parent_dir_exists                 = (Test-Path -LiteralPath $installRoot -PathType Container)
        parent_siblings                   = $parentSiblings.ToArray()
        binaries                          = [pscustomobject]$bins
        sidecars                          = $sidecars.ToArray()
        install_manifest                  = $manifestObj
        desktop_install                   = $desktopObj
        arp                               = $arpObj
        run_a4sx                          = (Get-RegValueOrNull -KeyPath $RUN_REG_PATH -ValueName $RUN_VALUE_NAME)
        legacy_run_a4sx_mesh              = (Get-RegValueOrNull -KeyPath $RUN_REG_PATH -ValueName $LEGACY_RUN_NAME)
        startup_approved_present          = $approvedPresent
        startup_approved_disabled_present = $approvedDisabled
        legacy_startup_approved_present   = $legacyApprovedPresent
        watchdog_task                     = $taskObj
        start_menu_lnk_exists             = (Test-Path -LiteralPath $startMenuLnk -PathType Leaf)
        desktop_lnk_exists                = (Test-Path -LiteralPath $desktopLnk -PathType Leaf)
    }
}

# --- Mode Validation ---
$hasStateJson = -not [string]::IsNullOrWhiteSpace($StateJson)
if (($hasStateJson -and $Live) -or (-not $hasStateJson -and -not $Live)) {
    Write-Error 'USAGE: Specify exactly one of -StateJson <path> (offline) or -Live (live read-only).' -ErrorAction Continue
    exit 2
}

# --- Safety Guard for -Live (MUST run before any live registry/file/task access!) ---
$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($Live) {
    $matchedRefused = Get-RefusedUserMatch -RefusedList $RefuseCurrentUser
    if ($null -ne $matchedRefused) {
        Write-Error "REFUSED: check-installer-artifacts.ps1 -Live must NOT run in account '$matchedRefused' (current identity: '$currentIdentity'). Use a dedicated non-admin second Windows user, or pass -StateJson for offline validation." -ErrorAction Continue
        exit 2
    }
    if ([string]::IsNullOrWhiteSpace($Phase)) {
        Write-Error 'USAGE: -Phase (post-install|post-upgrade|post-uninstall) is required with -Live.' -ErrorAction Continue
        exit 2
    }
    $state = Read-LiveStateSnapshot -PhaseHint $Phase
    $modeName = 'live-readonly'
}
else {
    if (-not (Test-Path -LiteralPath $StateJson -PathType Leaf)) {
        Write-Error "ERROR: StateJson file not found: '$StateJson'" -ErrorAction Continue
        exit 2
    }
    $state = Read-Utf8JsonFile -Path $StateJson
    $modeName = 'offline-json'
}

# Resolve effective phase and expected metadata from parameters or snapshot.
if ([string]::IsNullOrWhiteSpace($Phase)) {
    $Phase = [string](Get-ObjProp -Obj $state -Name 'phase' -Default '')
}
if (@('post-install', 'post-upgrade', 'post-uninstall') -notcontains $Phase) {
    Write-Error "ERROR: Invalid or missing Phase '$Phase' (expected post-install, post-upgrade, or post-uninstall)." -ErrorAction Continue
    exit 2
}
if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
    $ExpectedVersion = [string](Get-ObjProp -Obj $state -Name 'expected_version' -Default '0.1.6')
}
if ([string]::IsNullOrWhiteSpace($ExpectedCLIVersion)) {
    $ExpectedCLIVersion = [string](Get-ObjProp -Obj $state -Name 'expected_cli_version' -Default '')
}
if ([string]::IsNullOrWhiteSpace($ExpectedUserSID)) {
    $ExpectedUserSID = [string](Get-ObjProp -Obj $state -Name 'user_sid' -Default '')
}

$expectedTaskName = ''
if (-not [string]::IsNullOrWhiteSpace($ExpectedUserSID)) {
    $expectedTaskName = Get-WatchdogTaskNameForSID -UserSID $ExpectedUserSID
}

$installDir = [string](Get-ObjProp -Obj $state -Name 'install_dir' -Default '')
$checks = New-Object System.Collections.Generic.List[object]
$anyFail = $false

function Add-Check {
    param([string]$Id, [string]$Name, [bool]$Ok, [string]$Detail)
    $status = if ($Ok) { 'PASS' } else { 'FAIL' }
    if (-not $Ok) { $script:anyFail = $true }
    $checks.Add([pscustomobject]@{
        id     = $Id
        name   = $Name
        status = $status
        detail = $Detail
    })
    Write-Host ("[{0}] {1}: {2} - {3}" -f $status, $Id, $Name, $Detail)
}

function Test-UserDataPreserved {
    $expectedData = Get-ObjProp -Obj $state -Name 'expected_user_data_hashes' -Default $null
    $actualData = Get-ObjProp -Obj $state -Name 'user_data_hashes' -Default $null
    if ($null -eq $expectedData) { return }
    $errs = New-Object System.Collections.Generic.List[string]
    foreach ($relPath in (Get-ObjPropertyNames -Obj $expectedData)) {
        $wantHash = ([string](Get-ObjProp -Obj $expectedData -Name $relPath -Default '')).ToLowerInvariant()
        $gotHash = ([string](Get-ObjProp -Obj $actualData -Name $relPath -Default '')).ToLowerInvariant()
        if ([string]::IsNullOrEmpty($gotHash)) {
            $errs.Add("missing user data: $relPath")
        }
        elseif ($gotHash -ne $wantHash) {
            $errs.Add("hash mismatch for ${relPath}: $gotHash != $wantHash")
        }
    }
    Add-Check -Id 'DATA-01' -Name 'User data preserved' -Ok ($errs.Count -eq 0) -Detail $(if ($errs.Count -eq 0) { 'All user data files intact' } else { $errs -join '; ' })
}

if ($Phase -eq 'post-install' -or $Phase -eq 'post-upgrade') {
    $dirExists = [bool](Get-ObjProp -Obj $state -Name 'install_dir_exists' -Default $false)
    Add-Check -Id 'DIR-01' -Name 'Install directory exists' -Ok $dirExists -Detail "install_dir='$installDir' exists=$dirExists"

    # 4 core binaries + optional build-info hash comparison
    $bins = Get-ObjProp -Obj $state -Name 'binaries' -Default $null
    $buildHashes = Get-ObjProp -Obj $state -Name 'build_info_hashes' -Default $null
    $binErrs = New-Object System.Collections.Generic.List[string]
    foreach ($exe in $CORE_BINARIES) {
        $gotHash = ([string](Get-ObjProp -Obj $bins -Name $exe -Default '')).ToLowerInvariant()
        if ([string]::IsNullOrEmpty($gotHash)) {
            $binErrs.Add("missing $exe")
            continue
        }
        if ($gotHash -notmatch '^[0-9a-f]{64}$') {
            $binErrs.Add("invalid sha256 for $exe")
            continue
        }
        if ($null -ne $buildHashes) {
            $expHash = ([string](Get-ObjProp -Obj $buildHashes -Name $exe -Default '')).ToLowerInvariant()
            if (-not [string]::IsNullOrEmpty($expHash) -and $gotHash -ne $expHash) {
                $binErrs.Add("$exe build-info sha mismatch: $gotHash != $expHash")
            }
        }
    }
    Add-Check -Id 'BIN-01' -Name '4-binary presence and SHA-256' -Ok ($binErrs.Count -eq 0) -Detail $(if ($binErrs.Count -eq 0) { 'All 4 core binaries present and valid' } else { $binErrs -join '; ' })

    # install-manifest.json v1 schema
    $man = Get-ObjProp -Obj $state -Name 'install_manifest' -Default $null
    $manErrs = New-Object System.Collections.Generic.List[string]
    if ($null -eq $man) {
        $manErrs.Add('install_manifest missing')
    }
    else {
        $v = Get-ObjProp -Obj $man -Name 'v' -Default $null
        if ($v -ne 1) { $manErrs.Add("v=$v != 1") }
        foreach ($k in (Get-ObjPropertyNames -Obj $man)) {
            if ($ALLOWED_MANIFEST_KEYS -notcontains $k) {
                $manErrs.Add("unknown key: $k")
            }
        }
        $files = @(Get-ObjProp -Obj $man -Name 'files' -Default @())
        if ($files.Count -ne 3) {
            $manErrs.Add("files count=$($files.Count) != 3")
        }
        else {
            $leaves = New-Object System.Collections.Generic.List[string]
            foreach ($f in $files) {
                $leaf = Get-LeafWindowsPath -Path ([string]$f)
                $leaves.Add($leaf.ToLowerInvariant())
                if ($MANIFEST_ALLOW_BINS -notcontains $leaf) {
                    $manErrs.Add("disallowed file in manifest: $f")
                }
            }
            if ($leaves.Contains('a4sx-ipc-proxy.exe')) {
                $manErrs.Add('a4sx-ipc-proxy.exe must not be in install-manifest files')
            }
        }
        $manTask = [string](Get-ObjProp -Obj $man -Name 'scheduled_task' -Default '')
        if (-not [string]::IsNullOrEmpty($manTask) -and -not [string]::IsNullOrEmpty($expectedTaskName)) {
            if ($manTask -ne $expectedTaskName) {
                $manErrs.Add("scheduled_task='$manTask' != '$expectedTaskName'")
            }
        }
    }
    Add-Check -Id 'MAN-01' -Name 'install-manifest.json schema' -Ok ($manErrs.Count -eq 0) -Detail $(if ($manErrs.Count -eq 0) { 'Valid v1 schema with strict 3-binary allowlist' } else { $manErrs -join '; ' })

    # desktop-install.json v1 schema
    $desk = Get-ObjProp -Obj $state -Name 'desktop_install' -Default $null
    $deskErrs = New-Object System.Collections.Generic.List[string]
    if ($null -eq $desk) {
        $deskErrs.Add('desktop_install missing')
    }
    else {
        $dv = Get-ObjProp -Obj $desk -Name 'v' -Default $null
        if ($dv -ne 1) { $deskErrs.Add("v=$dv != 1") }
        $appVer = [string](Get-ObjProp -Obj $desk -Name 'app_version' -Default '')
        if ($appVer -ne $ExpectedVersion) { $deskErrs.Add("app_version='$appVer' != '$ExpectedVersion'") }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedCLIVersion)) {
            $cliVer = [string](Get-ObjProp -Obj $desk -Name 'cli_version' -Default '')
            if ($cliVer -ne $ExpectedCLIVersion) { $deskErrs.Add("cli_version='$cliVer' != '$ExpectedCLIVersion'") }
        }
        $fhashes = Get-ObjProp -Obj $desk -Name 'file_hashes' -Default $null
        foreach ($exe in $CORE_BINARIES) {
            $dh = ([string](Get-ObjProp -Obj $fhashes -Name $exe -Default '')).ToLowerInvariant()
            $bh = ([string](Get-ObjProp -Obj $bins -Name $exe -Default '')).ToLowerInvariant()
            if ([string]::IsNullOrEmpty($dh)) {
                $deskErrs.Add("file_hashes missing $exe")
            }
            elseif (-not [string]::IsNullOrEmpty($bh) -and $dh -ne $bh) {
                $deskErrs.Add("file_hashes mismatch for ${exe}: $dh != $bh")
            }
        }
        $extras = @(Get-ObjProp -Obj $desk -Name 'extra_files' -Default @())
        $wantProxy = ($installDir.TrimEnd('\') + '\a4sx-ipc-proxy.exe')
        if ($extras.Count -ne 1 -or -not ([string]$extras[0]).Equals($wantProxy, [System.StringComparison]::OrdinalIgnoreCase)) {
            $deskErrs.Add("extra_files invalid: '$($extras -join ', ')' (expected '$wantProxy')")
        }
    }
    Add-Check -Id 'MAN-02' -Name 'desktop-install.json schema' -Ok ($deskErrs.Count -eq 0) -Detail $(if ($deskErrs.Count -eq 0) { "Valid v1 schema (app_version=$ExpectedVersion)" } else { $deskErrs -join '; ' })

    # ARP entry
    $arp = Get-ObjProp -Obj $state -Name 'arp' -Default $null
    $arpErrs = New-Object System.Collections.Generic.List[string]
    if ($null -eq $arp) {
        $arpErrs.Add("missing key $ARP_REG_PATH")
    }
    else {
        foreach ($vn in $REQUIRED_ARP_VALUES) {
            $vv = Get-ObjProp -Obj $arp -Name $vn -Default $null
            if ($null -eq $vv -or "$vv" -eq '') {
                $arpErrs.Add("missing $vn")
            }
        }
        if ([string](Get-ObjProp -Obj $arp -Name 'DisplayVersion' -Default '') -ne $ExpectedVersion) {
            $arpErrs.Add('DisplayVersion mismatch')
        }
        if ([string](Get-ObjProp -Obj $arp -Name 'Publisher' -Default '') -ne 'crossVault GmbH') {
            $arpErrs.Add('Publisher mismatch')
        }
        if ([int](Get-ObjProp -Obj $arp -Name 'NoModify' -Default 0) -ne 1) {
            $arpErrs.Add('NoModify != 1')
        }
        if ([int](Get-ObjProp -Obj $arp -Name 'NoRepair' -Default 0) -ne 1) {
            $arpErrs.Add('NoRepair != 1')
        }
    }
    Add-Check -Id 'ARP-01' -Name 'Apps & Features registration' -Ok ($arpErrs.Count -eq 0) -Detail $(if ($arpErrs.Count -eq 0) { "$ARP_REG_PATH verified" } else { $arpErrs -join '; ' })

    # HKCU\Run\a4sx
    $gotRun = Get-ObjProp -Obj $state -Name 'run_a4sx' -Default $null
    $hasCustomRun = Has-ObjProp -Obj $state -Name 'expected_run_a4sx'
    if ($hasCustomRun) {
        $wantRun = Get-ObjProp -Obj $state -Name 'expected_run_a4sx' -Default $null
    }
    else {
        $wantRun = '"' + $installDir.TrimEnd('\') + '\a4sx-mesh.exe" --hidden --signin'
    }
    Add-Check -Id 'REG-01' -Name 'HKCU Run autostart' -Ok ($gotRun -eq $wantRun) -Detail "got='$gotRun' expected='$wantRun'"

    # Watchdog scheduled task
    $task = Get-ObjProp -Obj $state -Name 'watchdog_task' -Default $null
    $taskErrs = New-Object System.Collections.Generic.List[string]
    if ($null -eq $task) {
        $taskErrs.Add('watchdog_task missing')
    }
    else {
        $tName = [string](Get-ObjProp -Obj $task -Name 'name' -Default '')
        if (-not [string]::IsNullOrEmpty($expectedTaskName) -and $tName -ne $expectedTaskName) {
            $taskErrs.Add("name='$tName' != '$expectedTaskName'")
        }
        if ([string](Get-ObjProp -Obj $task -Name 'logon_type' -Default '') -ne 'InteractiveToken') { $taskErrs.Add('LogonType != InteractiveToken') }
        if ([string](Get-ObjProp -Obj $task -Name 'run_level' -Default '') -ne 'LeastPrivilege') { $taskErrs.Add('RunLevel != LeastPrivilege') }
        if ([string](Get-ObjProp -Obj $task -Name 'interval' -Default '') -ne 'PT2M') { $taskErrs.Add('Interval != PT2M') }
        if ([string](Get-ObjProp -Obj $task -Name 'multiple_instances_policy' -Default '') -ne 'IgnoreNew') { $taskErrs.Add('MultipleInstancesPolicy != IgnoreNew') }
        if ([string](Get-ObjProp -Obj $task -Name 'execution_time_limit' -Default '') -ne 'PT0S') { $taskErrs.Add('ExecutionTimeLimit != PT0S') }
        if ([string](Get-ObjProp -Obj $task -Name 'priority' -Default '') -ne '7') { $taskErrs.Add('Priority != 7') }
        $wantCmd = $installDir.TrimEnd('\') + '\a4sx-watchdog.exe'
        $gotCmd = [string](Get-ObjProp -Obj $task -Name 'command' -Default '')
        if (-not $gotCmd.Equals($wantCmd, [System.StringComparison]::OrdinalIgnoreCase)) {
            $taskErrs.Add("Command='$gotCmd' != '$wantCmd'")
        }
    }
    Add-Check -Id 'TSK-01' -Name 'Watchdog scheduled task' -Ok ($taskErrs.Count -eq 0) -Detail $(if ($taskErrs.Count -eq 0) { 'Watchdog task policy verified' } else { $taskErrs -join '; ' })

    # Start Menu shortcut
    if (Has-ObjProp -Obj $state -Name 'start_menu_lnk_exists') {
        $smPresent = [bool](Get-ObjProp -Obj $state -Name 'start_menu_lnk_exists' -Default $false)
        Add-Check -Id 'SHC-01' -Name 'Start Menu shortcut exists' -Ok $smPresent -Detail "start_menu_lnk_exists=$smPresent"
    }

    if ($Phase -eq 'post-upgrade') {
        $expectLegacyRemoved = [bool](Get-ObjProp -Obj $state -Name 'expect_legacy_run_removed' -Default $true)
        $legacyVal = Get-ObjProp -Obj $state -Name 'legacy_run_a4sx_mesh' -Default $null
        if ($expectLegacyRemoved) {
            Add-Check -Id 'UPG-01' -Name 'Legacy Run\a4sx-mesh cleaned' -Ok ($null -eq $legacyVal -or "$legacyVal" -eq '') -Detail "legacy_run_a4sx_mesh='$legacyVal'"
        }
        else {
            $wantLegacy = Get-ObjProp -Obj $state -Name 'expected_legacy_run' -Default $null
            Add-Check -Id 'UPG-01' -Name 'Non-a4sx legacy Run preserved' -Ok ($legacyVal -eq $wantLegacy) -Detail "got='$legacyVal' expected='$wantLegacy'"
        }

        if (Has-ObjProp -Obj $state -Name 'startup_approved_disabled_present') {
            $disabledPresent = [bool](Get-ObjProp -Obj $state -Name 'startup_approved_disabled_present' -Default $false)
            Add-Check -Id 'UPG-02' -Name 'StartupApproved disabled cleared' -Ok (-not $disabledPresent) -Detail "startup_approved_disabled_present=$disabledPresent"
        }

        $expectedPreserved = Get-ObjProp -Obj $state -Name 'expected_manifest_preserved' -Default $null
        if ($null -ne $expectedPreserved) {
            $presErrs = New-Object System.Collections.Generic.List[string]
            foreach ($field in $PRESERVABLE_MANIFEST_FIELDS) {
                if (Has-ObjProp -Obj $expectedPreserved -Name $field) {
                    $want = Get-ObjProp -Obj $expectedPreserved -Name $field
                    $got = Get-ObjProp -Obj $man -Name $field -Default $null
                    if ($want -is [bool]) {
                        if ($got -isnot [bool] -or $got -ne $want) {
                            $presErrs.Add("$field got='$got' != '$want'")
                        }
                    }
                    else {
                        if ([string]$got -ne [string]$want) {
                            $presErrs.Add("$field got='$got' != '$want'")
                        }
                    }
                }
            }
            Add-Check -Id 'UPG-03' -Name 'Manifest plugin/shortcut fields preserved' -Ok ($presErrs.Count -eq 0) -Detail $(if ($presErrs.Count -eq 0) { 'All preserved manifest fields match' } else { $presErrs -join '; ' })
        }
    }

    Test-UserDataPreserved
}
elseif ($Phase -eq 'post-uninstall') {
    $dirExists = [bool](Get-ObjProp -Obj $state -Name 'install_dir_exists' -Default $false)
    Add-Check -Id 'UNI-01' -Name 'Install directory removed' -Ok (-not $dirExists) -Detail "install_dir_exists=$dirExists"

    $preSiblings = @(Get-ObjProp -Obj $state -Name 'pre_existing_siblings' -Default @())
    $curSiblings = @(Get-ObjProp -Obj $state -Name 'parent_siblings' -Default @())
    $parentExists = [bool](Get-ObjProp -Obj $state -Name 'parent_dir_exists' -Default $false)
    if ($preSiblings.Count -gt 0) {
        $missingSibs = New-Object System.Collections.Generic.List[string]
        foreach ($s in $preSiblings) {
            $found = $false
            foreach ($c in $curSiblings) {
                if (([string]$c).Equals([string]$s, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $found = $true
                    break
                }
            }
            if (-not $found) { $missingSibs.Add([string]$s) }
        }
        $okParent = $parentExists -and ($missingSibs.Count -eq 0)
        $detailParent = if ($okParent) { "Parent retained with siblings: $($preSiblings -join ', ')" } else { "parent_exists=$parentExists missing=$($missingSibs -join ', ')" }
        Add-Check -Id 'UNI-02' -Name 'Parent dir sibling preservation' -Ok $okParent -Detail $detailParent
    }
    else {
        Add-Check -Id 'UNI-02' -Name 'Empty parent dir removed' -Ok (-not $parentExists) -Detail "parent_dir_exists=$parentExists"
    }

    $bins = Get-ObjProp -Obj $state -Name 'binaries' -Default $null
    $binLeft = @()
    foreach ($exe in $CORE_BINARIES) {
        if (-not [string]::IsNullOrEmpty([string](Get-ObjProp -Obj $bins -Name $exe -Default ''))) {
            $binLeft += $exe
        }
    }
    $sidecars = @(Get-ObjProp -Obj $state -Name 'sidecars' -Default @())
    Add-Check -Id 'UNI-03' -Name 'Binaries and sidecars removed' -Ok ($binLeft.Count -eq 0 -and $sidecars.Count -eq 0) -Detail "binaries_left=[$($binLeft -join ', ')] sidecars_left=[$($sidecars -join ', ')]"

    $arp = Get-ObjProp -Obj $state -Name 'arp' -Default $null
    Add-Check -Id 'UNI-04' -Name 'ARP entry removed' -Ok ($null -eq $arp) -Detail "arp_present=$($null -ne $arp)"

    $gotRun = Get-ObjProp -Obj $state -Name 'run_a4sx' -Default $null
    if (Has-ObjProp -Obj $state -Name 'expected_run_a4sx') {
        $wantRun = Get-ObjProp -Obj $state -Name 'expected_run_a4sx' -Default $null
        Add-Check -Id 'UNI-05' -Name 'Custom Run\a4sx preserved' -Ok ($gotRun -eq $wantRun) -Detail "got='$gotRun' expected='$wantRun'"
    }
    else {
        $saPresent = [bool](Get-ObjProp -Obj $state -Name 'startup_approved_present' -Default $false)
        $saDisabled = [bool](Get-ObjProp -Obj $state -Name 'startup_approved_disabled_present' -Default $false)
        $runClean = ($null -eq $gotRun -or "$gotRun" -eq '') -and (-not $saPresent) -and (-not $saDisabled)
        Add-Check -Id 'UNI-05' -Name 'HKCU Run\a4sx and StartupApproved removed' -Ok $runClean -Detail "run_a4sx='$gotRun' startup_approved_present=$saPresent startup_approved_disabled_present=$saDisabled"
    }

    $gotTask = Get-ObjProp -Obj $state -Name 'watchdog_task' -Default $null
    Add-Check -Id 'UNI-06' -Name 'Watchdog task removed' -Ok ($null -eq $gotTask) -Detail "task_present=$($null -ne $gotTask)"

    $smExists = [bool](Get-ObjProp -Obj $state -Name 'start_menu_lnk_exists' -Default $false)
    $dtExists = [bool](Get-ObjProp -Obj $state -Name 'desktop_lnk_exists' -Default $false)
    Add-Check -Id 'UNI-07' -Name 'Shortcuts removed' -Ok (-not $smExists -and -not $dtExists) -Detail "start_menu=$smExists desktop=$dtExists"

    Test-UserDataPreserved
}

$passed = @($checks | Where-Object { $_.status -eq 'PASS' }).Count
$failed = @($checks | Where-Object { $_.status -eq 'FAIL' }).Count
$overall = if ($anyFail) { 'fail' } else { 'pass' }

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $report = [ordered]@{
        schema_version = 'a4sx.artifact-check/1'
        mode           = $modeName
        phase          = $Phase
        status         = $overall
        current_user   = $currentIdentity
        summary        = [ordered]@{
            total  = $checks.Count
            passed = $passed
            failed = $failed
        }
        checks         = $checks
    }
    $reportDir = Split-Path -Parent $ReportPath
    if (-not [string]::IsNullOrWhiteSpace($reportDir) -and -not (Test-Path -LiteralPath $reportDir)) {
        [void](New-Item -ItemType Directory -Path $reportDir -Force)
    }
    Write-Utf8NoBom -Path $ReportPath -Content (($report | ConvertTo-Json -Depth 6) + "`n")
}

Write-Host ("Summary ({0}/{1}): {2} passed, {3} failed -> {4}" -f $modeName, $Phase, $passed, $failed, $overall)
if ($anyFail) { exit 1 }
exit 0
