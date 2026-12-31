#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Install the Windows Option A privileged proxy half (`os_user_separate`, a4sx §8.8 (b))
  as a hardened Windows Service using a dedicated virtual service account and explicit
  protected DACLs.

.DESCRIPTION
  Run ONCE as Administrator OUTSIDE any Antigravity / agent session:
    1. Verifies C-elev for -AgentUser (checks whether -AgentUser belongs to
       BUILTIN\Administrators; if so, warns that the cell MUST remain `reduced` and
       refuses to grant BUILTIN\Administrators an ACE on the key tree).
    2. Installs split_bridge.py under %ProgramFiles%\a4sx (Admin/SYSTEM write only).
    3. Creates a Windows Service `a4sx-agy-proxy-<CellName>` running under virtual
       service account `NT SERVICE\a4sx-agy-proxy-<CellName>` (unrestricted service SID,
       no password, cannot log on interactively).
    4. Creates %ProgramData%\a4sx-proxy\<CellName>\keys and \state with explicit
       protected DACLs (`icacls /inheritance:r` — zero inheritance, zero Everyone/Users/
       Authenticated Users, zero access for -AgentUser).
    5. Locks the Service Control Manager (SCM) DACL via `sc.exe sdset` so only SYSTEM
       and Administrators can query/reconfigure/stop the service (agent cannot steer).
    6. Prints the post-install `hap_isolation_check.py` verification command to run AS
       the standard -AgentUser BEFORE declaring `os_user_separate`.

  SAFETY: This script NEVER touches existing user `~/.agent-mdx`, `~/.claude`,
  `cells.json`, `mesh-join.key`, or `control.json`.
#>#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$')]
    [string]$CellName,

    [Parameter(Mandatory = $true)]
    [string]$AgentUser,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^msh_[0-9a-f]{32}$')]
    [string]$MeshId,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$')]
    [string]$MeshName,

    [string]$PythonExe = (Get-Command python.exe -ErrorAction Stop).Source,
    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'a4sx'),
    [string]$DataRoot = (Join-Path $env:ProgramData 'a4sx-proxy'),
    [switch]$AllowAdministratorsAce
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = "a4sx-agy-proxy-$CellName"
$ServiceAccount = "NT SERVICE\$ServiceName"

# 1. Resolve AgentUser SID and run C-elev membership check
$agentNt = New-Object System.Security.Principal.NTAccount($AgentUser)
$agentSidObj = $agentNt.Translate([System.Security.Principal.SecurityIdentifier])
$AgentSid = $agentSidObj.Value

$adminGroupSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$adminGroupName = $adminGroupSid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
$adminMembers = @()
try {
    $adminMembers = Get-LocalGroupMember -Group $adminGroupName -ErrorAction Stop | ForEach-Object { $_.SID.Value }
} catch {
    # Wording not final
    Write-Warning "Could not enumerate local Administrators group ($_); failing C-elev closed."
    $adminMembers = @($AgentSid)
}

$AgentIsAdmin = $adminMembers -contains $AgentSid
if ($AgentIsAdmin) {
    # Wording not final
    Write-Warning (
        "C-elev FAILED for '$AgentUser' ($AgentSid): user is a member of BUILTIN\Administrators. " +
        "UAC is NOT a security boundary; this cell MUST declare isolation='reduced' / " +
        "key_custody='agent_readable'. Use a separate STANDARD Windows user for os_user_separate."
    )
    if ($AllowAdministratorsAce) {
        # Wording not final
        throw "Refusing -AllowAdministratorsAce because AgentUser is in BUILTIN\Administrators (C-elev failed)."
    }
}

# 2. Copy split_bridge.py & hap_isolation_check.py into Admin-write-only ProgramFiles tree
$ScriptSourceDir = Split-Path -Parent $PSScriptRoot
$CellDir = Join-Path $DataRoot $CellName
$KeyDir = Join-Path $CellDir 'keys'
$StateDir = Join-Path $CellDir 'state'
$PipeName = "\\.\pipe\a4sx-proxy-$CellName"
$DisplayName = "a4sx Antigravity Proxy ($CellName)"

# S4 MUST: Verify the Python interpreter directory ACL is writable ONLY by Administrators / SYSTEM / TrustedInstaller.
# Refuses (throws) on ANY non-admin write/modify/full-control ACE (including C:\PythonXY with Authenticated Users:Modify).
$PythonDir = Split-Path -Parent $PythonExe
$allowedWriteSids = @(
    'S-1-5-18',                                                           # NT AUTHORITY\SYSTEM
    'S-1-5-32-544',                                                       # BUILTIN\Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',     # NT SERVICE\TrustedInstaller
    'S-1-3-0'                                                             # CREATOR OWNER
)
$writeMask = [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
    -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions `
    -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
    -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
    -bor [System.Security.AccessControl.FileSystemRights]::AppendData
$pyAcl = Get-Acl -LiteralPath $PythonDir
foreach ($rule in $pyAcl.Access) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
    if (([int]$rule.FileSystemRights -band [int]$writeMask) -eq 0) { continue }
    $ruleSid = $null
    try { $ruleSid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $ruleSid = $rule.IdentityReference.Value }
    if ($allowedWriteSids -notcontains $ruleSid) {
        # Wording not final
        throw "Refusing Python interpreter '$PythonExe': directory '$PythonDir' grants write/modify access to non-admin trustee '$($rule.IdentityReference)' ($ruleSid). Install Python in an administrator-only directory (e.g. C:\Program Files\Python312)."
    }
}
if ($PythonExe -match '\\Users\\') {
    # Wording not final
    throw "Refusing Python executable '$PythonExe' under a user profile directory. Use a system-wide administrator-owned Python install (e.g. C:\Program Files\Python312\python.exe)."
}

if ($PSCmdlet.ShouldProcess($InstallRoot, "Stage read-only proxy binaries")) {
    New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    Copy-Item -Path (Join-Path $ScriptSourceDir 'split_bridge.py') -Destination $InstallRoot -Force
    Copy-Item -Path (Join-Path $ScriptSourceDir 'hap_isolation_check.py') -Destination $InstallRoot -Force

    # Protected DACL on binaries: Admins & SYSTEM Full; Users Read+Execute only (agent cannot overwrite)
    # Note: ProxySid RX is added below immediately after the service SID is registered.
    & icacls $InstallRoot /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $InstallRoot" }
}

# 3. Create Windows Service with virtual service account + unrestricted service SID
#    Use Start-Process with explicit \" escaping to avoid Windows PowerShell 5.1 native-exe
#    quote mangling (which otherwise causes sc.exe create to exit 1639).
$SplitBridgePath = Join-Path $InstallRoot 'split_bridge.py'
$KeyPath = Join-Path $KeyDir 'cell.key'
$BinPath = "`"$PythonExe`" -I -u `"$SplitBridgePath`" --role proxy --as-service --service-name `"$ServiceName`" --cell $CellName --mesh-id $MeshId --mesh-name $MeshName --endpoint `"$PipeName`" --key-path `"$KeyPath`" --agent-sid $AgentSid"
$BinPathEsc = $BinPath.Replace('"', '\"')

function Invoke-ScExe {
    param(
        [Parameter(Mandatory = $true)][string]$ArgString,
        [Parameter(Mandatory = $true)][string]$ActionLabel
    )
    $proc = Start-Process -FilePath 'sc.exe' -ArgumentList $ArgString -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0) {
        throw "sc.exe $ActionLabel failed (exit $($proc.ExitCode))"
    }
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Create hardened Windows Service ($ServiceAccount)")) {
    $createArgs = "create `"$ServiceName`" binPath= `"$BinPathEsc`" obj= `"$ServiceAccount`" start= auto DisplayName= `"$DisplayName`""
    Invoke-ScExe -ArgString $createArgs -ActionLabel 'create'

    Invoke-ScExe -ArgString "sidtype `"$ServiceName`" unrestricted" -ActionLabel 'sidtype'

    # Lock SCM DACL: SYSTEM and Administrators full control; standard users read-status only (no config/stop/start)
    $ScmSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)'
    Invoke-ScExe -ArgString "sdset `"$ServiceName`" `"$ScmSddl`"" -ActionLabel 'sdset'

    # Pre-register Application Event Log source (non-fatal) so Event Viewer formats service messages cleanly
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
            New-EventLog -LogName Application -Source $ServiceName
        }
    } catch {
        # Wording not final
        Write-Warning "Could not pre-register EventLog source '$ServiceName' (non-fatal): $_"
    }
}

# Resolve the newly registered service SID
$svcNt = New-Object System.Security.Principal.NTAccount($ServiceAccount)
$ProxySid = $svcNt.Translate([System.Security.Principal.SecurityIdentifier]).Value

# Ensure the virtual service account itself has Read+Execute on staged proxy binaries
if ($PSCmdlet.ShouldProcess($InstallRoot, "Grant virtual service SID Read+Execute on proxy binaries")) {
    & icacls $InstallRoot /grant "*$ProxySid`:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls RX grant for $ProxySid failed on $InstallRoot" }
}

# 4. Create proxy-owned cell & state directories with explicit PROTECTED DACLs (C-ACL)
#    and set ownership to SYSTEM (*S-1-5-18) BEFORE stripping Administrators inheritance
#    so pre-planted files do not retain BUILTIN\Administrators ownership (implicit WRITE_DAC).
#    Note: $KeyDir is intentionally NOT pre-created here so `split_bridge.py --role proxy-init`
#    creates it atomically via CreateDirectoryW with explicit protected D:P SDDL (refusing any
#    pre-existing directory).
foreach ($dir in @($CellDir, $StateDir)) {
    if ($PSCmdlet.ShouldProcess($dir, "Set SYSTEM owner and apply protected DACL (C-ACL)")) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null

        # Set owner of dir and any pre-planted files inside it to SYSTEM (*S-1-5-18) first
        # while the elevated admin setup process still has traverse access for /T.
        & icacls $dir /setowner '*S-1-5-18' /T /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed on $dir" }

        # /inheritance:r removes inherited Users / Authenticated Users / Everyone / Administrators ACEs!
        $icaclsArgs = @(
            $dir,
            '/inheritance:r',
            '/grant:r', "*$ProxySid`:(OI)(CI)F",
            '/grant:r', '*S-1-5-18:(OI)(CI)F'
        )
        if ($AllowAdministratorsAce -and (-not $AgentIsAdmin)) {
            $icaclsArgs += @('/grant:r', '*S-1-5-32-544:(OI)(CI)F')
        }
        & icacls @icaclsArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed on $dir" }
    }
}

# Wording not final
Write-Host ""
Write-Host "Installed Windows Option A split proxy service:"
Write-Host "  Service:     $ServiceName ($ServiceAccount / $ProxySid)"
Write-Host "  Agent user:  $AgentUser ($AgentSid) [C-elev admin=$AgentIsAdmin]"
Write-Host "  Key dir:     $KeyDir (staged atomically by --role proxy-init: SYSTEM owner + proxy SID DACL)"
Write-Host "  Pipe name:   $PipeName (created by service with FILE_FLAG_FIRST_PIPE_INSTANCE & PIPE_REJECT_REMOTE_CLIENTS)"
Write-Host ""
Write-Host "Next steps (required before declaring key_custody=os_user_separate):"
Write-Host "  1. Stage the cell key into $KeyDir as Administrator via proxy-init (source key file must live in an administrator-only directory outside $AgentUser's profile, never under $AgentUser):"
Write-Host "       `"$PythonExe`" -I `"$SplitBridgePath`" --role proxy-init --cell $CellName --mesh-id $MeshId --key-dir `"$KeyDir`" --proxy-sid $ProxySid --agent-sid $AgentSid --key-file `"<admin-only-key-file>`""
Write-Host "  2. Sign out / clean any a4sx credentials from $AgentUser (§8.8 (b) check 4)."
Write-Host "  3. Start service: Start-Service $ServiceName"
Write-Host "  4. As standard user '$AgentUser', run hap_isolation_check.py with planted canaries:"
Write-Host "       python `"$InstallRoot\hap_isolation_check.py`" --key-dir `"$KeyDir`" --socket-dir `"$StateDir`" --pipe `"$PipeName`" --proxy-sid $ProxySid --agent-sid $AgentSid --control-file <ctrl> --canary-file key=`"$KeyDir\canary.txt`"=CANARY"
Write-Host ""
Write-Host "Teardown / uninstall (Elevated PowerShell):"
Write-Host "  Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue; sc.exe delete $ServiceName"
Write-Host "  if ([System.Diagnostics.EventLog]::SourceExists('$ServiceName')) { Remove-EventLog -Source '$ServiceName' }"
