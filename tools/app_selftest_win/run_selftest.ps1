#Requires -Version 5.1
<#
.SYNOPSIS
  Automated UI walkthrough, UIA accessibility name audit, and visual diff self-test
  for the a4sx Mesh Windows desktop app (a4sx-mesh.exe).

.DESCRIPTION
  Launches a4sx-mesh.exe in a completely isolated throwaway profile (fresh
  XDG_STATE_HOME, XDG_CONFIG_HOME, WEBVIEW2_USER_DATA_FOLDER, CLAUDE_CONFIG_DIR,
  CODEX_HOME, TEMP/TMP) so it never collides with or alters live cells, running
  a4sx-mesh instances, watchdog processes, or HKCU\Run\a4sx.

  Walks every primary view (This computer, Traffic, Meshes + subtabs, Accounts)
  and opens/closes key dialogs (Add a chat, Create new cell, Create new mesh,
  Settings + sections) using UI Automation InvokePattern + hardened SendKeys {ESC}.
  Verifies zero missing UIA names and zero clipped visible interactive controls,
  supports multi-viewport resize sweeps (-Sizes), optional keyboard-only Tab focus
  audits (-CheckKeyboard), captures PNG screenshots, and runs
  tools/app_selftest_win/img_diff.py to produce Markdown and HTML diff reports.

.PARAMETER AppExe
  Path to a4sx-mesh.exe to test.

.PARAMETER OutDir
  Output directory for screenshots, metadata JSON, and diff reports.

.PARAMETER BaselineDir
  Directory of baseline PNGs. Required unless -UpdateBaseline or -SkipVisualDiff is used.

.PARAMETER UpdateBaseline
  Write captured screenshots into -BaselineDir instead of diffing against existing ones.

.PARAMETER Sizes
  Optional comma-separated list of WxH window sizes to sweep (window-only resize
  via MoveWindow, never changing global Windows display settings/DPI/theme), e.g.
  "540x400,1240x800,1366x768". When set, screenshots are named <size>-<step>.png.

.PARAMETER CheckKeyboard
  Run a bounded keyboard-only Tab focus audit inside 'This computer' and the
  'Create new mesh' modal, verifying focus moves and never traps/escapes the modal.

.PARAMETER KeyboardTabs
  Number of Tab presses per keyboard audit target (default: 10).

.PARAMETER CheckKeyboardAllSizes
  When both -Sizes and -CheckKeyboard are set, run keyboard audit at every size
  instead of only the primary viewport.

.PARAMETER SimulateBrokenButton
  Optional fault injection for negative self-testing:
    missing-name:<substr>   Drop UIA Name on the first matching interactive control.
    unclickable:<substr>    Fail InvokePattern check on the first matching action button.
    visual-tamper:<slug>    Paint a red defect patch into the captured PNG before diffing.

.EXAMPLE
  # Capture initial baselines
  .\run_selftest.ps1 -AppExe C:\path\to\a4sx-mesh.exe -OutDir .\out -BaselineDir .\baselines -UpdateBaseline

  # Verify against baselines
  .\run_selftest.ps1 -AppExe C:\path\to\a4sx-mesh.exe -OutDir .\out -BaselineDir .\baselines
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$AppExe,

  [Parameter(Mandatory = $true)]
  [string]$OutDir,

  [string]$BaselineDir = '',

  [switch]$UpdateBaseline,

  [string]$WorkRoot = '',

  [switch]$KeepWorkRoot,

  [int]$WindowWidth = 1240,

  [int]$WindowHeight = 800,

  [string]$Sizes = '',

  [switch]$CheckKeyboard,

  [int]$KeyboardTabs = 10,

  [switch]$CheckKeyboardAllSizes,

  [int]$TimeoutSeconds = 90,

  [int]$SettleMs = 450,

  [int]$ChannelTolerance = 12,

  [double]$MaxDiffRatio = 0.005,

  [double]$MaxPerceptualDiff = 2.0,

  [string]$SimulateBrokenButton = '',

  [switch]$SkipVisualDiff,

  [string]$PythonExe = 'python'
)

$ErrorActionPreference = 'Stop'
$scriptStart = [System.Diagnostics.Stopwatch]::StartNew()

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class W5Native {
  [StructLayout(LayoutKind.Sequential)]
  public struct RECT {
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
  }

  [DllImport("user32.dll", SetLastError = true)]
  public static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int nWidth, int nHeight, bool bRepaint);

  [DllImport("user32.dll", SetLastError = true)]
  public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

  [DllImport("user32.dll", SetLastError = true)]
  public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

  [DllImport("user32.dll", SetLastError = true)]
  public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);

  [DllImport("user32.dll")]
  public static extern bool SetForegroundWindow(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern bool BringWindowToTop(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern IntPtr GetForegroundWindow();

  [DllImport("user32.dll")]
  public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

  [DllImport("user32.dll")]
  public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

  [DllImport("kernel32.dll")]
  public static extern uint GetCurrentThreadId();

  [DllImport("user32.dll")]
  public static extern bool IsIconic(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

  [DllImport("user32.dll")]
  public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

  public const uint PW_RENDERFULLCONTENT = 0x00000002;
  public const uint SWP_NOZORDER = 0x0004;
  public const uint SWP_SHOWWINDOW = 0x0040;
  public const int SW_RESTORE = 9;
  public const uint KEYEVENTF_KEYUP = 0x0002;
}
"@ -ReferencedAssemblies @('System.Drawing')

$resolvedAppExe = (Resolve-Path -LiteralPath $AppExe).Path
if (-not (Test-Path -LiteralPath $resolvedAppExe -PathType Leaf)) {
  throw "AppExe not found: $AppExe"
}

$outFull = [System.IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Path $outFull -Force | Out-Null

# Parse window size sweep list (preserves W5 single-size behavior when -Sizes is omitted).
$multiSizeMode = -not [string]::IsNullOrWhiteSpace($Sizes)
$sizeTargets = New-Object System.Collections.Generic.List[object]
if ($multiSizeMode) {
  foreach ($tok in ($Sizes -split ',')) {
    $t = $tok.Trim()
    if (-not $t) { continue }
    if ($t -notmatch '^(\d+)x(\d+)$') {
      throw "Invalid -Sizes entry '$t' (expected WxH, e.g. 1240x800)"
    }
    $sw = [int]$Matches[1]
    $sh = [int]$Matches[2]
    if ($sw -lt 200 -or $sh -lt 200) {
      throw "Invalid -Sizes entry '$t' (width and height must be >= 200)"
    }
    $sizeTargets.Add([pscustomobject]@{ Label = "${sw}x${sh}"; Width = $sw; Height = $sh })
  }
  if ($sizeTargets.Count -eq 0) {
    throw "-Sizes was provided but contained no valid WxH entries"
  }
} else {
  $sizeTargets.Add([pscustomobject]@{ Label = "${WindowWidth}x${WindowHeight}"; Width = $WindowWidth; Height = $WindowHeight })
}

$keyboardSizeLabel = $sizeTargets[0].Label
if ($multiSizeMode) {
  foreach ($st in $sizeTargets) {
    if ($st.Label -eq '1240x800') { $keyboardSizeLabel = $st.Label; break }
  }
}

$createdWorkRoot = $false
if ([string]::IsNullOrWhiteSpace($WorkRoot)) {
  $WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("w5c-selftest-" + [Guid]::NewGuid().ToString('N').Substring(0, 12))
  $createdWorkRoot = $true
}
$workFull = [System.IO.Path]::GetFullPath($WorkRoot)
$subDirs = @{}
foreach ($sub in @('state', 'config', 'wv2', 'claude', 'codex', 'tmp')) {
  $p = Join-Path $workFull $sub
  New-Item -ItemType Directory -Path $p -Force | Out-Null
  $subDirs[$sub] = $p
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$imgDiffPy = Join-Path $scriptDir 'img_diff.py'
if (-not $SkipVisualDiff -and -not (Test-Path -LiteralPath $imgDiffPy)) {
  throw "img_diff.py not found at $imgDiffPy"
}

# Interactive ControlTypes whose visible instances MUST expose a non-empty UIA Name.
$interactiveTypes = @(
  'Button', 'Edit', 'CheckBox', 'ComboBox', 'TabItem',
  'Hyperlink', 'MenuItem', 'RadioButton', 'Slider'
)

# Parse optional fault injection mode.
$simMode = ''
$simTarget = ''
if (-not [string]::IsNullOrWhiteSpace($SimulateBrokenButton)) {
  $idx = $SimulateBrokenButton.IndexOf(':')
  if ($idx -gt 0) {
    $simMode = $SimulateBrokenButton.Substring(0, $idx).Trim().ToLowerInvariant()
    $simTarget = $SimulateBrokenButton.Substring($idx + 1).Trim()
  } else {
    $simMode = $SimulateBrokenButton.Trim().ToLowerInvariant()
    $simTarget = 'any'
  }
}

$simMissingApplied = $false
$simUnclickableApplied = $false
$simVisualApplied = $false

function Match-SimTarget {
  param([string]$Target, [string]$Candidate)
  if ([string]::IsNullOrWhiteSpace($Target) -or $Target -eq 'any') { return $true }
  if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
  return $Candidate.IndexOf($Target, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Get-ControlList {
  param([System.Windows.Automation.AutomationElement]$Win)
  $all = $Win.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition
  )
  $list = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt $all.Count; $i++) {
    $el = $all[$i]
    try {
      $ct = $el.Current.ControlType.ProgrammaticName -replace '^ControlType\.', ''
      if ($ct -notin $interactiveTypes) { continue }
      if ($el.Current.IsOffscreen) { continue }
      $r = $el.Current.BoundingRectangle
      if ([double]::IsInfinity($r.Width) -or [double]::IsNaN($r.Width) -or $r.Width -lt 2 -or $r.Height -lt 2) { continue }
      $list.Add([pscustomobject]@{
        Element = $el
        Type    = $ct
        Name    = [string]$el.Current.Name
        AutoId  = [string]$el.Current.AutomationId
        Enabled = [bool]$el.Current.IsEnabled
        Left    = [double]$r.Left
        Top     = [double]$r.Top
        Right   = [double]$r.Right
        Bottom  = [double]$r.Bottom
        Width   = [double]$r.Width
        Height  = [double]$r.Height
        Rect    = "$([int]$r.X),$([int]$r.Y),$([int]$r.Width)x$([int]$r.Height)"
      })
    } catch {}
  }
  return $list
}

function Find-Control {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [string]$AutoId = '',
    [string]$Name = '',
    [string]$ControlType = '',
    [switch]$AllowSubstring,
    [switch]$IncludeOffscreen
  )
  if (-not $IncludeOffscreen) {
    $all = Get-ControlList -Win $Win
    foreach ($c in $all) {
      if ($ControlType -and $c.Type -ne $ControlType) { continue }
      if ($AutoId -and $c.AutoId -eq $AutoId) { return $c }
    }
    if ($Name) {
      foreach ($c in $all) {
        if ($ControlType -and $c.Type -ne $ControlType) { continue }
        $trimmed = $c.Name.Trim()
        if ($AllowSubstring) {
          if ($trimmed.IndexOf($Name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $c }
        } else {
          if ($trimmed.Equals($Name, [System.StringComparison]::OrdinalIgnoreCase)) { return $c }
        }
      }
    }
    return $null
  }
  $rawAll = $Win.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition
  )
  for ($i = 0; $i -lt $rawAll.Count; $i++) {
    $el = $rawAll[$i]
    try {
      $ct = $el.Current.ControlType.ProgrammaticName -replace '^ControlType\.', ''
      if ($ControlType -and $ct -ne $ControlType) { continue }
      $aid = [string]$el.Current.AutomationId
      $nm = ([string]$el.Current.Name).Trim()
      $matched = $false
      if ($AutoId -and $aid -eq $AutoId) { $matched = $true }
      elseif ($Name) {
        if ($AllowSubstring) {
          if ($nm.IndexOf($Name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $matched = $true }
        } else {
          if ($nm.Equals($Name, [System.StringComparison]::OrdinalIgnoreCase)) { $matched = $true }
        }
      }
      if ($matched) {
        $r = $el.Current.BoundingRectangle
        return [pscustomobject]@{
          Element = $el
          Type    = $ct
          Name    = $nm
          AutoId  = $aid
          Enabled = [bool]$el.Current.IsEnabled
          Left    = if ([double]::IsInfinity($r.Left) -or [double]::IsNaN($r.Left)) { 0.0 } else { [double]$r.Left }
          Top     = if ([double]::IsInfinity($r.Top) -or [double]::IsNaN($r.Top)) { 0.0 } else { [double]$r.Top }
          Right   = if ([double]::IsInfinity($r.Right) -or [double]::IsNaN($r.Right)) { 0.0 } else { [double]$r.Right }
          Bottom  = if ([double]::IsInfinity($r.Bottom) -or [double]::IsNaN($r.Bottom)) { 0.0 } else { [double]$r.Bottom }
          Width   = if ([double]::IsInfinity($r.Width) -or [double]::IsNaN($r.Width)) { 0.0 } else { [double]$r.Width }
          Height  = if ([double]::IsInfinity($r.Height) -or [double]::IsNaN($r.Height)) { 0.0 } else { [double]$r.Height }
          Rect    = "$([int]$r.X),$([int]$r.Y),$([int]$r.Width)x$([int]$r.Height)"
        }
      }
    } catch {}
  }
  return $null
}

function Invoke-Control {
  param(
    [Parameter(Mandatory = $true)]$Control,
    [string]$Label = ''
  )
  if ($simMode -eq 'unclickable' -and -not $script:simUnclickableApplied) {
    $cand = if ($Label) { $Label } else { $Control.Name }
    if ((Match-SimTarget $simTarget $cand) -or (Match-SimTarget $simTarget $Control.AutoId)) {
      $script:simUnclickableApplied = $true
      throw "Simulated broken button: '$cand' (AutoId='$($Control.AutoId)') has no InvokePattern / is unclickable"
    }
  }
  $pat = $null
  if ($Control.Element.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {
    ([System.Windows.Automation.InvokePattern]$pat).Invoke()
    return 'InvokePattern'
  }
  $selPat = $null
  if ($Control.Element.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$selPat)) {
    ([System.Windows.Automation.SelectionItemPattern]$selPat).Select()
    return 'SelectionItemPattern'
  }
  $togPat = $null
  if ($Control.Element.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$togPat)) {
    ([System.Windows.Automation.TogglePattern]$togPat).Toggle()
    return 'TogglePattern'
  }
  $expPat = $null
  if ($Control.Element.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expPat)) {
    $ep = [System.Windows.Automation.ExpandCollapsePattern]$expPat
    if ($ep.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Expanded) {
      $ep.Collapse()
    } else {
      $ep.Expand()
    }
    return 'ExpandCollapsePattern'
  }
  throw "Control '$($Control.Name)' (AutoId='$($Control.AutoId)', Type='$($Control.Type)') exposes no InvokePattern/SelectionItemPattern/TogglePattern/ExpandCollapsePattern"
}

function Set-WindowForegroundRobust {
  param(
    [IntPtr]$Hwnd,
    [int]$Attempts = 5
  )
  if ([W5Native]::IsIconic($Hwnd)) {
    [W5Native]::ShowWindow($Hwnd, [W5Native]::SW_RESTORE) | Out-Null
    Start-Sleep -Milliseconds 120
  }
  for ($try = 0; $try -lt $Attempts; $try++) {
    [W5Native]::BringWindowToTop($Hwnd) | Out-Null
    [W5Native]::SetForegroundWindow($Hwnd) | Out-Null
    Start-Sleep -Milliseconds 100
    $fg = [W5Native]::GetForegroundWindow()
    if ($fg -eq $Hwnd) { return $true }

    # If foreground lock blocked SetForegroundWindow, briefly attach thread input.
    $attached = $false
    $curTid = [W5Native]::GetCurrentThreadId()
    $fgPid = [uint32]0
    $fgTid = [W5Native]::GetWindowThreadProcessId($fg, [ref]$fgPid)
    try {
      if ($fgTid -ne 0 -and $fgTid -ne $curTid) {
        $attached = [W5Native]::AttachThreadInput($curTid, $fgTid, $true)
      }
      [W5Native]::BringWindowToTop($Hwnd) | Out-Null
      [W5Native]::SetForegroundWindow($Hwnd) | Out-Null
    } finally {
      if ($attached) {
        [W5Native]::AttachThreadInput($curTid, $fgTid, $false) | Out-Null
      }
    }
    Start-Sleep -Milliseconds 120
    if ([W5Native]::GetForegroundWindow() -eq $Hwnd) { return $true }
  }
  return ([W5Native]::GetForegroundWindow() -eq $Hwnd)
}

function Resize-AppWindow {
  param(
    [IntPtr]$Hwnd,
    [int]$Width,
    [int]$Height
  )
  # Resize only the throwaway app window itself; never change global display settings.
  if ([W5Native]::IsIconic($Hwnd)) {
    [W5Native]::ShowWindow($Hwnd, [W5Native]::SW_RESTORE) | Out-Null
  }
  $wa = [System.Windows.Forms.Screen]::FromHandle($Hwnd).WorkingArea
  $x = $wa.Left + 20
  $y = $wa.Top + 20
  if (($x + $Width) -gt $wa.Right) { $x = [Math]::Max($wa.Left, $wa.Right - $Width) }
  if (($y + $Height) -gt $wa.Bottom) { $y = [Math]::Max($wa.Top, $wa.Bottom - $Height) }
  if (-not [W5Native]::MoveWindow($Hwnd, $x, $y, $Width, $Height, $true)) {
    [W5Native]::SetWindowPos($Hwnd, [IntPtr]::Zero, $x, $y, $Width, $Height, ([W5Native]::SWP_NOZORDER -bor [W5Native]::SWP_SHOWWINDOW)) | Out-Null
  }
  Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 3 | Out-Null
  Start-Sleep -Milliseconds 350
  $rect = New-Object W5Native+RECT
  [void][W5Native]::GetWindowRect($Hwnd, [ref]$rect)
  return [pscustomobject]@{
    Left   = $rect.Left
    Top    = $rect.Top
    Right  = $rect.Right
    Bottom = $rect.Bottom
    Width  = ($rect.Right - $rect.Left)
    Height = ($rect.Bottom - $rect.Top)
  }
}

function Release-ModifierKeys {
  # Clear any lingering Ctrl/Shift/Alt state after SendKeys shortcuts such as Ctrl+,.
  foreach ($vk in @(0x11, 0x10, 0x12, 0xA2, 0xA3, 0xA0, 0xA1, 0xA4, 0xA5)) {
    [W5Native]::keybd_event([byte]$vk, 0, [W5Native]::KEYEVENTF_KEYUP, [UIntPtr]::Zero)
  }
}

function Send-EscapeToWindow {
  param(
    [IntPtr]$Hwnd,
    [System.Windows.Automation.AutomationElement]$FocusTarget = $null
  )
  Release-ModifierKeys
  $gotFg = Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 5
  if ($null -ne $FocusTarget) {
    try { $FocusTarget.SetFocus() } catch {}
    Start-Sleep -Milliseconds 80
  }
  [System.Windows.Forms.SendKeys]::SendWait('{ESC}')
  Start-Sleep -Milliseconds 250
  return $gotFg
}

function Get-FocusedInfo {
  try {
    $fe = [System.Windows.Automation.AutomationElement]::FocusedElement
    if ($null -eq $fe) { return $null }
    $ct = $fe.Current.ControlType.ProgrammaticName -replace '^ControlType\.', ''
    $nm = ([string]$fe.Current.Name).Trim()
    $aid = [string]$fe.Current.AutomationId
    $rid = ($fe.GetRuntimeId() -join '.')
    $pidVal = [int]$fe.Current.ProcessId
    return [pscustomobject]@{
      Element      = $fe
      ProcessId    = $pidVal
      ControlType  = $ct
      Name         = $nm
      AutoId       = $aid
      RuntimeIdKey = $rid
      Label        = "$ct(id='$aid', name='$nm')"
    }
  } catch {
    return $null
  }
}

function Test-ElementInsideAncestor {
  param(
    [System.Windows.Automation.AutomationElement]$Element,
    [System.Windows.Automation.AutomationElement]$Ancestor,
    [int]$MaxDepth = 24
  )
  if ($null -eq $Element -or $null -eq $Ancestor) { return $false }
  $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
  $cur = $Element
  for ($d = 0; $d -lt $MaxDepth -and $null -ne $cur; $d++) {
    try {
      if ([System.Windows.Automation.Automation]::Compare($cur, $Ancestor)) { return $true }
      $cur = $walker.GetParent($cur)
    } catch { break }
  }
  return $false
}

function Close-DialogWithEscape {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [IntPtr]$Hwnd,
    [string]$CloseAutoId,
    [string]$Slug,
    [int]$TargetPid,
    [string]$WebViewMarker = '',
    [int]$MaxAttempts = 3
  )
  $lastFgHex = '0x0'
  $lastFocusLabel = '(none)'
  for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
    $focusTarget = $null
    if ($attempt -ge 2) {
      # On retry, explicitly focus the modal's close button so WebView2 owns keyboard focus.
      $cbTry = Find-Control -Win $Win -AutoId $CloseAutoId
      if ($null -ne $cbTry) { $focusTarget = $cbTry.Element }
    } else {
      $fiNow = Get-FocusedInfo
      $inWin = ($null -ne $fiNow) -and (Test-ElementInsideAncestor -Element $fiNow.Element -Ancestor $Win)
      if (-not $inWin) {
        $cbTry = Find-Control -Win $Win -AutoId $CloseAutoId
        if ($null -ne $cbTry) { $focusTarget = $cbTry.Element }
      }
    }
    [void](Send-EscapeToWindow -Hwnd $Hwnd -FocusTarget $focusTarget)
    $lastFgHex = ("0x{0:X}" -f [W5Native]::GetForegroundWindow().ToInt64())
    $fiAfter = Get-FocusedInfo
    $lastFocusLabel = if ($null -ne $fiAfter) { "$($fiAfter.Label) pid=$($fiAfter.ProcessId)" } else { '(none)' }
    if (Wait-ForDialogGone -Win $Win -CloseAutoId $CloseAutoId -WaitMs 1800) {
      return $true
    }
  }
  # Clean up dialog so subsequent steps can continue, while reporting the ESC failure cleanly.
  $cb = Find-Control -Win $Win -AutoId $CloseAutoId
  if ($null -ne $cb) { try { Invoke-Control -Control $cb | Out-Null } catch {} }
  $script:failures.Add("[$Slug] dialog '$CloseAutoId' did not close with ESC after $MaxAttempts attempt(s) (fg=$lastFgHex, target=0x$($Hwnd.ToString('X')), focused=$lastFocusLabel)")
  return $false
}

function Get-ModalContainer {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [System.Windows.Automation.AutomationElement]$InsideElement,
    [string]$ExpectedName = ''
  )
  $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
  $cur = $InsideElement
  for ($depth = 0; $depth -lt 10 -and $null -ne $cur; $depth++) {
    try {
      if ([System.Windows.Automation.Automation]::Compare($cur, $Win)) { break }
      $ct = $cur.Current.ControlType.ProgrammaticName
      $loc = [string]$cur.Current.LocalizedControlType
      $nm = ([string]$cur.Current.Name).Trim()
      $cls = [string]$cur.Current.ClassName
      if ($loc -eq 'dialog' -or ($ct -eq 'ControlType.Window' -and $cls -match 'modal') -or ($ExpectedName -and $nm.Equals($ExpectedName, [System.StringComparison]::OrdinalIgnoreCase))) {
        return $cur
      }
    } catch {}
    try { $cur = $walker.GetParent($cur) } catch { break }
  }
  return $null
}

function Test-ElementInsideModal {
  param(
    [System.Windows.Automation.AutomationElement]$Element,
    [System.Windows.Automation.AutomationElement]$Modal,
    [System.Collections.Generic.HashSet[string]]$ModalRuntimeIds
  )
  if ($null -eq $Element) { return $false }
  try {
    $rid = ($Element.GetRuntimeId() -join '.')
    if ($ModalRuntimeIds.Contains($rid)) { return $true }
  } catch {}
  $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
  $cur = $Element
  for ($d = 0; $d -lt 12 -and $null -ne $cur; $d++) {
    try {
      if ([System.Windows.Automation.Automation]::Compare($cur, $Modal)) { return $true }
      $rid = ($cur.GetRuntimeId() -join '.')
      if ($ModalRuntimeIds.Contains($rid)) { return $true }
      $cur = $walker.GetParent($cur)
    } catch { break }
  }
  return $false
}

function Wait-ForDialog {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [string]$CloseAutoId,
    [int]$WaitMs = 4000
  )
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($sw.ElapsedMilliseconds -lt $WaitMs) {
    $c = Find-Control -Win $Win -AutoId $CloseAutoId
    if ($null -ne $c) { return $c }
    Start-Sleep -Milliseconds 150
  }
  return $null
}

function Wait-ForDialogGone {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [string]$CloseAutoId,
    [int]$WaitMs = 3000
  )
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($sw.ElapsedMilliseconds -lt $WaitMs) {
    $c = Find-Control -Win $Win -AutoId $CloseAutoId
    if ($null -eq $c) { return $true }
    Start-Sleep -Milliseconds 150
  }
  return $false
}

function Test-ImageNonBlank {
  param([System.Drawing.Bitmap]$Bmp)
  # Sample a 16x12 grid to make sure WebView2 actually painted content (not a solid window frame).
  $seen = @{}
  for ($gy = 1; $gy -le 12; $gy++) {
    $y = [int](($Bmp.Height - 1) * $gy / 13.0)
    for ($gx = 1; $gx -le 16; $gx++) {
      $x = [int](($Bmp.Width - 1) * $gx / 17.0)
      $px = $Bmp.GetPixel($x, $y)
      $key = "$($px.R >> 3),$($px.G >> 3),$($px.B >> 3)"
      $seen[$key] = $true
    }
  }
  return ($seen.Count -ge 4)
}

function Save-WindowScreenshot {
  param(
    [IntPtr]$Hwnd,
    [string]$Path,
    [string]$Slug
  )
  $rect = New-Object W5Native+RECT
  if (-not [W5Native]::GetWindowRect($Hwnd, [ref]$rect)) {
    throw "GetWindowRect failed for hwnd $Hwnd"
  }
  $w = [Math]::Max(1, $rect.Right - $rect.Left)
  $h = [Math]::Max(1, $rect.Bottom - $rect.Top)

  $bmp = New-Object System.Drawing.Bitmap($w, $h, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  try {
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
      $hdc = $g.GetHdc()
      try {
        [void][W5Native]::PrintWindow($Hwnd, $hdc, [W5Native]::PW_RENDERFULLCONTENT)
      } finally {
        $g.ReleaseHdc($hdc)
      }
    } finally {
      $g.Dispose()
    }

    if (-not (Test-ImageNonBlank -Bmp $bmp)) {
      # Fallback to screen copy if PrintWindow returned a blank buffer.
      [W5Native]::SetForegroundWindow($Hwnd) | Out-Null
      Start-Sleep -Milliseconds 150
      $g2 = [System.Drawing.Graphics]::FromImage($bmp)
      try {
        $g2.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
      } finally {
        $g2.Dispose()
      }
    }

    if ($simMode -eq 'visual-tamper' -and -not $script:simVisualApplied -and (Match-SimTarget $simTarget $Slug)) {
      $script:simVisualApplied = $true
      $g3 = [System.Drawing.Graphics]::FromImage($bmp)
      try {
        $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 220, 20, 60))
        try {
          $g3.FillRectangle($brush, 80, 80, 180, 90)
        } finally {
          $brush.Dispose()
        }
      } finally {
        $g3.Dispose()
      }
    }

    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
  } finally {
    $bmp.Dispose()
  }
}

$auditSteps = New-Object System.Collections.Generic.List[object]
$uiaDump = New-Object System.Collections.Generic.List[object]
$failures = New-Object System.Collections.Generic.List[string]
$keyboardAudit = New-Object System.Collections.Generic.List[object]

function Format-StepSlug {
  param([string]$SizeLabel, [string]$BaseSlug)
  if ($multiSizeMode -and $SizeLabel) { return "$SizeLabel-$BaseSlug" }
  return $BaseSlug
}

function Test-SignedOutOnboarding {
  param([System.Windows.Automation.AutomationElement]$Win)
  $signInBtn = Find-Control -Win $Win -Name 'Sign in to a4sx' -ControlType 'Button' -AllowSubstring
  return ($null -ne $signInBtn)
}

function Record-Step {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [IntPtr]$Hwnd,
    [string]$Slug,
    [string]$SizeLabel = '',
    [string]$Status = 'pass',
    [string]$Note = '',
    [System.Windows.Automation.AutomationElement]$ClipRoot = $null,
    [string]$VisualSkipReason = 'non-visual check',
    [switch]$SkipCapture,
    [switch]$SkipVisual
  )
  $controls = Get-ControlList -Win $Win
  $clipControls = if ($null -ne $ClipRoot) { Get-ControlList -Win $ClipRoot } else { $controls }
  $missingDetails = New-Object System.Collections.Generic.List[string]
  $clippedDetails = New-Object System.Collections.Generic.List[string]
  $ctrlRecords = New-Object System.Collections.Generic.List[object]

  $winRect = New-Object W5Native+RECT
  $hasWinRect = [W5Native]::GetWindowRect($Hwnd, [ref]$winRect)
  $clipTol = 4

  foreach ($c in $controls) {
    $effectiveName = $c.Name.Trim()
    if ($simMode -eq 'missing-name' -and -not $script:simMissingApplied) {
      if ((Match-SimTarget $simTarget $effectiveName) -or (Match-SimTarget $simTarget $c.AutoId)) {
        $script:simMissingApplied = $true
        $effectiveName = ''
      }
    }
    $ctrlRecords.Add([pscustomobject]@{
      type    = $c.Type
      name    = $effectiveName
      autoId  = $c.AutoId
      enabled = $c.Enabled
      rect    = $c.Rect
    })
    if ([string]::IsNullOrWhiteSpace($effectiveName)) {
      $missingDetails.Add("$($c.Type) (AutoId=$($c.AutoId), Rect=$($c.Rect))")
    }
  }

  if ($hasWinRect -and -not $SkipVisual) {
    foreach ($c in $clipControls) {
      if ($c.Left -lt ($winRect.Left - $clipTol) -or $c.Top -lt ($winRect.Top - $clipTol) -or
          $c.Right -gt ($winRect.Right + $clipTol) -or $c.Bottom -gt ($winRect.Bottom + $clipTol)) {
        $clippedDetails.Add("$($c.Type) '$($c.Name.Trim())' (AutoId=$($c.AutoId), Rect=$($c.Rect), Win=$($winRect.Left),$($winRect.Top)..$($winRect.Right),$($winRect.Bottom))")
      }
    }
  }

  $shotName = "$Slug.png"
  if (-not $SkipCapture) {
    $shotPath = Join-Path $outFull $shotName
    Save-WindowScreenshot -Hwnd $Hwnd -Path $shotPath -Slug $Slug
  } else {
    $shotName = ''
  }

  $stepObj = [pscustomobject]@{
    slug                = $Slug
    size                = $SizeLabel
    screenshot          = $shotName
    walkthrough_status  = $Status
    skip_visual         = [bool]$SkipVisual
    visual_skip_reason  = if ($SkipVisual) { $VisualSkipReason } else { '' }
    note                = $Note
    uia_total           = $controls.Count
    uia_missing         = $missingDetails.Count
    uia_missing_details = $missingDetails.ToArray()
    clipped_count       = $clippedDetails.Count
    clipped_details     = $clippedDetails.ToArray()
  }
  $auditSteps.Add($stepObj)
  $uiaDump.Add([pscustomobject]@{
    slug     = $Slug
    size     = $SizeLabel
    controls = $ctrlRecords.ToArray()
  })

  $tag = if ($Status -eq 'pass' -and $missingDetails.Count -eq 0 -and $clippedDetails.Count -eq 0) { 'PASS' } else { 'FAIL' }
  $clipInfo = if ($clippedDetails.Count -gt 0) { " clipped=$($clippedDetails.Count)" } else { '' }
  Write-Host ("[{0}] {1,-30} uia={2}/{3}{4} {5}" -f $tag, $Slug, ($controls.Count - $missingDetails.Count), $controls.Count, $clipInfo, $Note)
}

function Run-DialogCheck {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [IntPtr]$Hwnd,
    [string]$Slug,
    [string]$SizeLabel,
    [int]$TargetPid,
    [string]$WebViewMarker = '',
    [bool]$IsCompact = $false,
    [string]$TriggerAutoId,
    [string]$TriggerName,
    [string]$CloseAutoId
  )
  try {
    $trig = Find-Control -Win $Win -AutoId $TriggerAutoId -Name $TriggerName
    if ($null -eq $trig -and $IsCompact) {
      # On compact (< 900px) layouts, below-the-fold buttons can be scrolled offscreen and sidebar items collapse into the drawer.
      $offTrig = Find-Control -Win $Win -AutoId $TriggerAutoId -Name $TriggerName -IncludeOffscreen
      if ($null -ne $offTrig) {
        $scrollPat = $null
        if ($offTrig.Element.TryGetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern, [ref]$scrollPat)) {
          try { ([System.Windows.Automation.ScrollItemPattern]$scrollPat).ScrollIntoView() } catch {}
          Start-Sleep -Milliseconds 250
          $trig = Find-Control -Win $Win -AutoId $TriggerAutoId -Name $TriggerName
        }
      }
      if ($null -eq $trig) {
        Record-Step -Win $Win -Hwnd $Hwnd -Slug $Slug -SizeLabel $SizeLabel -Status 'pass' -Note "skipped (offscreen/collapsed in compact $SizeLabel layout)" -SkipCapture -SkipVisual
        return
      }
    }
    if ($null -eq $trig) {
      throw "Trigger not found (AutoId='$TriggerAutoId', Name='$TriggerName')"
    }
    $how = Invoke-Control -Control $trig -Label $TriggerName
    $closeBtn = Wait-ForDialog -Win $Win -CloseAutoId $CloseAutoId -WaitMs 4000
    if ($null -eq $closeBtn) {
      throw "Dialog did not open (missing '$CloseAutoId' after $how)"
    }
    Start-Sleep -Milliseconds $SettleMs
    $modalRoot = Get-ModalContainer -Win $Win -InsideElement $closeBtn.Element
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $Slug -SizeLabel $SizeLabel -ClipRoot $modalRoot -Status 'pass' -Note "opened via $how"
  } catch {
    $msg = $_.Exception.Message
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $Slug -SizeLabel $SizeLabel -Status 'fail' -Note $msg -SkipCapture
    return
  }

  # Close dialog via hardened foreground-aware SendKeys {ESC} with retries.
  try {
    [void](Close-DialogWithEscape -Win $Win -Hwnd $Hwnd -CloseAutoId $CloseAutoId -Slug $Slug -TargetPid $TargetPid -WebViewMarker $WebViewMarker)
  } catch {
    $script:failures.Add("[$Slug] ESC close error: $($_.Exception.Message)")
  }
  Start-Sleep -Milliseconds 200
}

function Invoke-KeyboardHomeAudit {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [IntPtr]$Hwnd,
    [string]$SizeLabel,
    [int]$TargetPid,
    [string]$WebViewMarker = '',
    [int]$Tabs = 10
  )
  $slug = Format-StepSlug -SizeLabel $SizeLabel -BaseSlug 'keyboard-home'
  try {
    $homeBtn = Find-Control -Win $Win -Name 'This computer' -ControlType 'Button'
    if ($null -eq $homeBtn) { throw "Nav button 'This computer' not found" }
    [void](Invoke-Control -Control $homeBtn -Label 'This computer')
    Start-Sleep -Milliseconds 300
    [void](Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 5)
    Release-ModifierKeys
    try { $homeBtn.Element.SetFocus() } catch {}
    Start-Sleep -Milliseconds 200

    $trace = New-Object System.Collections.Generic.List[string]
    $distinct = New-Object System.Collections.Generic.HashSet[string]
    $outOfWin = 0
    $prevRid = ''
    $curRun = 0
    $maxRun = 0

    $init = Get-FocusedInfo
    if ($null -ne $init) {
      $inWin = ([W5Native]::GetForegroundWindow() -eq $Hwnd) -and (Test-ElementInsideAncestor -Element $init.Element -Ancestor $Win)
      $distinct.Add($init.RuntimeIdKey) | Out-Null
      $trace.Add("start (inWin=$inWin): $($init.Label) pid=$($init.ProcessId)")
      $prevRid = $init.RuntimeIdKey
      $curRun = 1
      $maxRun = 1
      if (-not $inWin) { $outOfWin++ }
    }

    for ($i = 1; $i -le $Tabs; $i++) {
      if ([W5Native]::GetForegroundWindow() -ne $Hwnd) {
        [void](Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 3)
      }
      [System.Windows.Forms.SendKeys]::SendWait('{TAB}')
      Start-Sleep -Milliseconds 120
      $fi = Get-FocusedInfo
      if ($null -eq $fi) {
        $outOfWin++
        $trace.Add("tab ${i}: (null)")
        continue
      }
      $inWin = ([W5Native]::GetForegroundWindow() -eq $Hwnd) -and (Test-ElementInsideAncestor -Element $fi.Element -Ancestor $Win)
      $distinct.Add($fi.RuntimeIdKey) | Out-Null
      $trace.Add("tab ${i} (inWin=$inWin): $($fi.Label) pid=$($fi.ProcessId)")
      if (-not $inWin) { $outOfWin++ }
      if ($fi.RuntimeIdKey -eq $prevRid) {
        $curRun++
      } else {
        $prevRid = $fi.RuntimeIdKey
        $curRun = 1
      }
      if ($curRun -gt $maxRun) { $maxRun = $curRun }
    }

    $problems = New-Object System.Collections.Generic.List[string]
    if ($distinct.Count -lt 2) { $problems.Add("focus did not move across Tab presses (distinct=$($distinct.Count))") }
    if ($outOfWin -gt 0) { $problems.Add("focus left target window $outOfWin time(s)") }
    if ($maxRun -ge 3) { $problems.Add("focus appeared stuck on one control for $maxRun consecutive states") }

    $status = if ($problems.Count -eq 0) { 'pass' } else { 'fail' }
    $note = if ($problems.Count -eq 0) {
      "$Tabs Tabs visited $($distinct.Count) distinct controls, max_run=$maxRun, out_of_window=0"
    } else {
      $problems -join '; '
    }
    $keyboardAudit.Add([pscustomobject]@{
      slug           = $slug
      target         = 'home'
      size           = $SizeLabel
      tabs_sent      = $Tabs
      distinct_count = $distinct.Count
      out_of_scope   = $outOfWin
      max_stuck_run  = $maxRun
      status         = $status
      trace          = $trace.ToArray()
    })
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $slug -SizeLabel $SizeLabel -Status $status -Note $note -SkipCapture -SkipVisual
  } catch {
    $msg = $_.Exception.Message
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $slug -SizeLabel $SizeLabel -Status 'fail' -Note $msg -SkipCapture -SkipVisual
  }
}

function Invoke-KeyboardModalAudit {
  param(
    [System.Windows.Automation.AutomationElement]$Win,
    [IntPtr]$Hwnd,
    [string]$SizeLabel,
    [int]$TargetPid,
    [string]$WebViewMarker = '',
    [int]$Tabs = 10
  )
  $slug = Format-StepSlug -SizeLabel $SizeLabel -BaseSlug 'keyboard-create-mesh'
  $opened = $false
  try {
    $trig = Find-Control -Win $Win -Name 'New mesh' -ControlType 'Button'
    if ($null -eq $trig) { throw "Trigger button 'New mesh' not found" }
    [void](Invoke-Control -Control $trig -Label 'New mesh')
    $closeBtn = Wait-ForDialog -Win $Win -CloseAutoId 'cmesh-close' -WaitMs 4000
    if ($null -eq $closeBtn) { throw "Create new mesh modal did not open (missing 'cmesh-close')" }
    $opened = $true
    Start-Sleep -Milliseconds 300

    $modalEl = Get-ModalContainer -Win $Win -InsideElement $closeBtn.Element -ExpectedName 'Create new mesh'
    if ($null -eq $modalEl) { throw "Could not locate UIA modal container for 'Create new mesh'" }

    $modalIds = New-Object System.Collections.Generic.HashSet[string]
    try { $modalIds.Add(($modalEl.GetRuntimeId() -join '.')) | Out-Null } catch {}
    $descs = $modalEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    for ($d = 0; $d -lt $descs.Count; $d++) {
      try { $modalIds.Add(($descs[$d].GetRuntimeId() -join '.')) | Out-Null } catch {}
    }

    [void](Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 5)
    Release-ModifierKeys
    Start-Sleep -Milliseconds 150

    $trace = New-Object System.Collections.Generic.List[string]
    $distinct = New-Object System.Collections.Generic.HashSet[string]
    $seenOrder = New-Object System.Collections.Generic.List[string]
    $outOfModal = 0
    $wrapped = $false
    $prevRid = ''
    $curRun = 0
    $maxRun = 0

    $init = Get-FocusedInfo
    if ($null -ne $init) {
      $inModal = ([W5Native]::GetForegroundWindow() -eq $Hwnd) -and (Test-ElementInsideModal -Element $init.Element -Modal $modalEl -ModalRuntimeIds $modalIds)
      if (-not $inModal) { $outOfModal++ }
      $distinct.Add($init.RuntimeIdKey) | Out-Null
      $seenOrder.Add($init.RuntimeIdKey) | Out-Null
      $trace.Add("start (inModal=$inModal): $($init.Label) pid=$($init.ProcessId)")
      $prevRid = $init.RuntimeIdKey
      $curRun = 1
      $maxRun = 1
    }

    for ($i = 1; $i -le $Tabs; $i++) {
      if ([W5Native]::GetForegroundWindow() -ne $Hwnd) {
        [void](Set-WindowForegroundRobust -Hwnd $Hwnd -Attempts 3)
      }
      [System.Windows.Forms.SendKeys]::SendWait('{TAB}')
      Start-Sleep -Milliseconds 120
      $fi = Get-FocusedInfo
      if ($null -eq $fi) {
        $outOfModal++
        $trace.Add("tab ${i}: (null)")
        continue
      }
      $inModal = ([W5Native]::GetForegroundWindow() -eq $Hwnd) -and (Test-ElementInsideModal -Element $fi.Element -Modal $modalEl -ModalRuntimeIds $modalIds)
      if (-not $inModal) { $outOfModal++ }
      if ($seenOrder.Contains($fi.RuntimeIdKey) -and $fi.RuntimeIdKey -ne $prevRid) { $wrapped = $true }
      $distinct.Add($fi.RuntimeIdKey) | Out-Null
      $seenOrder.Add($fi.RuntimeIdKey) | Out-Null
      $trace.Add("tab ${i} (inModal=$inModal): $($fi.Label) pid=$($fi.ProcessId)")
      if ($fi.RuntimeIdKey -eq $prevRid) {
        $curRun++
      } else {
        $prevRid = $fi.RuntimeIdKey
        $curRun = 1
      }
      if ($curRun -gt $maxRun) { $maxRun = $curRun }
    }

    $problems = New-Object System.Collections.Generic.List[string]
    if ($distinct.Count -lt 3) { $problems.Add("modal focus barely moved (distinct=$($distinct.Count))") }
    if ($outOfModal -gt 0) { $problems.Add("focus escaped modal dialog $outOfModal time(s)") }
    if ($maxRun -ge 3) { $problems.Add("focus appeared trapped on one control for $maxRun consecutive states") }

    $status = if ($problems.Count -eq 0) { 'pass' } else { 'fail' }
    $note = if ($problems.Count -eq 0) {
      "$Tabs Tabs, $($distinct.Count) distinct, wrapped=$wrapped, out_of_modal=0, max_run=$maxRun"
    } else {
      $problems -join '; '
    }
    $keyboardAudit.Add([pscustomobject]@{
      slug           = $slug
      target         = 'modal-create-mesh'
      size           = $SizeLabel
      tabs_sent      = $Tabs
      distinct_count = $distinct.Count
      wrapped        = $wrapped
      out_of_scope   = $outOfModal
      max_stuck_run  = $maxRun
      status         = $status
      trace          = $trace.ToArray()
    })
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $slug -SizeLabel $SizeLabel -Status $status -Note $note -SkipCapture -SkipVisual
  } catch {
    $msg = $_.Exception.Message
    Record-Step -Win $Win -Hwnd $Hwnd -Slug $slug -SizeLabel $SizeLabel -Status 'fail' -Note $msg -SkipCapture -SkipVisual
  } finally {
    if ($opened) {
      [void](Close-DialogWithEscape -Win $Win -Hwnd $Hwnd -CloseAutoId 'cmesh-close' -Slug $slug -TargetPid $TargetPid -WebViewMarker $WebViewMarker)
      Start-Sleep -Milliseconds 200
    }
  }
}

$proc = $null
$wv2Marker = $subDirs['wv2'].ToLowerInvariant()
try {
  Write-Host "Starting isolated a4sx-mesh.exe: $resolvedAppExe"
  Write-Host "Throwaway WorkRoot: $workFull"
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $resolvedAppExe
  $psi.Arguments = '--show'
  $psi.UseShellExecute = $false
  $psi.WorkingDirectory = (Split-Path -Parent $resolvedAppExe)
  $psi.EnvironmentVariables['XDG_STATE_HOME'] = $subDirs['state']
  $psi.EnvironmentVariables['XDG_CONFIG_HOME'] = $subDirs['config']
  $psi.EnvironmentVariables['WEBVIEW2_USER_DATA_FOLDER'] = $subDirs['wv2']
  $psi.EnvironmentVariables['CLAUDE_CONFIG_DIR'] = $subDirs['claude']
  $psi.EnvironmentVariables['CODEX_HOME'] = $subDirs['codex']
  $psi.EnvironmentVariables['TEMP'] = $subDirs['tmp']
  $psi.EnvironmentVariables['TMP'] = $subDirs['tmp']
  $psi.EnvironmentVariables['A4SX_RELEASE_WEBVIEW'] = '0'

  $proc = [System.Diagnostics.Process]::Start($psi)
  if ($null -eq $proc) { throw "Failed to start $resolvedAppExe" }
  Write-Host "Spawned PID=$($proc.Id)"

  $root = [System.Windows.Automation.AutomationElement]::RootElement
  $pidCond = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $proc.Id
  )

  $win = $null
  $waitSw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($waitSw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
    if ($proc.HasExited) {
      throw "a4sx-mesh.exe exited early with code $($proc.ExitCode)"
    }
    $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $pidCond)
    if ($wins.Count -gt 0) {
      $candidate = $wins[0]
      $homeBtn = Find-Control -Win $candidate -Name 'This computer' -ControlType 'Button'
      if ($null -ne $homeBtn) {
        $win = $candidate
        break
      }
    }
    Start-Sleep -Milliseconds 300
  }
  if ($null -eq $win) {
    throw "Timed out waiting for a4sx-mesh.exe main window UIA tree after ${TimeoutSeconds}s"
  }

  $hwnd = [IntPtr]$win.Current.NativeWindowHandle
  $firstSize = $sizeTargets[0]
  [void](Resize-AppWindow -Hwnd $hwnd -Width $firstSize.Width -Height $firstSize.Height)

  # Wait briefly for initial snapshot load so 'Checking a4sx...' settles.
  $snapSw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($snapSw.Elapsed.TotalSeconds -lt 10) {
    $texts = $win.FindAll(
      [System.Windows.Automation.TreeScope]::Descendants,
      (New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Text
      ))
    )
    $stillChecking = $false
    for ($i = 0; $i -lt $texts.Count; $i++) {
      try {
        if ($texts[$i].Current.Name -like 'Checking a4sx*') { $stillChecking = $true; break }
      } catch {}
    }
    if (-not $stillChecking -and (
      ((Find-Control -Win $win -AutoId 'setup-harnesses-refresh') -and (Find-Control -Win $win -Name 'Open web console' -AllowSubstring)) -or
      (Test-SignedOutOnboarding -Win $win)
    )) {
      break
    }
    Start-Sleep -Milliseconds 250
  }
  Start-Sleep -Milliseconds $SettleMs
  $signedOutDetected = $false
  Write-Host ("Window ready in {0:F2}s (HWND=0x{1:X}, sizes={2})" -f $waitSw.Elapsed.TotalSeconds, $hwnd.ToInt64(), (($sizeTargets | ForEach-Object { $_.Label }) -join ','))

  foreach ($sz in $sizeTargets) {
    if ($proc.HasExited) {
      throw "a4sx-mesh.exe crashed before size $($sz.Label) (exit code $($proc.ExitCode))"
    }
    $actualRect = Resize-AppWindow -Hwnd $hwnd -Width $sz.Width -Height $sz.Height
    $isCompact = ($sz.Width -lt 900) -or ($sz.Height -lt 500)
    Write-Host ("--- Viewport {0} (actual {1}x{2}{3}) ---" -f $sz.Label, $actualRect.Width, $actualRect.Height, $(if ($isCompact) { ', compact' } else { '' }))
    Start-Sleep -Milliseconds $SettleMs

    # Ensure we start each size pass cleanly on 'This computer'.
    $homeNav = Find-Control -Win $win -Name 'This computer' -ControlType 'Button'
    if ($null -ne $homeNav) {
      try { [void](Invoke-Control -Control $homeNav -Label 'This computer') } catch {}
      Start-Sleep -Milliseconds $SettleMs
    }

    # 1. Primary view: This computer
    $isSignedOut = Test-SignedOutOnboarding -Win $win
    if ($isSignedOut) {
      $signedOutDetected = $true
      Write-Host "  [mode] Signed-out onboarding detected ('Sign in to a4sx' button visible)"
    }
    $homeNote = if ($isSignedOut) {
      "viewport $($actualRect.Width)x$($actualRect.Height); signed-out onboarding ('Sign in to a4sx' visible)"
    } else {
      "viewport $($actualRect.Width)x$($actualRect.Height)"
    }
    Record-Step -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label 'view-home') -SizeLabel $sz.Label -Status 'pass' -Note $homeNote

    if ($isSignedOut) {
      $obSlug = Format-StepSlug $sz.Label 'onboarding-signin'
      $signInBtn = Find-Control -Win $win -Name 'Sign in to a4sx' -ControlType 'Button' -AllowSubstring
      if ($null -ne $signInBtn) {
        Record-Step -Win $win -Hwnd $hwnd -Slug $obSlug -SizeLabel $sz.Label -Status 'pass' -Note "onboarding card visible ('Sign in to a4sx' button present, enabled=$($signInBtn.Enabled))" -SkipCapture -SkipVisual -VisualSkipReason 'onboarding assertion'
      } else {
        Record-Step -Win $win -Hwnd $hwnd -Slug $obSlug -SizeLabel $sz.Label -Status 'fail' -Note "expected 'Sign in to a4sx' button in signed-out onboarding mode" -SkipCapture
      }
    }

    # 2. Dialogs from This computer (signed-in only)
    if ($isSignedOut) {
      foreach ($dSlugBase in @('dialog-add-chat', 'dialog-new-cell', 'dialog-create-mesh')) {
        Record-Step -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label $dSlugBase) -SizeLabel $sz.Label -Status 'pass' -Note 'skip (signed out)' -SkipCapture -SkipVisual -VisualSkipReason 'skip (signed out)'
      }
    } else {
      Run-DialogCheck -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label 'dialog-add-chat')    -SizeLabel $sz.Label -TargetPid $proc.Id -WebViewMarker $wv2Marker -IsCompact $isCompact -TriggerAutoId 'home-add-chat' -TriggerName '+ Add a chat' -CloseAutoId 'addchat-close'
      Run-DialogCheck -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label 'dialog-new-cell')    -SizeLabel $sz.Label -TargetPid $proc.Id -WebViewMarker $wv2Marker -IsCompact $isCompact -TriggerAutoId 'home-new-cell' -TriggerName '+ New cell'   -CloseAutoId 'ccell-close'
      Run-DialogCheck -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label 'dialog-create-mesh') -SizeLabel $sz.Label -TargetPid $proc.Id -WebViewMarker $wv2Marker -IsCompact $isCompact -TriggerAutoId ''              -TriggerName 'New mesh'     -CloseAutoId 'cmesh-close'
    }

    # 3. Primary view: Traffic (signed-in only)
    $tSlug = Format-StepSlug $sz.Label 'view-traffic'
    if ($isSignedOut) {
      Record-Step -Win $win -Hwnd $hwnd -Slug $tSlug -SizeLabel $sz.Label -Status 'pass' -Note 'skip (signed out)' -SkipCapture -SkipVisual -VisualSkipReason 'skip (signed out)'
    } else {
      try {
        $c = Find-Control -Win $win -Name 'Traffic' -ControlType 'Button'
        if ($null -eq $c) { throw "Nav button 'Traffic' not found" }
        $how = Invoke-Control -Control $c -Label 'Traffic'
        Start-Sleep -Milliseconds $SettleMs
        Record-Step -Win $win -Hwnd $hwnd -Slug $tSlug -SizeLabel $sz.Label -Status 'pass' -Note "opened via $how"
      } catch {
        Record-Step -Win $win -Hwnd $hwnd -Slug $tSlug -SizeLabel $sz.Label -Status 'fail' -Note $_.Exception.Message -SkipCapture
      }
    }

    # 4. Primary view: Meshes + subtabs (signed-in only)
    $mSlug = Format-StepSlug $sz.Label 'view-meshes'
    if ($isSignedOut) {
      Record-Step -Win $win -Hwnd $hwnd -Slug $mSlug -SizeLabel $sz.Label -Status 'pass' -Note 'skip (signed out)' -SkipCapture -SkipVisual -VisualSkipReason 'skip (signed out)'
    } else {
      try {
        $c = Find-Control -Win $win -Name 'Meshes' -ControlType 'Button'
        if ($null -eq $c) { throw "Nav button 'Meshes' not found" }
        $how = Invoke-Control -Control $c -Label 'Meshes'
        Start-Sleep -Milliseconds $SettleMs
        Record-Step -Win $win -Hwnd $hwnd -Slug $mSlug -SizeLabel $sz.Label -Status 'pass' -Note "opened via $how"

        $subtabs = @(
          @{ Slug = 'view-meshes-rules';     Name = 'Traffic Rules' },
          @{ Slug = 'view-meshes-approvals'; Name = 'Approvals'     },
          @{ Slug = 'view-meshes-invites';   Name = 'Invites'       },
          @{ Slug = 'view-meshes-settings';  Name = 'Mesh Settings' }
        )
        foreach ($st in $subtabs) {
          $sSlug = Format-StepSlug $sz.Label $st.Slug
          try {
            $tb = Find-Control -Win $win -Name $st.Name -AllowSubstring
            if ($null -eq $tb) { throw "Subtab '$($st.Name)' not found" }
            $sHow = Invoke-Control -Control $tb -Label $st.Name
            Start-Sleep -Milliseconds $SettleMs
            Record-Step -Win $win -Hwnd $hwnd -Slug $sSlug -SizeLabel $sz.Label -Status 'pass' -Note "subtab via $sHow"
          } catch {
            Record-Step -Win $win -Hwnd $hwnd -Slug $sSlug -SizeLabel $sz.Label -Status 'fail' -Note $_.Exception.Message -SkipCapture
          }
        }
      } catch {
        Record-Step -Win $win -Hwnd $hwnd -Slug $mSlug -SizeLabel $sz.Label -Status 'fail' -Note $_.Exception.Message -SkipCapture
      }
    }

    # 5. Primary view: Accounts (matches 'Accounts' in expanded sidebar and 'Accounts & Usage' in compact rail; signed-in only)
    $aSlug = Format-StepSlug $sz.Label 'view-accounts'
    if ($isSignedOut) {
      Record-Step -Win $win -Hwnd $hwnd -Slug $aSlug -SizeLabel $sz.Label -Status 'pass' -Note 'skip (signed out)' -SkipCapture -SkipVisual -VisualSkipReason 'skip (signed out)'
    } else {
      try {
        $c = Find-Control -Win $win -Name 'Accounts' -ControlType 'Button' -AllowSubstring
        if ($null -eq $c) { throw "Nav button 'Accounts' not found" }
        $how = Invoke-Control -Control $c -Label 'Accounts'
        Start-Sleep -Milliseconds $SettleMs
        Record-Step -Win $win -Hwnd $hwnd -Slug $aSlug -SizeLabel $sz.Label -Status 'pass' -Note "opened via $how"
      } catch {
        Record-Step -Win $win -Hwnd $hwnd -Slug $aSlug -SizeLabel $sz.Label -Status 'fail' -Note $_.Exception.Message -SkipCapture
      }
    }

    # 6. Settings dialog (expand Account pill menu -> verify named Settings MenuItem -> close menu -> Ctrl+, -> close via ESC)
    $setSlug = Format-StepSlug $sz.Label 'dialog-settings'
    try {
      $pill = Find-Control -Win $win -AutoId 'account-pill'
      if ($null -eq $pill) { throw "account-pill button not found" }
      $menuHow = Invoke-Control -Control $pill -Label 'account-pill'
      Start-Sleep -Milliseconds 350
      $sItem = Find-Control -Win $win -Name 'Settings' -ControlType 'MenuItem' -AllowSubstring
      if ($null -eq $sItem) { throw "Settings menu item not found after expanding account-pill ($menuHow)" }
      if ([string]::IsNullOrWhiteSpace($sItem.Name)) { throw "Settings menu item is missing UIA Name" }
      # Collapse account menu via hardened ESC, then open Settings with its documented Ctrl+, shortcut
      # (WebView2 throws E_FAIL on UIA InvokePattern for role="menuitem").
      [void](Send-EscapeToWindow -Hwnd $hwnd)
      Start-Sleep -Milliseconds 180
      [void](Set-WindowForegroundRobust -Hwnd $hwnd -Attempts 5)
      Start-Sleep -Milliseconds 100
      [System.Windows.Forms.SendKeys]::SendWait('^,')
      Start-Sleep -Milliseconds 60
      Release-ModifierKeys
      $how = "$menuHow+Ctrl+,"
      $closeBtn = Wait-ForDialog -Win $win -CloseAutoId 'settings-close' -WaitMs 4000
      if ($null -eq $closeBtn) { throw "Settings overlay did not open via $how" }
      Start-Sleep -Milliseconds $SettleMs
      $settingsRoot = Get-ModalContainer -Win $win -InsideElement $closeBtn.Element -ExpectedName 'Settings'
      Record-Step -Win $win -Hwnd $hwnd -Slug $setSlug -SizeLabel $sz.Label -ClipRoot $settingsRoot -Status 'pass' -Note "opened via $how"

      [void](Close-DialogWithEscape -Win $win -Hwnd $hwnd -CloseAutoId 'settings-close' -Slug $setSlug -TargetPid $proc.Id -WebViewMarker $wv2Marker)
      Start-Sleep -Milliseconds 200
    } catch {
      Record-Step -Win $win -Hwnd $hwnd -Slug $setSlug -SizeLabel $sz.Label -Status 'fail' -Note $_.Exception.Message -SkipCapture
    }

    # 7. Optional keyboard-only Tab traversal audit (This computer + Create new mesh modal)
    if ($CheckKeyboard -and ($CheckKeyboardAllSizes -or ($sz.Label -eq $keyboardSizeLabel))) {
      Invoke-KeyboardHomeAudit -Win $win -Hwnd $hwnd -SizeLabel $sz.Label -TargetPid $proc.Id -WebViewMarker $wv2Marker -Tabs $KeyboardTabs
      if ($isSignedOut) {
        Record-Step -Win $win -Hwnd $hwnd -Slug (Format-StepSlug $sz.Label 'keyboard-create-mesh') -SizeLabel $sz.Label -Status 'pass' -Note 'skip (signed out)' -SkipCapture -SkipVisual -VisualSkipReason 'skip (signed out)'
      } else {
        Invoke-KeyboardModalAudit -Win $win -Hwnd $hwnd -SizeLabel $sz.Label -TargetPid $proc.Id -WebViewMarker $wv2Marker -Tabs $KeyboardTabs
      }
    }
  }

  # Sanity check: if a simulation mode was requested, confirm it actually triggered.
  if ($simMode -eq 'missing-name' -and -not $simMissingApplied) {
    $failures.Add("Simulation '$SimulateBrokenButton' never matched any interactive control")
  }
  if ($simMode -eq 'unclickable' -and -not $simUnclickableApplied) {
    $failures.Add("Simulation '$SimulateBrokenButton' never matched any invoked control")
  }
  if ($simMode -eq 'visual-tamper' -and -not $simVisualApplied) {
    $failures.Add("Simulation '$SimulateBrokenButton' never matched any captured screenshot slug")
  }
} finally {
  # Stop ONLY the exact spawned PID and its direct child WebView2 processes (never live a4sx processes).
  if ($null -ne $proc) {
    try {
      if (-not $proc.HasExited) {
        Get-CimInstance Win32_Process -Filter "ParentProcessId = $($proc.Id)" -ErrorAction SilentlyContinue | ForEach-Object {
          Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $proc.WaitForExit(5000) | Out-Null
      }
      # Clean up any detached msedgewebview2 helper still pointing strictly at our unique throwaway wv2 folder.
      Get-CimInstance Win32_Process -Filter "Name = 'msedgewebview2.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.CommandLine -and $_.CommandLine.ToLowerInvariant().Contains($wv2Marker)) {
          Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
      }
    } catch {}
  }

  if (-not $KeepWorkRoot -and $createdWorkRoot -and (Test-Path -LiteralPath $workFull)) {
    for ($attempt = 1; $attempt -le 5; $attempt++) {
      Remove-Item -LiteralPath $workFull -Recurse -Force -ErrorAction SilentlyContinue
      if (-not (Test-Path -LiteralPath $workFull)) { break }
      Start-Sleep -Milliseconds 400
    }
  }
}

$elapsedSec = [Math]::Round($scriptStart.Elapsed.TotalSeconds, 2)
$meta = [pscustomobject]@{
  app_exe                = $resolvedAppExe
  duration_seconds       = $elapsedSec
  window_size            = $sizeTargets[0].Label
  window_sizes           = @($sizeTargets | ForEach-Object { $_.Label })
  check_keyboard         = [bool]$CheckKeyboard
  signed_out_mode        = [bool]$signedOutDetected
  simulate_broken_button = $SimulateBrokenButton
  steps                  = $auditSteps.ToArray()
  keyboard_audit         = $keyboardAudit.ToArray()
  failures               = $failures.ToArray()
}

$metaPath = Join-Path $outFull 'walkthrough.json'
$meta | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $metaPath -Encoding UTF8
$uiaDump | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $outFull 'uia-audit.json') -Encoding UTF8
if ($CheckKeyboard) {
  $keyboardAudit.ToArray() | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $outFull 'keyboard-audit.json') -Encoding UTF8
}

$exitCode = 0
if (-not $SkipVisualDiff) {
  $pyArgs = @(
    $imgDiffPy,
    '--out-dir', $outFull,
    '--meta', $metaPath,
    '--channel-tolerance', "$ChannelTolerance",
    '--max-diff-ratio', "$MaxDiffRatio",
    '--max-perceptual-diff', "$MaxPerceptualDiff"
  )
  if (-not [string]::IsNullOrWhiteSpace($BaselineDir)) {
    $pyArgs += @('--baseline-dir', [System.IO.Path]::GetFullPath($BaselineDir))
  }
  if ($UpdateBaseline) {
    $pyArgs += '--update-baseline'
  }
  & $PythonExe @pyArgs
  $exitCode = $LASTEXITCODE
} else {
  $anyFail = ($failures.Count -gt 0) -or (@($auditSteps.ToArray() | Where-Object { $_.walkthrough_status -eq 'fail' -or $_.uia_missing -gt 0 -or $_.clipped_count -gt 0 }).Count -gt 0)
  $exitCode = if ($anyFail) { 1 } else { 0 }
}

Write-Host ("Total elapsed: {0:F2}s | Exit code: {1}" -f $elapsedSec, $exitCode)
exit $exitCode
