; a4sx Mesh per-user Windows installer (Inno Setup 6.7+)
;
; Builds a single self-contained, non-admin setup executable that installs:
;   - a4sx.exe            (CLI)
;   - a4sx-ipc-proxy.exe  (IPC proxy)
;   - a4sx-watchdog.exe   (windowless GUI-subsystem host watchdog)
;   - a4sx-mesh.exe       (desktop tray/window app)
;
; Design invariants:
;   - Strictly per-user (PrivilegesRequired=lowest): never triggers UAC, never writes HKLM or Program Files.
;   - Installs to %LOCALAPPDATA%\Programs\a4sx\native (matches install.DefaultInstallDir()) so
;     a4sx.exe never shadows legacy %LOCALAPPDATA%\Programs\a4sx\a4sx.cmd / amdx.cmd.
;   - Registers in Windows Settings -> Apps & Features under the exact key:
;       HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx
;   - Writes install-manifest.json (v1, strict 3-binary allowlist) and desktop-install.json (v1,
;     all 4 SHA-256 digests + extra_files=[a4sx-ipc-proxy.exe]) matching internal/install schemas.
;   - Upgrades cleanly from 0.1.5-beta (or any prior version): refuses silent downgrade unless
;     /ALLOWDOWNGRADE is passed, stops running binaries/watchdog before swap, preserves existing
;     manifest plugin/shortcut fields, and NEVER touches user data (cells, keys, settings).
;   - Writes HKCU\Software\Microsoft\Windows\CurrentVersion\Run\a4sx ("<app>\a4sx-mesh.exe" --hidden --signin)
;     and registers per-user Scheduled Task \a4sx\host-watchdog-<12-hex-sid-sha256> when selected.
;   - Cleanly uninstalls all binaries, sidecars, manifests, shortcuts, Run value, watchdog task,
;     and ARP entry while preserving user data (cells.json, keys, settings).
;
; Required preprocessor defines (passed by tools/build_windows_installer.sh):
;   /DMyAppVersion=0.1.6
;   /DMyCLIVersion=1.0.6
;   /DMyFileVersion=0.1.6.0
;   /DMySrcDir=<dir containing the 4 clean .exe files>
;   /DMyOutDir=<output directory>
;   /DMyIconFile=<path to a4sx-mesh.ico>
;   /DMyCLISHA256=<64-lowercase-hex>
;   /DMyProxySHA256=<64-lowercase-hex>
;   /DMyWatchdogSHA256=<64-lowercase-hex>
;   /DMyMeshSHA256=<64-lowercase-hex>
;   /DMyEstimatedSizeKB=<integer>

#ifndef MyAppVersion
  #error MyAppVersion must be defined (e.g. /DMyAppVersion=0.1.6)
#endif
#ifndef MyCLIVersion
  #error MyCLIVersion must be defined (e.g. /DMyCLIVersion=1.0.6)
#endif
#ifndef MyFileVersion
  #define MyFileVersion "0.0.0.0"
#endif
#ifndef MySrcDir
  #error MySrcDir must be defined (directory containing the 4 release .exe files)
#endif
#ifndef MyOutDir
  #define MyOutDir "dist\installer"
#endif
#ifndef MyCLISHA256
  #error MyCLISHA256 must be defined
#endif
#ifndef MyProxySHA256
  #error MyProxySHA256 must be defined
#endif
#ifndef MyWatchdogSHA256
  #error MyWatchdogSHA256 must be defined
#endif
#ifndef MyMeshSHA256
  #error MyMeshSHA256 must be defined
#endif
#ifndef MyEstimatedSizeKB
  #define MyEstimatedSizeKB "40000"
#endif

#define MyAppName "a4sx Mesh"
#define MyAppPublisher "crossVault GmbH"
#define MyAppURL "https://session-exchange.com"
#define MyAppExeName "a4sx-mesh.exe"
#define MyUninstallRegKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx"
#define MyRunRegKey "Software\Microsoft\Windows\CurrentVersion\Run"
#define MyRunValueName "a4sx"
#define MyLegacyRunValueName "a4sx-mesh"
#define MyStartupApprovedKey "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"

[Setup]
AppId=a4sx
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={code:GetDefaultInstallDir}
UsePreviousAppDir=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
DisableReadyPage=no
DisableWelcomePage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#MyOutDir}
OutputBaseFilename=a4sx-mesh-{#MyAppVersion}-windows-x64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
Uninstallable=yes
CreateUninstallRegKey=no
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
#ifdef MyIconFile
SetupIconFile={#MyIconFile}
#endif
VersionInfoVersion={#MyFileVersion}
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyFileVersion}
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoCopyright=Copyright (c) {#MyAppPublisher}
VersionInfoOriginalFileName=a4sx-mesh-{#MyAppVersion}-windows-x64-setup.exe
CloseApplications=yes
CloseApplicationsFilter=a4sx-mesh.exe,a4sx-watchdog.exe,a4sx.exe,a4sx-ipc-proxy.exe
RestartApplications=no
ChangesEnvironment=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[CustomMessages]
english.WebView2Hint=Microsoft Edge WebView2 Runtime was not detected on this computer. Setup will continue, and you can install the Evergreen Runtime later from https://developer.microsoft.com/en-us/microsoft-edge/webview2/ so {#MyAppName} can open its window.
german.WebView2Hint=Die Microsoft Edge WebView2-Laufzeit wurde auf diesem Computer nicht gefunden. Die Installation wird fortgesetzt; installieren Sie die Evergreen-Laufzeit später unter https://developer.microsoft.com/en-us/microsoft-edge/webview2/, damit {#MyAppName} sein Fenster öffnen kann.

[Tasks]
Name: "autostart"; Description: "Start {#MyAppName} when I sign in"; GroupDescription: "Startup:"
Name: "watchdog"; Description: "Keep the host watchdog running in the background"; GroupDescription: "Startup:"
Name: "startmenu"; Description: "Create a Start Menu shortcut"; GroupDescription: "Shortcuts:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "{#MySrcDir}\a4sx.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MySrcDir}\a4sx-ipc-proxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MySrcDir}\a4sx-watchdog.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MySrcDir}\a4sx-mesh.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: startmenu
Name: "{userdesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
; Exact Windows Settings -> Apps & Features key (per-user HKCU, no admin required).
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "DisplayName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "DisplayVersion"; ValueData: "{#MyAppVersion}"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "Publisher"; ValueData: "{#MyAppPublisher}"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "URLInfoAbout"; ValueData: "{#MyAppURL}"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "InstallLocation"; ValueData: "{app}"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "DisplayIcon"; ValueData: "{app}\{#MyAppExeName},0"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "UninstallString"; ValueData: """{uninstallexe}"""; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "QuietUninstallString"; ValueData: """{uninstallexe}"" /SILENT"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: string; ValueName: "InstallDate"; ValueData: "{code:GetInstallDate}"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: dword; ValueName: "NoModify"; ValueData: "1"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: dword; ValueName: "NoRepair"; ValueData: "1"; Check: ShouldWriteARP
Root: HKCU; Subkey: "{#MyUninstallRegKey}"; ValueType: dword; ValueName: "EstimatedSize"; ValueData: "{#MyEstimatedSizeKB}"; Check: ShouldWriteARP

; Per-user sign-in autostart (matches internal/install.AutostartRunValue verbatim).
; Deliberately omits uninsdeletevalue so CurUninstallStepChanged's RunValuePointsToDir check
; prevents uninstall from deleting a Run\a4sx entry that points at a different install dir.
; Check: ShouldWriteAutostartRunValue preserves an existing custom Run\a4sx pointing outside {app}\.
Root: HKCU; Subkey: "{#MyRunRegKey}"; ValueType: string; ValueName: "{#MyRunValueName}"; ValueData: """{app}\{#MyAppExeName}"" --hidden --signin"; Tasks: autostart; Check: ShouldWriteAutostartRunValue

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
const
  ExpectedCLISHA256      = '{#MyCLISHA256}';
  ExpectedProxySHA256    = '{#MyProxySHA256}';
  ExpectedWatchdogSHA256 = '{#MyWatchdogSHA256}';
  ExpectedMeshSHA256     = '{#MyMeshSHA256}';
  AppVersionStr          = '{#MyAppVersion}';
  CLIVersionStr          = '{#MyCLIVersion}';
  UninstallRegKey        = '{#MyUninstallRegKey}';
  RunRegKey              = '{#MyRunRegKey}';
  RunValueName           = '{#MyRunValueName}';
  LegacyRunValueName     = '{#MyLegacyRunValueName}';
  StartupApprovedKey     = '{#MyStartupApprovedKey}';

  TOKEN_QUERY                       = $0008;
  TokenUser                         = 1;
  ERROR_INSUFFICIENT_BUFFER         = 122;
  CP_UTF8                           = 65001;
  TH32CS_SNAPPROCESS                = $00000002;
  INVALID_HANDLE_VALUE              = $FFFFFFFF;
  PROCESS_TERMINATE                 = $0001;
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
  SYNCHRONIZE                       = $00100000;
  WAIT_OBJECT_0                     = 0;
  PROCESSENTRY32W_SIZE              = 556;

type
  TSystemTime = record
    wYear: Word;
    wMonth: Word;
    wDayOfWeek: Word;
    wDay: Word;
    wHour: Word;
    wMinute: Word;
    wSecond: Word;
    wMilliseconds: Word;
  end;

var
  SavedPrevShortcutPath: string;
  SavedPrevPluginDir: string;
  SavedPrevMarketplaceDir: string;
  SavedPrevPluginRegistered: Boolean;
  SavedPrevPluginPreExisting: Boolean;
  SavedPrevScheduledTask: string;
  SavedPrevManifestLoaded: Boolean;
  RegisteredTaskName: string;

procedure GetSystemTime(var lpSystemTime: TSystemTime);
  external 'GetSystemTime@kernel32.dll stdcall';
function GetCurrentProcessHandle: THandle;
  external 'GetCurrentProcess@kernel32.dll stdcall';
function GetCurrentProcessId: DWORD;
  external 'GetCurrentProcessId@kernel32.dll stdcall';
function OpenProcessToken(ProcessHandle: THandle; DesiredAccess: DWORD; var TokenHandle: THandle): BOOL;
  external 'OpenProcessToken@advapi32.dll stdcall';
function GetTokenInformationSize(TokenHandle: THandle; TokenInformationClass: DWORD;
  TokenInformation: Cardinal; TokenInformationLength: DWORD; var ReturnLength: DWORD): BOOL;
  external 'GetTokenInformation@advapi32.dll stdcall';
function GetTokenInformationBuf(TokenHandle: THandle; TokenInformationClass: DWORD;
  TokenInformation: AnsiString; TokenInformationLength: DWORD; var ReturnLength: DWORD): BOOL;
  external 'GetTokenInformation@advapi32.dll stdcall';
function ConvertSidToStringSidW(Sid: Cardinal; var StringSid: Cardinal): BOOL;
  external 'ConvertSidToStringSidW@advapi32.dll stdcall';
function LocalFree(hMem: Cardinal): Cardinal;
  external 'LocalFree@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';
function lstrlenW(lpString: Cardinal): Integer;
  external 'lstrlenW@kernel32.dll stdcall';
function WideCharToMultiByteBuf(CodePage: Cardinal; dwFlags: DWORD;
  lpWideCharStr: Cardinal; cchWideChar: Integer; lpMultiByteStr: AnsiString;
  cbMultiByte: Integer; lpDefaultChar: Cardinal; lpUsedDefaultChar: Cardinal): Integer;
  external 'WideCharToMultiByte@kernel32.dll stdcall';
function CreateToolhelp32Snapshot(dwFlags, th32ProcessID: DWORD): THandle;
  external 'CreateToolhelp32Snapshot@kernel32.dll stdcall';
function Process32FirstW(hSnapshot: THandle; lppe: AnsiString): BOOL;
  external 'Process32FirstW@kernel32.dll stdcall';
function Process32NextW(hSnapshot: THandle; lppe: AnsiString): BOOL;
  external 'Process32NextW@kernel32.dll stdcall';
function OpenProcess(dwDesiredAccess: DWORD; bInheritHandle: BOOL; dwProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function QueryFullProcessImageNameW(hProcess: THandle; dwFlags: DWORD;
  lpExeName: string; var lpdwSize: DWORD): BOOL;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function TerminateProcess(hProcess: THandle; uExitCode: DWORD): BOOL;
  external 'TerminateProcess@kernel32.dll stdcall';
function WaitForSingleObject(hHandle: THandle; dwMilliseconds: DWORD): DWORD;
  external 'WaitForSingleObject@kernel32.dll stdcall';

function HasSwitch(const SwitchName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), SwitchName) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function ShouldWriteARP: Boolean;
begin
  Result := not HasSwitch('/SKIPARP');
end;

function GetDefaultInstallDir(Param: string): string;
var
  PrevDir: string;
begin
  PrevDir := '';
  if RegQueryStringValue(HKEY_CURRENT_USER, UninstallRegKey, 'InstallLocation', PrevDir) then
  begin
    PrevDir := Trim(PrevDir);
    if (Length(PrevDir) >= 2) and (PrevDir[1] = '"') and (PrevDir[Length(PrevDir)] = '"') then
      PrevDir := Trim(Copy(PrevDir, 2, Length(PrevDir) - 2));
    if PrevDir <> '' then
    begin
      PrevDir := RemoveBackslashUnlessRoot(PrevDir);
      { Never default to a bare drive root like C:\ }
      if not ((Length(PrevDir) = 3) and (PrevDir[2] = ':') and (PrevDir[3] = '\')) then
      begin
        Result := PrevDir;
        Exit;
      end;
    end;
  end;
  Result := ExpandConstant('{localappdata}\Programs\a4sx\native');
end;

function GetInstallDate(Param: string): string;
begin
  Result := GetDateTimeString('yyyymmdd', #0, #0);
end;

function Pad2(V: Integer): string;
begin
  if V < 10 then
    Result := '0' + IntToStr(V)
  else
    Result := IntToStr(V);
end;

function Pad4(V: Integer): string;
begin
  Result := IntToStr(V);
  while Length(Result) < 4 do
    Result := '0' + Result;
end;

function GetRFC3339UTCNow: string;
var
  ST: TSystemTime;
begin
  GetSystemTime(ST);
  Result := Pad4(ST.wYear) + '-' + Pad2(ST.wMonth) + '-' + Pad2(ST.wDay) +
            'T' + Pad2(ST.wHour) + ':' + Pad2(ST.wMinute) + ':' + Pad2(ST.wSecond) + 'Z';
end;

function HexByte(B: Integer): string;
var
  HexChars: string;
begin
  HexChars := '0123456789abcdef';
  Result := HexChars[((B shr 4) and $F) + 1] + HexChars[(B and $F) + 1];
end;

function EscapeJSON(const S: string): string;
var
  I, Code: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    Code := Ord(Ch);
    if Ch = '\' then Result := Result + '\\'
    else if Ch = '"' then Result := Result + '\"'
    else if Code = 8 then Result := Result + '\b'
    else if Code = 9 then Result := Result + '\t'
    else if Code = 10 then Result := Result + '\n'
    else if Code = 12 then Result := Result + '\f'
    else if Code = 13 then Result := Result + '\r'
    else if Code < 32 then Result := Result + '\u00' + HexByte(Code)
    else Result := Result + Ch;
  end;
end;

function HexVal(Ch: Char): Integer;
begin
  if (Ch >= '0') and (Ch <= '9') then Result := Ord(Ch) - Ord('0')
  else if (Ch >= 'a') and (Ch <= 'f') then Result := 10 + Ord(Ch) - Ord('a')
  else if (Ch >= 'A') and (Ch <= 'F') then Result := 10 + Ord(Ch) - Ord('A')
  else Result := -1;
end;

function ParseHex4(const S: string; StartIdx: Integer; var OutVal: Integer): Boolean;
var
  I, D: Integer;
begin
  Result := False;
  OutVal := 0;
  if StartIdx + 3 > Length(S) then
    Exit;
  for I := 0 to 3 do
  begin
    D := HexVal(S[StartIdx + I]);
    if D < 0 then
      Exit;
    OutVal := (OutVal shl 4) or D;
  end;
  Result := True;
end;

function UnescapeJSON(const S: string): string;
var
  I, Code: Integer;
begin
  Result := '';
  I := 1;
  while I <= Length(S) do
  begin
    if (S[I] = '\') and (I < Length(S)) then
    begin
      Inc(I);
      case S[I] of
        '\': Result := Result + '\';
        '"': Result := Result + '"';
        '/': Result := Result + '/';
        'b': Result := Result + Chr(8);
        't': Result := Result + Chr(9);
        'n': Result := Result + Chr(10);
        'f': Result := Result + Chr(12);
        'r': Result := Result + Chr(13);
        'u':
          begin
            { Decode \uXXXX (including UTF-16 surrogate pairs, e.g. Go's \u0026 for '&'). }
            if ParseHex4(S, I + 1, Code) then
            begin
              Result := Result + Chr(Code);
              I := I + 4;
            end
            else
              Result := Result + '\u';
          end;
      else
        Result := Result + S[I];
      end;
    end
    else
      Result := Result + S[I];
    Inc(I);
  end;
end;

{ Decode raw UTF-8 bytes (with optional EF BB BF BOM) into Unicode Inno Pascal string (UTF-16). }
function UTF8BytesToUnicode(const Raw: AnsiString): string;
var
  Len, I, B1, B2, B3, B4, CP: Integer;
begin
  Result := '';
  Len := Length(Raw);
  I := 1;
  if (Len >= 3) and (Ord(Raw[1]) = $EF) and (Ord(Raw[2]) = $BB) and (Ord(Raw[3]) = $BF) then
    I := 4;
  while I <= Len do
  begin
    B1 := Ord(Raw[I]) and $FF;
    if B1 < $80 then
    begin
      Result := Result + Chr(B1);
      Inc(I);
    end
    else if ((B1 and $E0) = $C0) and (I + 1 <= Len) then
    begin
      B2 := Ord(Raw[I + 1]) and $FF;
      if (B2 and $C0) = $80 then
      begin
        CP := ((B1 and $1F) shl 6) or (B2 and $3F);
        Result := Result + Chr(CP);
        I := I + 2;
      end
      else
      begin
        Result := Result + Chr($FFFD);
        Inc(I);
      end;
    end
    else if ((B1 and $F0) = $E0) and (I + 2 <= Len) then
    begin
      B2 := Ord(Raw[I + 1]) and $FF;
      B3 := Ord(Raw[I + 2]) and $FF;
      if ((B2 and $C0) = $80) and ((B3 and $C0) = $80) then
      begin
        CP := ((B1 and $0F) shl 12) or ((B2 and $3F) shl 6) or (B3 and $3F);
        Result := Result + Chr(CP);
        I := I + 3;
      end
      else
      begin
        Result := Result + Chr($FFFD);
        Inc(I);
      end;
    end
    else if ((B1 and $F8) = $F0) and (I + 3 <= Len) then
    begin
      B2 := Ord(Raw[I + 1]) and $FF;
      B3 := Ord(Raw[I + 2]) and $FF;
      B4 := Ord(Raw[I + 3]) and $FF;
      if ((B2 and $C0) = $80) and ((B3 and $C0) = $80) and ((B4 and $C0) = $80) then
      begin
        CP := ((B1 and $07) shl 18) or ((B2 and $3F) shl 12) or ((B3 and $3F) shl 6) or (B4 and $3F);
        CP := CP - $10000;
        Result := Result + Chr($D800 + ((CP shr 10) and $3FF)) + Chr($DC00 + (CP and $3FF));
        I := I + 4;
      end
      else
      begin
        Result := Result + Chr($FFFD);
        Inc(I);
      end;
    end
    else
    begin
      Result := Result + Chr($FFFD);
      Inc(I);
    end;
  end;
end;

function LoadUTF8FileToString(const FilePath: string; var OutText: string): Boolean;
var
  Raw: AnsiString;
begin
  OutText := '';
  Result := False;
  if not LoadStringFromFile(FilePath, Raw) then
    Exit;
  OutText := UTF8BytesToUnicode(Raw);
  Result := True;
end;

{ Finds the value start offset immediately after a top-level-safe JSON object key `"Key":`.
  Skips JSON string values so a substring inside a value never matches as a key. }
function FindJSONKeyValueStart(const JSON, Key: string): Integer;
var
  I, J, Len, Depth: Integer;
  KeyStr: string;
  Esc: Boolean;
begin
  Result := 0;
  Len := Length(JSON);
  I := 1;
  Depth := 0;
  while I <= Len do
  begin
    if JSON[I] = '{' then
    begin
      Inc(Depth);
      Inc(I);
    end
    else if JSON[I] = '}' then
    begin
      Dec(Depth);
      Inc(I);
    end
    else if JSON[I] = '"' then
    begin
      J := I + 1;
      Esc := False;
      while J <= Len do
      begin
        if Esc then
          Esc := False
        else if JSON[J] = '\' then
          Esc := True
        else if JSON[J] = '"' then
          Break;
        Inc(J);
      end;
      if J > Len then
        Exit;
      KeyStr := UnescapeJSON(Copy(JSON, I + 1, J - I - 1));
      I := J + 1;
      while (I <= Len) and ((JSON[I] = ' ') or (JSON[I] = #9) or (JSON[I] = #10) or (JSON[I] = #13)) do
        Inc(I);
      if (Depth = 1) and (KeyStr = Key) and (I <= Len) and (JSON[I] = ':') then
      begin
        Inc(I);
        while (I <= Len) and ((JSON[I] = ' ') or (JSON[I] = #9) or (JSON[I] = #10) or (JSON[I] = #13)) do
          Inc(I);
        Result := I;
        Exit;
      end;
    end
    else
      Inc(I);
  end;
end;

function ExtractJSONStringField(const JSON, Key: string): string;
var
  StartIdx, I, Len: Integer;
  Esc: Boolean;
begin
  Result := '';
  StartIdx := FindJSONKeyValueStart(JSON, Key);
  Len := Length(JSON);
  if (StartIdx = 0) or (StartIdx > Len) or (JSON[StartIdx] <> '"') then
    Exit;
  Esc := False;
  for I := StartIdx + 1 to Len do
  begin
    if Esc then
      Esc := False
    else if JSON[I] = '\' then
      Esc := True
    else if JSON[I] = '"' then
    begin
      Result := UnescapeJSON(Copy(JSON, StartIdx + 1, I - StartIdx - 1));
      Exit;
    end;
  end;
end;

function ExtractJSONBoolField(const JSON, Key: string): Boolean;
var
  StartIdx: Integer;
begin
  Result := False;
  StartIdx := FindJSONKeyValueStart(JSON, Key);
  if StartIdx = 0 then
    Exit;
  Result := (Pos('true', Lowercase(Copy(JSON, StartIdx, 4))) = 1);
end;

function ParseVersionPart(const S: string; var PosIdx: Integer): Integer;
var
  NumStr: string;
begin
  NumStr := '';
  while (PosIdx <= Length(S)) and (S[PosIdx] >= '0') and (S[PosIdx] <= '9') do
  begin
    NumStr := NumStr + S[PosIdx];
    Inc(PosIdx);
  end;
  Result := StrToIntDef(NumStr, 0);
end;

function IsAllASCIIDigits(const S: string): Boolean;
var
  I: Integer;
begin
  Result := (Length(S) > 0);
  for I := 1 to Length(S) do
  begin
    if (S[I] < '0') or (S[I] > '9') then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

function StripLeadingZeros(const S: string): string;
var
  I: Integer;
begin
  I := 1;
  while (I < Length(S)) and (S[I] = '0') do
    Inc(I);
  Result := Copy(S, I, Length(S));
end;

function CompareNumericIdent(const A, B: string): Integer;
var
  NA, NB: string;
  I: Integer;
begin
  NA := StripLeadingZeros(A);
  NB := StripLeadingZeros(B);
  if Length(NA) < Length(NB) then begin Result := -1; Exit; end;
  if Length(NA) > Length(NB) then begin Result := 1; Exit; end;
  for I := 1 to Length(NA) do
  begin
    if NA[I] < NB[I] then begin Result := -1; Exit; end;
    if NA[I] > NB[I] then begin Result := 1; Exit; end;
  end;
  Result := 0;
end;

function CompareASCII(const A, B: string): Integer;
var
  I, MinLen: Integer;
begin
  if Length(A) < Length(B) then MinLen := Length(A) else MinLen := Length(B);
  for I := 1 to MinLen do
  begin
    if Ord(A[I]) < Ord(B[I]) then begin Result := -1; Exit; end;
    if Ord(A[I]) > Ord(B[I]) then begin Result := 1; Exit; end;
  end;
  if Length(A) < Length(B) then Result := -1
  else if Length(A) > Length(B) then Result := 1
  else Result := 0;
end;

procedure SplitSemVer(const Raw: string; var Core, PreRelease: string);
var
  S: string;
  P: Integer;
begin
  S := Trim(Raw);
  if (Length(S) > 0) and ((S[1] = 'v') or (S[1] = 'V')) then
    Delete(S, 1, 1);
  { Strip build metadata (+...) FIRST so hyphens in build metadata are never treated as prerelease. }
  P := Pos('+', S);
  if P > 0 then
    S := Copy(S, 1, P - 1);
  P := Pos('-', S);
  if P > 0 then
  begin
    Core := Copy(S, 1, P - 1);
    PreRelease := Copy(S, P + 1, Length(S));
  end
  else
  begin
    Core := S;
    PreRelease := '';
  end;
end;

function NextDotIdent(const S: string; var Idx: Integer; var Ident: string): Boolean;
var
  StartIdx: Integer;
begin
  if Idx > Length(S) then
  begin
    Ident := '';
    Result := False;
    Exit;
  end;
  StartIdx := Idx;
  while (Idx <= Length(S)) and (S[Idx] <> '.') do
    Inc(Idx);
  Ident := Copy(S, StartIdx, Idx - StartIdx);
  if (Idx <= Length(S)) and (S[Idx] = '.') then
    Inc(Idx);
  Result := True;
end;

{ Returns -1 if A < B, 0 if A = B, 1 if A > B (full SemVer 2.0.0 section 11 precedence).
  Matches ipcproxy-go/internal/release.AppVersion.Compare. }
function CompareSemVer(const A, B: string): Integer;
var
  ACore, BCore, APre, BPre, AId, BId: string;
  PA, PB, VA, VB, I, Cmp: Integer;
  HasA, HasB, ANum, BNum: Boolean;
begin
  SplitSemVer(A, ACore, APre);
  SplitSemVer(B, BCore, BPre);
  PA := 1;
  PB := 1;
  for I := 1 to 3 do
  begin
    VA := ParseVersionPart(ACore, PA);
    VB := ParseVersionPart(BCore, PB);
    if VA < VB then begin Result := -1; Exit; end;
    if VA > VB then begin Result := 1; Exit; end;
    if (PA <= Length(ACore)) and (ACore[PA] = '.') then Inc(PA);
    if (PB <= Length(BCore)) and (BCore[PB] = '.') then Inc(PB);
  end;

  if (APre = '') and (BPre = '') then begin Result := 0; Exit; end;
  if APre = '' then begin Result := 1; Exit; end;
  if BPre = '' then begin Result := -1; Exit; end;

  PA := 1;
  PB := 1;
  while True do
  begin
    HasA := NextDotIdent(APre, PA, AId);
    HasB := NextDotIdent(BPre, PB, BId);
    if (not HasA) and (not HasB) then begin Result := 0; Exit; end;
    if not HasA then begin Result := -1; Exit; end;
    if not HasB then begin Result := 1; Exit; end;
    if AId <> BId then
    begin
      ANum := IsAllASCIIDigits(AId);
      BNum := IsAllASCIIDigits(BId);
      if ANum and BNum then
        Cmp := CompareNumericIdent(AId, BId)
      else if ANum then
        Cmp := -1
      else if BNum then
        Cmp := 1
      else
        Cmp := CompareASCII(AId, BId);
      if Cmp <> 0 then begin Result := Cmp; Exit; end;
    end;
  end;
  Result := 0;
end;

function ExtractRunCommandExe(const Val: string): string;
var
  S, SLow: string;
  P, EndIdx: Integer;
begin
  Result := '';
  S := Trim(Val);
  if S = '' then
    Exit;
  if S[1] = '"' then
  begin
    Delete(S, 1, 1);
    P := Pos('"', S);
    if P = 0 then
      Exit;
    Result := Copy(S, 1, P - 1);
    Exit;
  end;
  { Unquoted path: handle spaces cleanly by stopping after `.exe` when followed by end or whitespace. }
  SLow := Lowercase(S);
  P := Pos('.exe', SLow);
  while P > 0 do
  begin
    EndIdx := P + 4;
    if (EndIdx > Length(S)) or (S[EndIdx] = ' ') or (S[EndIdx] = #9) then
    begin
      Result := Copy(S, 1, P + 3);
      Exit;
    end;
    P := Pos('.exe', Copy(SLow, P + 4, Length(SLow)));
    if P > 0 then
      P := EndIdx - 1 + P;
  end;
  P := Pos(' ', S);
  if P > 0 then
    Result := Copy(S, 1, P - 1)
  else
    Result := S;
end;

function IsLegacyA4sxMeshRunValue(const Val: string): Boolean;
var
  Exe: string;
begin
  Exe := ExtractRunCommandExe(Val);
  Result := (Lowercase(ExtractFileName(Exe)) = 'a4sx-mesh.exe');
end;

function RunValuePointsToDir(const Val, TargetDir: string): Boolean;
var
  Exe, NormExe, NormDir: string;
begin
  Result := False;
  Exe := ExtractRunCommandExe(Val);
  if Exe = '' then
    Exit;
  NormExe := Lowercase(RemoveBackslashUnlessRoot(ExtractFileDir(Exe)));
  NormDir := Lowercase(RemoveBackslashUnlessRoot(TargetDir));
  Result := (NormExe = NormDir);
end;

function ShouldWriteAutostartRunValue: Boolean;
var
  ExistingVal, ExistingExe, AppDir: string;
begin
  Result := True;
  if RegQueryStringValue(HKEY_CURRENT_USER, RunRegKey, RunValueName, ExistingVal) then
  begin
    ExistingVal := Trim(ExistingVal);
    if ExistingVal <> '' then
    begin
      AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
      if not RunValuePointsToDir(ExistingVal, AppDir) then
      begin
        ExistingExe := ExtractRunCommandExe(ExistingVal);
        if (ExistingExe = '') or (not FileExists(ExistingExe)) then
        begin
          Log('a4sx-setup: replacing dangling HKCU\Run\' + RunValueName + ' pointing to missing file ' + ExistingExe);
        end
        else if IsLegacyA4sxMeshRunValue(ExistingVal) and
                (not FileExists(AddBackslash(ExtractFileDir(ExistingExe)) + 'install-manifest.json')) then
        begin
          Log('a4sx-setup: replacing portable HKCU\Run\' + RunValueName + ' (' + ExistingExe + ')');
        end
        else
        begin
          Log('a4sx-setup: preserving custom HKCU\Run\' + RunValueName + ' pointing outside ' + AppDir);
          Result := False;
        end;
      end;
    end;
  end;
end;

function SaveUTF8NoBOM(const FilePath, Content: string): Boolean;
var
  Lines: TArrayOfString;
begin
  SetArrayLength(Lines, 1);
  Lines[0] := Content;
  Result := SaveStringsToUTF8FileWithoutBOM(FilePath, Lines, False);
end;

{ Writes UTF-16LE with FF FE BOM (required by Windows schtasks.exe /Create /XML for non-ASCII paths). }
function SaveUTF16LEWithBOM(const FilePath, Content: string): Boolean;
var
  Raw: AnsiString;
  I, Len, W: Integer;
begin
  Len := Length(Content);
  SetLength(Raw, 2 + Len * 2);
  Raw[1] := Chr($FF);
  Raw[2] := Chr($FE);
  for I := 1 to Len do
  begin
    W := Ord(Content[I]);
    Raw[1 + I * 2] := Chr(W and $FF);
    Raw[2 + I * 2] := Chr((W shr 8) and $FF);
  end;
  Result := SaveStringToFile(FilePath, Raw, False);
end;

function XMLEscape(const S: string): string;
var
  I, Code: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    Code := Ord(Ch);
    if Ch = '&' then Result := Result + '&amp;'
    else if Ch = '<' then Result := Result + '&lt;'
    else if Ch = '>' then Result := Result + '&gt;'
    else if Ch = '"' then Result := Result + '&quot;'
    else if Ch = '''' then Result := Result + '&apos;'
    else if (Code < 32) and (Code <> 9) and (Code <> 10) and (Code <> 13) then
      { Drop illegal XML 1.0 control characters }
    else
      Result := Result + Ch;
  end;
end;

function IsForbiddenTaskPrincipal(const UserSID: string): Boolean;
var
  U: string;
begin
  U := Uppercase(Trim(UserSID));
  Result := (U = '') or
            (U = 'S-1-5-18') or (U = 'S-1-5-19') or (U = 'S-1-5-20') or
            (U = 'SYSTEM') or (U = 'NT AUTHORITY\SYSTEM') or
            (U = 'LOCALSERVICE') or (U = 'NETWORKSERVICE');
end;

function ReadDWORDLE(const Buf: AnsiString; Offset1Based: Integer): DWORD;
begin
  Result := (DWORD(Ord(Buf[Offset1Based])) and $FF) or
            ((DWORD(Ord(Buf[Offset1Based + 1])) and $FF) shl 8) or
            ((DWORD(Ord(Buf[Offset1Based + 2])) and $FF) shl 16) or
            ((DWORD(Ord(Buf[Offset1Based + 3])) and $FF) shl 24);
end;

{ Read the user SID directly from an opened process token handle using WinAPI.
  Zero cmd.exe, zero whoami.exe, zero environment expansion, zero temp files. }
function ReadTokenUserSID(hToken: THandle; var OutSID: string): Boolean;
var
  Needed: DWORD;
  Buf, UTF8Buf: AnsiString;
  SidPtr, StringSidPtr: Cardinal;
  WLen, MBLen: Integer;
  Candidate: string;
begin
  Result := False;
  OutSID := '';
  Needed := 0;
  GetTokenInformationSize(hToken, TokenUser, 0, 0, Needed);
  if (DLLGetLastError <> ERROR_INSUFFICIENT_BUFFER) or (Needed < 8) or (Needed > 65536) then
    Exit;
  SetLength(Buf, Needed);
  if not GetTokenInformationBuf(hToken, TokenUser, Buf, Needed, Needed) then
    Exit;
  SidPtr := ReadDWORDLE(Buf, 1);
  if SidPtr = 0 then
    Exit;
  StringSidPtr := 0;
  if ConvertSidToStringSidW(SidPtr, StringSidPtr) then
  begin
    if StringSidPtr <> 0 then
    begin
      try
        WLen := lstrlenW(StringSidPtr);
        if (WLen > 0) and (WLen < 1024) then
        begin
          SetLength(UTF8Buf, WLen * 3);
          MBLen := WideCharToMultiByteBuf(CP_UTF8, 0, StringSidPtr, WLen, UTF8Buf, WLen * 3, 0, 0);
          if MBLen > 0 then
          begin
            SetLength(UTF8Buf, MBLen);
            Candidate := Trim(UTF8BytesToUnicode(UTF8Buf));
            if Pos('S-1-', Uppercase(Candidate)) = 1 then
            begin
              OutSID := Candidate;
              Result := True;
            end;
          end;
        end;
      finally
        LocalFree(StringSidPtr);
      end;
    end;
  end;
end;

function ReadCurrentUserSID(var OutSID: string): Boolean;
var
  hToken: THandle;
  Candidate: string;
begin
  Result := False;
  OutSID := '';
  if not OpenProcessToken(GetCurrentProcessHandle, TOKEN_QUERY, hToken) then
    Exit;
  try
    if ReadTokenUserSID(hToken, Candidate) and (not IsForbiddenTaskPrincipal(Candidate)) then
    begin
      OutSID := Candidate;
      Result := True;
    end;
  finally
    CloseHandle(hToken);
  end;
end;

function ReadProcessOwnerSID(hProc: THandle; var OutSID: string): Boolean;
var
  hToken: THandle;
begin
  Result := False;
  OutSID := '';
  if not OpenProcessToken(hProc, TOKEN_QUERY, hToken) then
    Exit;
  try
    Result := ReadTokenUserSID(hToken, OutSID);
  finally
    CloseHandle(hToken);
  end;
end;

function ReadProcessImagePath(hProc: THandle; var OutPath: string): Boolean;
var
  BufLen: DWORD;
  PathBuf: string;
begin
  Result := False;
  OutPath := '';
  BufLen := 4096;
  SetLength(PathBuf, BufLen);
  if QueryFullProcessImageNameW(hProc, 0, PathBuf, BufLen) then
  begin
    if BufLen > 0 then
    begin
      OutPath := Copy(PathBuf, 1, BufLen);
      if (Copy(OutPath, 1, 4) = '\\?\') and (Uppercase(Copy(OutPath, 1, 8)) <> '\\?\UNC\') then
        Delete(OutPath, 1, 4);
      Result := True;
    end;
  end;
end;

function IsTargetAppBinaryPath(const ProcPath, AppDir: string): Boolean;
var
  DirSlash: string;
begin
  DirSlash := AddBackslash(RemoveBackslashUnlessRoot(AppDir));
  Result :=
    (CompareText(ProcPath, DirSlash + 'a4sx-mesh.exe') = 0) or
    (CompareText(ProcPath, DirSlash + 'a4sx-watchdog.exe') = 0) or
    (CompareText(ProcPath, DirSlash + 'a4sx-ipc-proxy.exe') = 0) or
    (CompareText(ProcPath, DirSlash + 'a4sx.exe') = 0);
end;

{ Matches ipcproxy-go/internal/install.WatchdogTaskNameForUser verbatim:
  \a4sx\host-watchdog-<first 12 hex chars of SHA-256(UPPER(userSID))>. }
function ComputeWatchdogTaskName(const UserSID: string): string;
var
  Digest: string;
begin
  Digest := Lowercase(GetSHA256OfString(AnsiString(Uppercase(Trim(UserSID)))));
  Result := '\a4sx\host-watchdog-' + Copy(Digest, 1, 12);
end;

function BuildWatchdogTaskXML(const TaskName, ExePath, WorkDir, UserSID: string): string;
begin
  Result :=
    '<?xml version="1.0" encoding="UTF-16"?>' + #13#10 +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' + #13#10 +
    '  <RegistrationInfo>' + #13#10 +
    '    <Description>a4sx host watchdog</Description>' + #13#10 +
    '    <URI>' + XMLEscape(TaskName) + '</URI>' + #13#10 +
    '  </RegistrationInfo>' + #13#10 +
    '  <Triggers>' + #13#10 +
    '    <LogonTrigger>' + #13#10 +
    '      <Repetition>' + #13#10 +
    '        <Interval>PT2M</Interval>' + #13#10 +
    '        <StopAtDurationEnd>false</StopAtDurationEnd>' + #13#10 +
    '      </Repetition>' + #13#10 +
    '      <Enabled>true</Enabled>' + #13#10 +
    '      <UserId>' + XMLEscape(UserSID) + '</UserId>' + #13#10 +
    '    </LogonTrigger>' + #13#10 +
    '  </Triggers>' + #13#10 +
    '  <Principals>' + #13#10 +
    '    <Principal id="Author">' + #13#10 +
    '      <UserId>' + XMLEscape(UserSID) + '</UserId>' + #13#10 +
    '      <LogonType>InteractiveToken</LogonType>' + #13#10 +
    '      <RunLevel>LeastPrivilege</RunLevel>' + #13#10 +
    '    </Principal>' + #13#10 +
    '  </Principals>' + #13#10 +
    '  <Settings>' + #13#10 +
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>' + #13#10 +
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' + #13#10 +
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>' + #13#10 +
    '    <AllowHardTerminate>true</AllowHardTerminate>' + #13#10 +
    '    <StartWhenAvailable>true</StartWhenAvailable>' + #13#10 +
    '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>' + #13#10 +
    '    <AllowStartOnDemand>true</AllowStartOnDemand>' + #13#10 +
    '    <Enabled>true</Enabled>' + #13#10 +
    '    <Hidden>false</Hidden>' + #13#10 +
    '    <RunOnlyIfIdle>false</RunOnlyIfIdle>' + #13#10 +
    '    <WakeToRun>false</WakeToRun>' + #13#10 +
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>' + #13#10 +
    '    <Priority>7</Priority>' + #13#10 +
    '    <RestartOnFailure>' + #13#10 +
    '      <Interval>PT1M</Interval>' + #13#10 +
    '      <Count>3</Count>' + #13#10 +
    '    </RestartOnFailure>' + #13#10 +
    '  </Settings>' + #13#10 +
    '  <Actions Context="Author">' + #13#10 +
    '    <Exec>' + #13#10 +
    '      <Command>' + XMLEscape(ExePath) + '</Command>' + #13#10 +
    '      <WorkingDirectory>' + XMLEscape(WorkDir) + '</WorkingDirectory>' + #13#10 +
    '    </Exec>' + #13#10 +
    '  </Actions>' + #13#10 +
    '</Task>' + #13#10;
end;

function RegisterWatchdogTask(const AppDir: string; var OutTaskName: string): Boolean;
var
  UserSID, TaskName, XMLPath, XMLText, SchTasksExe: string;
  RC: Integer;
begin
  Result := False;
  OutTaskName := '';
  if not ReadCurrentUserSID(UserSID) then
  begin
    Log('a4sx-setup: could not read current user SID; skipping watchdog task registration');
    Exit;
  end;
  TaskName := ComputeWatchdogTaskName(UserSID);
  // Only {tmp} use in this installer: data-only UTF-16LE XML passed to schtasks.exe /Create /XML
  // in Inno Setup's per-run private temp directory under PrivilegesRequired=lowest; deleted in finally.
  XMLPath := ExpandConstant('{tmp}\a4sx-watchdog-task.xml');
  XMLText := BuildWatchdogTaskXML(TaskName, AddBackslash(AppDir) + 'a4sx-watchdog.exe', AppDir, UserSID);
  SchTasksExe := ExpandConstant('{sys}\schtasks.exe');
  try
    if not SaveUTF16LEWithBOM(XMLPath, XMLText) then
    begin
      Log('a4sx-setup: failed to write watchdog XML file');
      Exit;
    end;
    if Exec(SchTasksExe, '/Create /TN "' + TaskName + '" /XML "' + XMLPath + '" /F', '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0) then
    begin
      OutTaskName := TaskName;
      Result := True;
      Log('a4sx-setup: registered watchdog task ' + TaskName);
    end
    else
      Log('a4sx-setup: schtasks /Create failed with exit code ' + IntToStr(RC));
  finally
    if FileExists(XMLPath) then
      DeleteFile(XMLPath);
  end;
end;

procedure EndAndDeleteWatchdogTask(const TaskName: string; DeleteTask: Boolean);
var
  SchTasksExe: string;
  RC: Integer;
begin
  if TaskName = '' then
    Exit;
  SchTasksExe := ExpandConstant('{sys}\schtasks.exe');
  Exec(SchTasksExe, '/End /TN "' + TaskName + '"', '', SW_HIDE, ewWaitUntilTerminated, RC);
  if DeleteTask then
    Exec(SchTasksExe, '/Delete /TN "' + TaskName + '" /F', '', SW_HIDE, ewWaitUntilTerminated, RC);
end;

{ Stop ONLY processes owned by the current user whose exact image path matches one of the
  4 bundled binaries in AppDir. Owner SID and full image path are verified from the opened
  process handle itself, and TerminateProcess/WaitForSingleObject act on that SAME handle.
  Zero termination by image name and zero fallback to taskkill /IM. }
function StopRunningBinaries(const AppDir: string; var ErrMsg: string): Boolean;
var
  UserSID, ProcSID, ProcPath: string;
  EntryBuf: AnsiString;
  hSnap, hProc: THandle;
  PID, MyPID, WaitRC: DWORD;
  HasMore, EndedOK: Boolean;
begin
  Result := False;
  ErrMsg := '';
  if not ReadCurrentUserSID(UserSID) then
  begin
    ErrMsg := 'a4sx Mesh could not verify the current user account to safely stop running components. Please close {#MyAppName} and run setup again.';
    Exit;
  end;

  { Only stop a scheduled task explicitly owned by this install's install-manifest.json;
    never fall back to ComputeWatchdogTaskName(UserSID) when scheduled_task is absent,
    which could stop an unrelated live host watchdog task. }
  if SavedPrevScheduledTask <> '' then
    EndAndDeleteWatchdogTask(SavedPrevScheduledTask, False);

  MyPID := GetCurrentProcessId;
  hSnap := CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if hSnap = INVALID_HANDLE_VALUE then
  begin
    ErrMsg := 'a4sx Mesh could not inspect running processes. Please close {#MyAppName} and run setup again.';
    Exit;
  end;
  try
    SetLength(EntryBuf, PROCESSENTRY32W_SIZE);
    EntryBuf[1] := Chr($2C); { 556 = 0x0000022C little-endian }
    EntryBuf[2] := Chr($02);
    EntryBuf[3] := Chr($00);
    EntryBuf[4] := Chr($00);
    HasMore := Process32FirstW(hSnap, EntryBuf);
    while HasMore do
    begin
      PID := ReadDWORDLE(EntryBuf, 9);
      if (PID <> 0) and (PID <> 4) and (PID <> MyPID) then
      begin
        hProc := OpenProcess(PROCESS_TERMINATE or PROCESS_QUERY_LIMITED_INFORMATION or SYNCHRONIZE, False, PID);
        if hProc <> 0 then
        begin
          try
            if ReadProcessOwnerSID(hProc, ProcSID) and
               (CompareText(ProcSID, UserSID) = 0) and
               ReadProcessImagePath(hProc, ProcPath) and
               IsTargetAppBinaryPath(ProcPath, AppDir) then
            begin
              Log('a4sx-setup: stopping running binary ' + ProcPath + ' (handle-pinned)');
              EndedOK := TerminateProcess(hProc, 0);
              WaitRC := WaitForSingleObject(hProc, 5000);
              if (not EndedOK) and (WaitRC <> WAIT_OBJECT_0) then
              begin
                ErrMsg := '{#MyAppName} could not close "' + ExtractFileName(ProcPath) + '" in "' + AppDir + '". Please close it and run setup again.';
                Exit;
              end;
              if WaitRC <> WAIT_OBJECT_0 then
              begin
                ErrMsg := '{#MyAppName} could not confirm that "' + ExtractFileName(ProcPath) + '" in "' + AppDir + '" exited. Please close it and run setup again.';
                Exit;
              end;
            end;
          finally
            CloseHandle(hProc);
          end;
        end
        else
        begin
          { If we can query the process without PROCESS_TERMINATE and it is our user's exact
            binary in AppDir, abort cleanly instead of attempting to overwrite a running file. }
          hProc := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, PID);
          if hProc <> 0 then
          begin
            try
              if ReadProcessOwnerSID(hProc, ProcSID) and
                 (CompareText(ProcSID, UserSID) = 0) and
                 ReadProcessImagePath(hProc, ProcPath) and
                 IsTargetAppBinaryPath(ProcPath, AppDir) then
              begin
                ErrMsg := '{#MyAppName} does not have permission to close "' + ExtractFileName(ProcPath) + '" in "' + AppDir + '". Please close it and run setup again.';
                Exit;
              end;
            finally
              CloseHandle(hProc);
            end;
          end;
        end;
      end;
      HasMore := Process32NextW(hSnap, EntryBuf);
    end;
  finally
    CloseHandle(hSnap);
  end;
  Result := True;
end;

procedure LoadExistingManifest(const AppDir: string);
var
  ManifestPath: string;
  Text: string;
begin
  SavedPrevManifestLoaded := False;
  SavedPrevShortcutPath := '';
  SavedPrevPluginDir := '';
  SavedPrevMarketplaceDir := '';
  SavedPrevPluginRegistered := False;
  SavedPrevPluginPreExisting := False;
  SavedPrevScheduledTask := '';

  ManifestPath := AddBackslash(AppDir) + 'install-manifest.json';
  if not FileExists(ManifestPath) then
    Exit;
  if not LoadUTF8FileToString(ManifestPath, Text) then
    Exit;
  SavedPrevShortcutPath := ExtractJSONStringField(Text, 'shortcut_path');
  SavedPrevPluginDir := ExtractJSONStringField(Text, 'plugin_dir');
  SavedPrevMarketplaceDir := ExtractJSONStringField(Text, 'marketplace_dir');
  SavedPrevPluginRegistered := ExtractJSONBoolField(Text, 'plugin_registered');
  SavedPrevPluginPreExisting := ExtractJSONBoolField(Text, 'plugin_pre_existing');
  SavedPrevScheduledTask := ExtractJSONStringField(Text, 'scheduled_task');
  SavedPrevManifestLoaded := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  AppDir, DesktopJSONPath, DesktopText, InstalledAppVer, InstalledCLIVer, StopErr: string;
begin
  Result := '';
  AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
  LoadExistingManifest(AppDir);

  DesktopJSONPath := AddBackslash(AppDir) + 'desktop-install.json';
  if FileExists(DesktopJSONPath) and (not HasSwitch('/ALLOWDOWNGRADE')) then
  begin
    if LoadUTF8FileToString(DesktopJSONPath, DesktopText) then
    begin
      InstalledAppVer := ExtractJSONStringField(DesktopText, 'app_version');
      InstalledCLIVer := ExtractJSONStringField(DesktopText, 'cli_version');
      if (InstalledAppVer <> '') and (CompareSemVer(InstalledAppVer, AppVersionStr) > 0) then
      begin
        Result := 'A newer version of {#MyAppName} (' + InstalledAppVer + ') is already installed. Pass /ALLOWDOWNGRADE to replace it with ' + AppVersionStr + '.';
        Log('a4sx-setup: refusing downgrade: ' + Result);
        Exit;
      end;
      if (InstalledCLIVer <> '') and (CompareSemVer(InstalledCLIVer, CLIVersionStr) > 0) then
      begin
        Result := 'A newer version of the a4sx command line (' + InstalledCLIVer + ') is already installed. Pass /ALLOWDOWNGRADE to replace it with ' + CLIVersionStr + '.';
        Log('a4sx-setup: refusing downgrade: ' + Result);
        Exit;
      end;
    end;
  end;

  if not StopRunningBinaries(AppDir, StopErr) then
  begin
    Result := StopErr;
    Log('a4sx-setup: aborting install: ' + StopErr);
    Exit;
  end;
end;

function VerifyInstalledHashes(const AppDir: string): Boolean;
var
  Got: string;
begin
  Result := False;
  Got := Lowercase(GetSHA256OfFile(AddBackslash(AppDir) + 'a4sx.exe'));
  if Got <> Lowercase(ExpectedCLISHA256) then begin Log('a4sx-setup: SHA256 mismatch for a4sx.exe: ' + Got); Exit; end;
  Got := Lowercase(GetSHA256OfFile(AddBackslash(AppDir) + 'a4sx-ipc-proxy.exe'));
  if Got <> Lowercase(ExpectedProxySHA256) then begin Log('a4sx-setup: SHA256 mismatch for a4sx-ipc-proxy.exe: ' + Got); Exit; end;
  Got := Lowercase(GetSHA256OfFile(AddBackslash(AppDir) + 'a4sx-watchdog.exe'));
  if Got <> Lowercase(ExpectedWatchdogSHA256) then begin Log('a4sx-setup: SHA256 mismatch for a4sx-watchdog.exe: ' + Got); Exit; end;
  Got := Lowercase(GetSHA256OfFile(AddBackslash(AppDir) + 'a4sx-mesh.exe'));
  if Got <> Lowercase(ExpectedMeshSHA256) then begin Log('a4sx-setup: SHA256 mismatch for a4sx-mesh.exe: ' + Got); Exit; end;
  Result := True;
end;

procedure WriteManifests(const AppDir, TaskName: string; AutostartEnabled: Boolean);
var
  ExePath, TrayPath, WatchdogPath, ProxyPath, RunVal, JSON, ManifestPath: string;
begin
  ExePath := AddBackslash(AppDir) + 'a4sx.exe';
  TrayPath := AddBackslash(AppDir) + 'a4sx-mesh.exe';
  WatchdogPath := AddBackslash(AppDir) + 'a4sx-watchdog.exe';
  ProxyPath := AddBackslash(AppDir) + 'a4sx-ipc-proxy.exe';
  RunVal := '"' + TrayPath + '" --hidden --signin';

  { install-manifest.json: strictly matches internal/install.Manifest v1 (3-binary allowlist). }
  JSON :=
    '{' + #10 +
    '  "v": 1,' + #10 +
    '  "installed_at": "' + GetRFC3339UTCNow + '",' + #10 +
    '  "install_dir": "' + EscapeJSON(AppDir) + '",' + #10 +
    '  "exe_path": "' + EscapeJSON(ExePath) + '",' + #10 +
    '  "files": [' + #10 +
    '    "' + EscapeJSON(ExePath) + '",' + #10 +
    '    "' + EscapeJSON(TrayPath) + '",' + #10 +
    '    "' + EscapeJSON(WatchdogPath) + '"' + #10 +
    '  ]';
  if SavedPrevShortcutPath <> '' then
    JSON := JSON + ',' + #10 + '  "shortcut_path": "' + EscapeJSON(SavedPrevShortcutPath) + '"';
  if SavedPrevPluginDir <> '' then
    JSON := JSON + ',' + #10 + '  "plugin_dir": "' + EscapeJSON(SavedPrevPluginDir) + '"';
  if SavedPrevMarketplaceDir <> '' then
    JSON := JSON + ',' + #10 + '  "marketplace_dir": "' + EscapeJSON(SavedPrevMarketplaceDir) + '"';
  if SavedPrevPluginRegistered then
    JSON := JSON + ',' + #10 + '  "plugin_registered": true';
  if SavedPrevPluginPreExisting then
    JSON := JSON + ',' + #10 + '  "plugin_pre_existing": true';
  if AutostartEnabled then
  begin
    JSON := JSON + ',' + #10 +
      '  "registry_values": [' + #10 +
      '    {' + #10 +
      '      "hive": "HKCU",' + #10 +
      '      "key": "' + EscapeJSON(RunRegKey) + '",' + #10 +
      '      "name": "' + RunValueName + '",' + #10 +
      '      "value": "' + EscapeJSON(RunVal) + '"' + #10 +
      '    }' + #10 +
      '  ]';
  end;
  if TaskName <> '' then
    JSON := JSON + ',' + #10 + '  "scheduled_task": "' + EscapeJSON(TaskName) + '"';
  JSON := JSON + #10 + '}' + #10;
  ManifestPath := AddBackslash(AppDir) + 'install-manifest.json';
  if not SaveUTF8NoBOM(ManifestPath, JSON) then
  begin
    Log('a4sx-setup: failed to write ' + ManifestPath);
    RaiseException('Failed to write install-manifest.json. Setup aborted.');
  end;

  { desktop-install.json: strictly matches internal/install.DesktopInstall v1. }
  JSON :=
    '{' + #10 +
    '  "v": 1,' + #10 +
    '  "cli_version": "' + EscapeJSON(CLIVersionStr) + '",' + #10 +
    '  "app_version": "' + EscapeJSON(AppVersionStr) + '",' + #10 +
    '  "file_hashes": {' + #10 +
    '    "a4sx-ipc-proxy.exe": "' + Lowercase(ExpectedProxySHA256) + '",' + #10 +
    '    "a4sx-mesh.exe": "' + Lowercase(ExpectedMeshSHA256) + '",' + #10 +
    '    "a4sx-watchdog.exe": "' + Lowercase(ExpectedWatchdogSHA256) + '",' + #10 +
    '    "a4sx.exe": "' + Lowercase(ExpectedCLISHA256) + '"' + #10 +
    '  },' + #10 +
    '  "extra_files": [' + #10 +
    '    "' + EscapeJSON(ProxyPath) + '"' + #10 +
    '  ]' + #10 +
    '}' + #10;
  ManifestPath := AddBackslash(AppDir) + 'desktop-install.json';
  if not SaveUTF8NoBOM(ManifestPath, JSON) then
  begin
    Log('a4sx-setup: failed to write ' + ManifestPath);
    RaiseException('Failed to write desktop-install.json. Setup aborted.');
  end;
end;

procedure ClearLegacyAutostartAndApprovedDisabled(ClearStartupApproved: Boolean);
var
  LegacyVal: string;
begin
  if RegQueryStringValue(HKEY_CURRENT_USER, RunRegKey, LegacyRunValueName, LegacyVal) then
  begin
    if IsLegacyA4sxMeshRunValue(LegacyVal) then
    begin
      RegDeleteValue(HKEY_CURRENT_USER, RunRegKey, LegacyRunValueName);
      RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, LegacyRunValueName);
    end;
  end;
  { Clear a disabled Task Manager StartupApproved entry only when we own/wrote Run\a4sx. }
  if ClearStartupApproved then
    RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, RunValueName);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir: string;
  AutostartOn, OwnsRunValue: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    if not VerifyInstalledHashes(AppDir) then
    begin
      RaiseException('Installed file integrity check failed (SHA-256 mismatch). Setup aborted.');
    end;

    AutostartOn := WizardIsTaskSelected('autostart');
    OwnsRunValue := False;
    if AutostartOn then
    begin
      OwnsRunValue := ShouldWriteAutostartRunValue;
      ClearLegacyAutostartAndApprovedDisabled(OwnsRunValue);
    end;

    RegisteredTaskName := '';
    if WizardIsTaskSelected('watchdog') then
    begin
      if not RegisterWatchdogTask(AppDir, RegisteredTaskName) then
        Log('a4sx-setup: continuing without scheduled watchdog task');
    end
    else if SavedPrevScheduledTask <> '' then
    begin
      EndAndDeleteWatchdogTask(SavedPrevScheduledTask, True);
    end;

    WriteManifests(AppDir, RegisteredTaskName, AutostartOn and OwnsRunValue);
  end;
end;

procedure DeleteSidecars(const AppDir: string);
var
  SR: TFindRec;
  NameLower: string;
begin
  if FindFirst(AddBackslash(AppDir) + '*', SR) then
  begin
    try
      repeat
        NameLower := Lowercase(SR.Name);
        if (Pos('.old.', NameLower) > 0) or
           (Pos('.prev.', NameLower) > 0) or
           (Pos('.failed.', NameLower) > 0) then
        begin
          DeleteFile(AddBackslash(AppDir) + SR.Name);
        end;
      until not FindNext(SR);
    finally
      FindClose(SR);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, ParentDir, TaskName, RunVal, LegacyVal, A4sxExe, StopErr: string;
  RC: Integer;
  OwnsRunValue: Boolean;
begin
  AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
  if CurUninstallStep = usUninstall then
  begin
    LoadExistingManifest(AppDir);
    { Only delete a scheduled task explicitly recorded in this install's install-manifest.json;
      never fall back to ComputeWatchdogTaskName(UserSID) when scheduled_task is absent,
      which could kill or delete an unrelated live host watchdog task. }
    TaskName := SavedPrevScheduledTask;

    if not StopRunningBinaries(AppDir, StopErr) then
    begin
      Log('a4sx-uninstall: could not stop running binaries: ' + StopErr);
      SuppressibleMsgBox(StopErr, mbError, MB_OK, IDOK);
      Abort;
    end;

    { Snapshot Run\a4sx ownership before a4sx.exe uninstall runs, because a4sx.exe may remove it. }
    OwnsRunValue := False;
    if RegQueryStringValue(HKEY_CURRENT_USER, RunRegKey, RunValueName, RunVal) then
      OwnsRunValue := RunValuePointsToDir(RunVal, AppDir);

    { Delegate plugin/hook/inbox cleanup to a4sx.exe uninstall when manifest is valid. }
    A4sxExe := AddBackslash(AppDir) + 'a4sx.exe';
    if FileExists(A4sxExe) and FileExists(AddBackslash(AppDir) + 'install-manifest.json') then
    begin
      Exec(A4sxExe, 'uninstall --dir "' + AppDir + '" --skip-stop-proxies', '', SW_HIDE, ewWaitUntilTerminated, RC);
      Log('a4sx-uninstall: a4sx.exe uninstall exited with code ' + IntToStr(RC));
    end;

    { Ensure watchdog task, Run values, sidecars, and manifests are completely removed. }
    if TaskName <> '' then
      EndAndDeleteWatchdogTask(TaskName, True);

    if RegQueryStringValue(HKEY_CURRENT_USER, RunRegKey, RunValueName, RunVal) then
    begin
      if RunValuePointsToDir(RunVal, AppDir) then
        RegDeleteValue(HKEY_CURRENT_USER, RunRegKey, RunValueName);
    end;
    { Clear stale Task Manager StartupApproved\Run\a4sx only when we owned Run\a4sx and none remains. }
    if OwnsRunValue and (not RegValueExists(HKEY_CURRENT_USER, RunRegKey, RunValueName)) then
      RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, RunValueName);
    if RegQueryStringValue(HKEY_CURRENT_USER, RunRegKey, LegacyRunValueName, LegacyVal) then
    begin
      if IsLegacyA4sxMeshRunValue(LegacyVal) and RunValuePointsToDir(LegacyVal, AppDir) then
      begin
        RegDeleteValue(HKEY_CURRENT_USER, RunRegKey, LegacyRunValueName);
        RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, LegacyRunValueName);
      end;
    end;

    DeleteFile(AddBackslash(AppDir) + 'install-manifest.json');
    DeleteFile(AddBackslash(AppDir) + 'desktop-install.json');
    DeleteFile(AddBackslash(AppDir) + 'update.lock');
    DeleteSidecars(AppDir);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    RemoveDir(AppDir);
    ParentDir := RemoveBackslashUnlessRoot(ExtractFileDir(AppDir));
    if Lowercase(ExtractFileName(ParentDir)) = 'a4sx' then
      RemoveDir(ParentDir); { Only removes if completely empty; never touches sibling a4sx.cmd/amdx.cmd. }
    if ShouldWriteARP then
      RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, UninstallRegKey);
  end;
end;

function HasWebView2Key(RootKey: Integer; const SubKey: string): Boolean;
var
  Val: string;
begin
  Result := False;
  if RegQueryStringValue(RootKey, SubKey, 'pv', Val) then
  begin
    Val := Trim(Val);
    if (Val <> '') and (Val <> '0.0.0.0') then
    begin
      Result := True;
      Exit;
    end;
  end;
  if RegQueryStringValue(RootKey, SubKey, 'EBWebView', Val) then
  begin
    if Trim(Val) <> '' then
      Result := True;
  end;
end;

function IsWebView2RuntimeInstalled: Boolean;
var
  WV2StableKey: string;
begin
  WV2StableKey := 'Software\Microsoft\EdgeUpdate\ClientState\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result :=
    HasWebView2Key(HKLM32, WV2StableKey) or
    HasWebView2Key(HKLM64, WV2StableKey) or
    HasWebView2Key(HKCU32, WV2StableKey) or
    HasWebView2Key(HKCU64, WV2StableKey);
end;

procedure InitializeWizard;
begin
  if not IsWebView2RuntimeInstalled then
  begin
    Log('a4sx-setup: WebView2 Runtime not detected (informational hint only; continuing setup)');
    if not WizardSilent then
      SuppressibleMsgBox(ExpandConstant('{cm:WebView2Hint}'), mbInformation, MB_OK, IDOK);
  end;
end;
