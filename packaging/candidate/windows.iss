; Independent unsigned acceptance installer. Formal v15 installers, their
; Authenticode checks and signed maintenance/update protocol are unchanged.
#ifndef Version
  #error Candidate Version is required
#endif
#ifndef PayloadDir
  #error Candidate PayloadDir is required
#endif
#ifndef OutputDir
  #error Candidate OutputDir is required
#endif
#ifndef OutputBase
  #error Candidate OutputBase is required
#endif
#ifndef Privileged
  #error Explicit candidate installer role is required
#endif
#if Privileged == "1"
  #define ShortcutName "NestLink RC (optional components)"
  #define LegacyMessage "LegacyPrivilegedShortcut"
#else
  #define ShortcutName "NestLink RC"
  #define LegacyMessage "LegacyShortcut"
#endif
[Setup]
#if Privileged == "1"
AppId={{4FA00357-4E53-495E-AB25-F5A18C15CA02}
AppName=NestLink RC (optional components)
DefaultDirName={commonpf64}\NestLink-RC-Privileged
PrivilegesRequired=admin
#else
AppId={{4FA00357-4E53-495E-AB25-F5A18C15CA01}
AppName=NestLink RC
DefaultDirName={localappdata}\Programs\NestLink-RC
PrivilegesRequired=lowest
#endif
AppVersion={#Version}
VersionInfoVersion=1.0.0.2
UninstallDisplayIcon={app}\nestlink.ico
AppPublisher=NestLink
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBase}
Compression=lzma2
SolidCompression=yes
SetupLogging=yes
CloseApplications=no
RestartApplications=no
DisableProgramGroupPage=yes
WizardStyle=modern
SetupIconFile=..\..\brand\nestlink.ico
WizardImageFile=..\..\brand\wizard-large.bmp
WizardSmallImageFile=..\..\brand\wizard-small.bmp
ShowLanguageDialog=yes
LanguageDetectionMethod=uilanguage
InfoBeforeFile={#PayloadDir}\README.candidate.txt

[Languages]
Name: "chinesesimp"; MessagesFile: "..\windows\languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\..\brand\nestlink.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\windows\languages\LICENSE.Inno-Setup.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\windows\languages\README.md"; DestDir: "{app}\licenses"; DestName: "ChineseSimplified-translation.md"; Flags: ignoreversion
Source: "{#PayloadDir}\THIRD-PARTY-NOTICES.zip"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#PayloadDir}\nestlink-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\nestlink-shell.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\nestlink-viewer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\nestlink-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\MicrosoftEdgeWebview2Setup.exe"; Flags: dontcopy
Source: "{#PayloadDir}\*.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\minirtc\licenses\*"; DestDir: "{app}\licenses\minirtc"; Flags: ignoreversion
Source: "{#PayloadDir}\README.candidate.txt"; DestDir: "{app}"; Flags: ignoreversion
#if Privileged == "1"
Source: "{#PayloadDir}\nestlink-privileged.exe"; DestDir: "{app}"; Flags: ignoreversion
#endif

[CustomMessages]
chinesesimp.LaunchNestLink=启动 NestLink
english.LaunchNestLink=Open NestLink
chinesesimp.DesktopShortcut=创建桌面快捷方式
english.DesktopShortcut=Create a desktop shortcut
chinesesimp.LegacyShortcut=NestLink RC（旧版界面）
english.LegacyShortcut=NestLink RC (legacy interface)
chinesesimp.LegacyPrivilegedShortcut=NestLink RC（可选组件・旧版界面）
english.LegacyPrivilegedShortcut=NestLink RC (optional components, legacy interface)
chinesesimp.WebView2SetupFailed=无法安装 Microsoft Edge WebView2 运行时。请检查网络连接，然后重新运行安装程序。
english.WebView2SetupFailed=The Microsoft Edge WebView2 Runtime could not be installed. Check the network connection and rerun Setup.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcut}"; Flags: unchecked

[Icons]
Name: "{autoprograms}\{#ShortcutName}"; Filename: "{app}\nestlink-shell.exe"; Parameters: "--state-dir ""{localappdata}\NestLink-RC"""; IconFilename: "{app}\nestlink.ico"
Name: "{autoprograms}\{cm:{#LegacyMessage}}"; Filename: "{app}\nestlink-desktop.exe"; Parameters: "--state-dir ""{localappdata}\NestLink-RC"""; IconFilename: "{app}\nestlink.ico"

Name: "{autodesktop}\{#ShortcutName}"; Filename: "{app}\nestlink-shell.exe"; Parameters: "--state-dir ""{localappdata}\NestLink-RC"""; IconFilename: "{app}\nestlink.ico"; Tasks: desktopicon

#if Privileged != "1"
[Registry]
Root: HKCU; Subkey: "Software\Classes\nestlink-rc"; ValueType: string; ValueData: "URL:NestLink RC"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\nestlink-rc"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\nestlink-rc\shell\open\command"; ValueType: string; ValueData: """{app}\nestlink-shell.exe"" --state-dir ""{localappdata}\NestLink-RC"" ""%1"""
#endif

; Explicit local-user launch only; never starts a system service or broker.
[Run]
Filename: "{app}\nestlink-shell.exe"; Parameters: "--state-dir ""{localappdata}\NestLink-RC"""; Description: "{cm:LaunchNestLink}"; Flags: nowait postinstall skipifsilent unchecked runasoriginaluser

[Code]
function WebView2InstalledAt(Root: Integer): Boolean;
var
  Version: String;
begin
  Result := RegQueryStringValue(Root,
    'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
    'pv', Version) and (Version <> '') and (Version <> '0.0.0.0');
end;

function WebView2Installed: Boolean;
begin
  Result := WebView2InstalledAt(HKLM32) or WebView2InstalledAt(HKCU32);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
begin
  Result := '';
  if WebView2Installed then Exit;
  ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
  if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'),
    '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
    (ExitCode <> 0) or not WebView2Installed then
    Result := ExpandConstant('{cm:WebView2SetupFailed}');
end;
