#ifndef Version
  #error Version is required
#endif
#ifndef Payload
  #error Payload directory is required
#endif
#ifndef Output
  #error Output directory is required
#endif
[Setup]
AppId={{37A31011-DF4B-46CB-902D-3C59019FCF3F}
AppName=NestLink
AppVersion={#Version}
AppPublisher=NestLink
AppPublisherURL=https://github.com/ZHanry/NestLink
AppSupportURL=https://github.com/ZHanry/NestLink/issues
DefaultDirName={autopf}\NestLink
UsePreviousAppDir=no
DisableDirPage=yes
DisableWelcomePage=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19045
OutputDir={#Output}
OutputBaseFilename=NestLink-{#Version}-windows-x64-setup
VersionInfoVersion={#FileVersion}
UninstallDisplayIcon={app}\NestLink.exe
SetupIconFile=..\..\brand\nestlink.ico
WizardImageFile=..\..\brand\wizard-large.bmp
WizardSmallImageFile=..\..\brand\wizard-small.bmp
WizardStyle=modern
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
AppMutex=Local\NestLink.Native.Desktop
CloseApplications=no
RestartApplications=no
Compression=lzma2
SolidCompression=yes
AllowNoIcons=no
UsedUserAreasWarning=no

[Languages]
Name: "chinesesimp"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#Payload}\NestLink.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\datachannel.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\msvcp140.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\vcruntime140.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\vcruntime140_1.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\LICENSE.Inno-Setup.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\README.md"; DestDir: "{app}\licenses"; DestName: "ChineseSimplified-translation.md"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Icons]
Name: "{commonprograms}\NestLink"; Filename: "{app}\NestLink.exe"; AppUserModelID: "dev.nestlink.desktop"
Name: "{commondesktop}\NestLink"; Filename: "{app}\NestLink.exe"; Tasks: desktopicon; AppUserModelID: "dev.nestlink.desktop"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "NestLink"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\NestLink.exe"; Description: "{cm:LaunchProgram,NestLink}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Messages]
chinesesimp.WelcomeLabel2=同账号设备默认可以直接远控。启动时将请求管理员权限，取消后可继续使用当前权限。%n%n自动直连会同时尝试系统路由和物理网卡，可能绕过代理并向对端及 STUN 服务显示真实 IP。可在连接设置中选择跟随系统。远控与组网仅支持直连。%n%n将安装本机控制台服务。锁屏连接默认关闭，仅在登录 NestLink 并授权后可用，仍须通过 Windows 身份验证。
english.WelcomeLabel2=Devices signed in to your account can connect automatically. Cancel the administrator prompt at launch to keep your current privileges.%n%nAutomatic direct connections try both system and physical routes. This may bypass a proxy and reveal your IP to the peer and STUN service. You can select system routing in settings. Desktop and mesh require a direct path.%n%nSetup installs a local console service. Lock screen access requires local opt-in, an active NestLink session and Windows authentication.

[CustomMessages]
chinesesimp.Unsafe=安装位置不受系统保护。请先移除重定向或为本机使用默认安装目录。
english.Unsafe=The destination must be a protected, non-redirected system directory.
chinesesimp.Existing=安装目录中已有不同版本的 NestLink。请退出并卸载原程序，再重新运行安装程序。新安装不会导入原有账号和授权。
english.Existing=A different version of NestLink is installed. Quit and uninstall it before installing this release. Saved accounts and permissions will not be imported.

chinesesimp.ServiceError=无法配置 NestLink 控制台服务。请退出 NestLink，检查系统服务权限并重试。
english.ServiceError=Unable to configure the NestLink console service. Exit NestLink, check service permissions and try again.

[Code]
function GetFileAttributes(FileName: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function Redirected(const Path: string): Boolean;
var
  Attr: Cardinal;
begin
  Attr := GetFileAttributes(Path);
  Result := (Attr <> $FFFFFFFF) and ((Attr and $400) <> 0);
end;

function ManageService(const Action: string): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\NestLink.exe'), Action, ExpandConstant('{app}'),
                 SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function ServicePresent: Boolean;
begin
  Result := RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\NestLinkConsole');
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  Root, InstalledVersion: string;
begin
  Result := '';
  Root := ExpandConstant('{app}');
  if (CompareText(Root, ExpandConstant('{autopf}\NestLink')) <> 0) or
     Redirected(Root) or Redirected(Root + '\NestLink.exe') or
     Redirected(Root + '\wintun.dll') or Redirected(Root + '\datachannel.dll') or
     Redirected(Root + '\msvcp140.dll') or Redirected(Root + '\vcruntime140.dll') or
     Redirected(Root + '\vcruntime140_1.dll') or Redirected(Root + '\licenses') then
    Result := CustomMessage('Unsafe')
  else if FileExists(Root + '\NestLink.exe') and
          (not GetVersionNumbersString(Root + '\NestLink.exe', InstalledVersion) or
           (InstalledVersion <> '{#FileVersion}')) then
    Result := CustomMessage('Existing')
  else if ServicePresent and
          ((not FileExists(Root + '\NestLink.exe')) or (not ManageService('--stop-service'))) then
    Result := CustomMessage('ServiceError');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and (not ManageService('--install-service')) then
    RaiseException(CustomMessage('ServiceError'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usUninstall) and ServicePresent and (not ManageService('--remove-service')) then
    RaiseException(CustomMessage('ServiceError'));
end;
