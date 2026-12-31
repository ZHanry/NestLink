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
AppId=NestLink.Direct.Desktop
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
#ifndef OutputBase
  #define OutputBase "NestLink-" + Version + "-win-x64-setup"
#endif
OutputBaseFilename={#OutputBase}
VersionInfoVersion={#FileVersion}
UninstallDisplayIcon={app}\NestLink.exe
SetupIconFile=..\..\brand\nestlink.ico
WizardImageFile=..\..\brand\wizard-large.bmp
WizardSmallImageFile=..\..\brand\wizard-small.bmp
WizardStyle=modern
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
AppMutex=Local\NestLink.Native.Desktop,Local\NestLink.SettingsGuard
CloseApplications=no
RestartApplications=no
Compression=lzma2
SolidCompression=yes
AllowNoIcons=no
UsedUserAreasWarning=no

[Languages]
Name: "chinesesimp"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

#ifdef HevcBundle
  #include "hevc.iss"
#endif

[Files]
Source: "{#Payload}\NestLink.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\datachannel.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\LICENSE.Inno-Setup.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\README.md"; DestDir: "{app}\licenses"; DestName: "ChineseSimplified-translation.md"; Flags: ignoreversion

Source: "{#Payload}\display\usbmmIdd.inf"; DestDir: "{app}\display"; Flags: ignoreversion
Source: "{#Payload}\display\usbmmidd.cat"; DestDir: "{app}\display"; Flags: ignoreversion
Source: "{#Payload}\display\x64\usbmmIdd.dll"; DestDir: "{app}\display\x64"; Flags: ignoreversion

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
chinesesimp.WelcomeLabel2=默认允许同账号远控，Windows 客户端可直接访问本机磁盘，管理员模式也适用。可在「远程控制」关闭。登录后会保持登录。剪贴板共享可在账号设置关闭。%n%n远控和文件优先直连，失败可经服务器加密中继，消耗流量。组网仅直连。智能直连可能绕过代理或 VPN。对端和探测服务可见公网 IP。增强探测默认开启，可能使用 Stuntman STUN 和 Cloudflare DNS，可在「直连设置 → 高级设置」关闭。%n%n将安装控制台服务和超级屏虚拟显示驱动（Amyuni，可能显示广告）。同账号可连接锁屏，仍需 Windows 身份验证。
english.WelcomeLabel2=Same-account devices can control this PC. Authorized Windows PCs can access local drives even in admin mode. Disable access in Remote Control. You stay signed in. Turn off clipboard sharing in Account settings.%n%nDesktop and file traffic can fall back to encrypted server relay. Networks stay direct. Direct links may bypass VPNs or proxies and expose your IP. Extra probes may use Stuntman STUN and Cloudflare DNS. Disable them in Connection settings > Advanced.%n%nIncludes the console service and Amyuni virtual display driver (may show ads). Lock screen access still requires Windows authentication.
chinesesimp.SetupAppRunningError=%1 正在运行。%n%n请右键点击托盘图标，选择「退出 NestLink」，再点「确定」继续安装。
english.SetupAppRunningError=%1 is running.%n%nRight-click its system tray icon, choose Exit NestLink, then click OK to continue.

[CustomMessages]
chinesesimp.DisplayError=未能配置超级屏驱动。其他功能可以正常使用。请检查 Windows 设备管理器及已有的虚拟显示驱动。
english.DisplayError=Super Screen setup failed. Other functions remain available. Check existing virtual display adapters in Windows Device Manager.
chinesesimp.Unsafe=安装位置不受系统保护。请先移除重定向或为本机使用默认安装目录。
english.Unsafe=The destination must be a protected, non-redirected system directory.
chinesesimp.Existing=检测到其他安装。请先从托盘退出 NestLink，在系统「设置 → 应用」中卸载，再运行本安装包。新安装需重新登录并设置访问权限。
english.Existing=Another installation was found. Exit NestLink from the tray, uninstall it in Settings > Apps and run this installer again. Sign in and review access settings after installation.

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
     Redirected(Root + '\display') or Redirected(Root + '\display\x64') or
     Redirected(Root + '\display\usbmmIdd.inf') or Redirected(Root + '\display\usbmmidd.cat') or
     Redirected(Root + '\display\x64\usbmmIdd.dll') or Redirected(Root + '\licenses') then
    Result := CustomMessage('Unsafe')
  else if (FileExists(Root + '\NestLink.exe') or FileExists(Root + '\unins000.exe')) and
          (not RegKeyExists(HKLM64, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\NestLink.Direct.Desktop_is1') or
           not GetVersionNumbersString(Root + '\NestLink.exe', InstalledVersion) or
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
  if CurStep = ssPostInstall then
    if not ManageService('--install-display') then
      SuppressibleMsgBox(CustomMessage('DisplayError'), mbInformation, MB_OK, IDOK);
#ifdef HevcBundle
  if CurStep = ssPostInstall then
    CompleteHevc;
#endif
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usUninstall) and RegKeyExists(HKLM64, 'SOFTWARE\NestLink\SuperScreen') then
    if not ManageService('--remove-display') then
      SuppressibleMsgBox(CustomMessage('DisplayError'), mbInformation, MB_OK, IDOK);
  if (CurUninstallStep = usUninstall) and ServicePresent and (not ManageService('--remove-service')) then
    RaiseException(CustomMessage('ServiceError'));
end;
