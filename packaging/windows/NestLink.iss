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
OutputBaseFilename=NestLink-{#Version}-win-x64-setup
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

[Files]
Source: "{#Payload}\NestLink.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\datachannel.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\LICENSE.Inno-Setup.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "languages\README.md"; DestDir: "{app}\licenses"; DestName: "ChineseSimplified-translation.md"; Flags: ignoreversion

Source: "{#Payload}\display\usbmmIdd.inf"; DestDir: "{app}\display"; Tasks: superscreen; Flags: ignoreversion
Source: "{#Payload}\display\usbmmidd.cat"; DestDir: "{app}\display"; Tasks: superscreen; Flags: ignoreversion
Source: "{#Payload}\display\x64\usbmmIdd.dll"; DestDir: "{app}\display\x64"; Tasks: superscreen; Flags: ignoreversion

[Tasks]
Name: "superscreen"; Description: "{cm:SuperScreen}"; GroupDescription: "{cm:DisplayOptions}"; Flags: unchecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Icons]
Name: "{commonprograms}\NestLink"; Filename: "{app}\NestLink.exe"; AppUserModelID: "dev.nestlink.desktop"
Name: "{commondesktop}\NestLink"; Filename: "{app}\NestLink.exe"; Tasks: desktopicon; AppUserModelID: "dev.nestlink.desktop"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "NestLink"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\NestLink.exe"; Description: "{cm:LaunchProgram,NestLink}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Messages]
chinesesimp.WelcomeLabel2=默认允许同账号设备直接操作本机，可在「远程控制」关闭。普通启动支持拖放。获准操作时默认共享剪贴板和“下载”文件夹，可在账号设置关闭。%n%n远控和组网仅走直连。智能直连可能绕过代理或 VPN。对端和探测服务可见公网 IP。增强探测默认开启，可能使用 Stuntman STUN 和 Cloudflare DNS，可在「直连设置 → 高级设置」关闭。%n%n将安装本机控制台服务。登录 NestLink 并允许远控后，同账号默认可连接锁屏，仍须通过 Windows 身份验证。
english.WelcomeLabel2=Same-account devices can control this PC without asking each time. Turn this off in Remote Control. Standard mode supports drag and drop. Clipboard and Downloads sharing are on by default for authorized control. Disable them in Account settings.%n%nDirect connections may bypass proxies or VPNs and expose your IP to peers and services. Extra probes may use Stuntman STUN and Cloudflare DNS. Disable them in Connection settings > Advanced.%n%nSetup installs a console service. Remote control includes same-account lock screen access after NestLink sign-in. Windows authentication is still required.
chinesesimp.SetupAppRunningError=%1 正在运行。%n%n请右键点击托盘图标，选择「退出 NestLink」，再点「确定」继续安装。
english.SetupAppRunningError=%1 is running.%n%nRight-click its system tray icon, choose Exit NestLink, then click OK to continue.

[CustomMessages]
chinesesimp.DisplayOptions=可选组件
english.DisplayOptions=Optional components
chinesesimp.SuperScreen=安装超级屏虚拟显示驱动（Amyuni，许可提示可能显示广告）
english.SuperScreen=Install the Super Screen virtual display driver (Amyuni, may show ads)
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
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('superscreen') then
    if not ManageService('--install-display') then
      SuppressibleMsgBox(CustomMessage('DisplayError'), mbInformation, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usUninstall) and RegKeyExists(HKLM64, 'SOFTWARE\NestLink\SuperScreen') then
    if not ManageService('--remove-display') then
      SuppressibleMsgBox(CustomMessage('DisplayError'), mbInformation, MB_OK, IDOK);
  if (CurUninstallStep = usUninstall) and ServicePresent and (not ManageService('--remove-service')) then
    RaiseException(CustomMessage('ServiceError'));
end;
