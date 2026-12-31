# Use only on a fresh, disposable Windows worker.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Installer, [Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Needs a disposable Windows CI host' }
$root = "$env:ProgramFiles\NestLink"
if (Test-Path -LiteralPath $root) { throw 'Existing installation' }
$version = (Get-Content -LiteralPath "$PSScriptRoot\..\..\VERSION" -Raw).Trim()
$hosted = $env:NESTLINK_RUNNER -eq 'github-hosted' -and $env:GITHUB_EVENT_NAME -eq 'workflow_dispatch'
function Invoke-NestLinkInstaller([string]$Path, [switch]$ExpectRejection) {
    $options = @('/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES','/SP-')
    $job = Start-Process -FilePath $Path -ArgumentList $options -PassThru -WindowStyle Hidden -Wait
    # Inno Setup returns 7 when PrepareToInstall stops an unattended installation.
    $expected = if ($ExpectRejection) { 7 } else { 0 }
    if ($job.ExitCode -ne $expected) { throw "Installer exited with $($job.ExitCode), expected $expected" }
}
function Test-NestLinkService {
    $service = Get-CimInstance Win32_Service -Filter "Name='NestLinkConsole'"
    if (!$service -or $service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or
        $service.DesktopInteract -or $service.StartName -ne 'LocalSystem' -or
        $service.PathName -ine ('"' + $root + '\NestLink.exe" --service')) {
        throw 'Unexpected console service configuration'
    }
    $process = Get-Process -Id $service.ProcessId
    if ($process.SessionId -ne 0 -or $process.Path -ine "$root\NestLink.exe") { throw 'Unexpected console service identity' }
    $required = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NestLinkConsole').RequiredPrivileges
    if ((Compare-Object $required @('SeChangeNotifyPrivilege','SeAssignPrimaryTokenPrivilege','SeIncreaseQuotaPrivilege','SeTcbPrivilege'))) {
        throw 'Unexpected service privileges'
    }
    if (Get-NetTCPConnection -OwningProcess $process.Id -ErrorAction SilentlyContinue) { throw 'Unexpected service TCP socket' }
    if (Get-NetUDPEndpoint -OwningProcess $process.Id -ErrorAction SilentlyContinue) { throw 'Unexpected service UDP socket' }
    # Windows may reuse the PID of a long-exited build process. A process
    # created before this service cannot be its child. Also check for orphan
    # NestLink workers regardless of who launched them on the clean runner.
    $broker = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)"
    if (!$broker.CreationDate -or $process.HasExited) { throw 'Service exited during isolation check' }
    $related = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($process.Id) OR Name='NestLink.exe'"
    foreach ($child in $related) {
        if ($child.ProcessId -eq $process.Id) { continue }
        $details = "$($child.Name) session=$($child.SessionId) born=$($child.CreationDate) service=$($broker.CreationDate)"
        if ($child.Name -ine 'NestLink.exe' -and $child.CreationDate -and $child.CreationDate -lt $broker.CreationDate) {
            Write-Host "Older process with a reused parent ID: $details"
            continue
        }
        throw "Unexpected process before authorization: $details"
    }
    if ($process.HasExited) { throw 'Service stopped during isolation check' }
    Write-Host "PASS: service in session 0, no sockets or workers before authorization (PID $($process.Id))"
    return $broker.CreationDate
}
if (Get-Service -Name NestLinkConsole -ErrorAction SilentlyContinue) { throw 'Existing service' }
$tests = Join-Path $Build 'client\Release'
# Verify an actual exposed icon before the display-driver and shortcut
# fixtures can cover it or change the monitor layout.
if ($hosted) {
    & "$tests\drop_desktop_tests.exe" --hosted-drop
}
try {
    Invoke-NestLinkInstaller $Installer
    $first = Test-NestLinkService
    if (!(Test-Path -LiteralPath "$root\display\usbmmIdd.inf") -or
        !(Test-Path -LiteralPath 'HKLM:\SOFTWARE\NestLink\SuperScreen')) {
        throw 'Default installation did not configure Super Screen on this clean runner'
    }
    # Verify the device is present on first install, before a repair can mask a failure.
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $adapter = Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Display'" |
            Where-Object DeviceID -EQ 'ROOT\NESTLINKSUPER\0000'
        if ($adapter -and $adapter.ConfigManagerErrorCode -eq 0) { break }
        Start-Sleep -Milliseconds 250
    }
    if (!$adapter -or $adapter.ConfigManagerErrorCode -ne 0) {
        throw 'Virtual display did not start on default installation'
    }
    Write-Host 'PASS: default installation started the virtual display adapter before repair'
    Invoke-NestLinkInstaller $Installer
    $second = Test-NestLinkService
    if ($first -eq $second) { throw 'Old console service was not stopped' }
    foreach ($attempt in 1..3) {
        Restart-Service -Name NestLinkConsole
        $restarted = Test-NestLinkService
        if ($restarted -le $second) { throw 'Service did not restart' }
        $second = $restarted
    }
    $unprivileged = Start-Process -FilePath "$root\NestLink.exe" -ArgumentList '--console','1','00000000000000000000000000000000' -WindowStyle Hidden -Wait -PassThru
    if ($unprivileged.ExitCode -ne 1) { throw 'Direct console invocation was not rejected' }
    # A different executable cannot acquire an authorization on the control pipe.
    $client = [IO.Pipes.NamedPipeClientStream]::new('.', 'NestLink-Console-Direct', [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous, [Security.Principal.TokenImpersonationLevel]::Identification)
    try {
        $client.Connect(5000)
        try { $result = $client.ReadByte() } catch [IO.IOException] { $result = -1 }
        if ($result -ne -1) { throw 'Control pipe allowed an unrelated client' }
    } finally { $client.Dispose() }
    [void](Test-NestLinkService)
    Write-Output 'PASS: installed local service, reinstall, restart, session 0 isolation, unrelated client denied'
    if ((Get-Item "$root\NestLink.exe").VersionInfo.ProductVersion -ne $version) { throw 'Installed version mismatch' }
    $files = @('NestLink.exe','wintun.dll','datachannel.dll',
        'display\usbmmIdd.inf','display\usbmmidd.cat','display\x64\usbmmIdd.dll',
        'licenses\Amyuni.txt','licenses\Wintun.txt','licenses\json.txt','licenses\NestLink.txt','licenses\libdatachannel.txt',
        'licenses\libjuice.txt','licenses\plog.txt','licenses\usrsctp.txt','licenses\MbedTLS.txt','licenses\Sources.txt')
    foreach ($name in $files) {
        if ((Get-FileHash -LiteralPath "$root\$name").Hash -ne (Get-FileHash -LiteralPath "$Build\payload\$name").Hash) { throw "Installed file mismatch: $name" }
    }
    foreach ($place in @('CommonPrograms','CommonDesktopDirectory')) {
        $path = Join-Path ([Environment]::GetFolderPath($place)) 'NestLink.lnk'
        if (!(Test-Path -LiteralPath $path) -or (New-Object -ComObject WScript.Shell).CreateShortcut($path).TargetPath -ine "$root\NestLink.exe") { throw "Shortcut missing: $place" }
    }
    # The runner is already elevated for the isolated adapter test. Check that
    # the actual installed program reaches its main window, not a warning box.
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Expected an elevated CI worker' }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NestLinkWindowCheck {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint owner);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
}
'@
    $desktop = Start-Process -FilePath "$root\NestLink.exe" -PassThru -WindowStyle Hidden
    try {
        $until = [DateTime]::UtcNow.AddSeconds(20)
        do {
            Start-Sleep -Milliseconds 200
            $window = [NestLinkWindowCheck]::FindWindow('NestLink.Desktop', 'NestLink')
            $owner = [uint32]0
            if ($window -ne [IntPtr]::Zero) {
                [void][NestLinkWindowCheck]::GetWindowThreadProcessId($window, [ref]$owner)
            }
        } while ($owner -ne $desktop.Id -and !$desktop.HasExited -and [DateTime]::UtcNow -lt $until)
        if ($owner -ne $desktop.Id) { throw 'Administrator launch did not reach the NestLink main window' }
        [void][NestLinkWindowCheck]::PostMessage($window, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
        if (!$desktop.WaitForExit(10000) -or $desktop.ExitCode -ne 0) { throw 'Administrator exit failed' }
        Write-Output 'PASS: installed desktop starts and exits as administrator'
    } finally {
        if (!$desktop.HasExited) { $desktop.Kill(); $desktop.WaitForExit() }
        $desktop.Dispose()
    }
    Copy-Item -LiteralPath "$root\wintun.dll" -Destination "$tests\wintun.dll" -Force
    & "$tests\adapter_tests.exe" --isolated
    if ($hosted) {
        # Windows Server may leave Core Audio stopped. Exercise a render
        # endpoint if the disposable VM actually provides one.
        $audio = Get-Service -Name Audiosrv -ErrorAction SilentlyContinue
        if ($audio -and $audio.Status -eq 'Stopped' -and $audio.StartType -ne 'Disabled') {
            Start-Service -Name Audiosrv -ErrorAction SilentlyContinue
        }
        $render = @(Get-CimInstance Win32_SoundDevice -ErrorAction SilentlyContinue)
        Write-Output "Audio controllers on disposable VM: $($render.Count)"
        try {
            & "$tests\guard_tests.exe" --hosted
        } catch {
            Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Display'" |
                Select-Object Name, Status, ConfigManagerErrorCode | Format-Table | Out-String | Write-Host
            Select-String -Path "$env:windir\INF\setupapi.dev.log" -Pattern 'usbmmIdd|NESTLINKSUPER' |
                Select-Object -Last 24 | ForEach-Object { Write-Host $_.Line }
            throw
        }
    }
} finally {
    if (Test-Path -LiteralPath "$root\unins000.exe") { Invoke-NestLinkInstaller "$root\unins000.exe" }
}
if (Get-Service -Name NestLinkConsole -ErrorAction SilentlyContinue) { throw 'Service left after uninstall' }
if ((Test-Path -LiteralPath 'HKLM:\SOFTWARE\NestLink\SuperScreen') -or
        (Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Display'" | Where-Object DeviceID -EQ 'ROOT\NESTLINKSUPER\0000')) {
    throw 'NestLink virtual display was not uninstalled'
}
foreach ($name in $files) {
    if (Test-Path -LiteralPath "$root\$name") { throw "File left after uninstall: $name" }
}
# A final test on this disposable runner must leave an unrecognized program untouched.
$fixture = Join-Path $root 'NestLink.exe'
New-Item -ItemType Directory -Path $root -Force | Out-Null
New-Item -ItemType File -Path $fixture -Value 'NestLink installer test' | Out-Null
$before = (Get-FileHash -LiteralPath $fixture).Hash
Invoke-NestLinkInstaller $Installer -ExpectRejection
if ((Get-FileHash -LiteralPath $fixture).Hash -ne $before) { throw 'The existing file was changed' }
Write-Output 'PASS: unrecognized installation was rejected without changes'
# An unpacked binary with the same version number is not a managed installation.
Copy-Item -LiteralPath "$Build\payload\NestLink.exe" -Destination $fixture -Force
Invoke-NestLinkInstaller $Installer -ExpectRejection
if ((Get-Service -Name NestLinkConsole -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath "$root\unins000.exe")) { throw 'Unmanaged installation was changed' }
Write-Output 'PASS: unmanaged directory with an identical file version was left untouched'

# The final test uses a separate protected test executable, never the user's
# profile. Run only on a fresh manually requested GitHub-hosted VM.
if ($hosted) {
    & "$tests\shortcut_tests.exe" --hosted-shortcuts
    & "$PSScriptRoot\test-console.ps1" -Tests $tests
}
