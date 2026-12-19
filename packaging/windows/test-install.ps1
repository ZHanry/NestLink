# Use only on a fresh, disposable Windows worker.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Installer, [Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Needs a disposable Windows CI host' }
$root = "$env:ProgramFiles\NestLink"
if (Test-Path -LiteralPath $root) { throw 'Existing installation' }
$version = (Get-Content -LiteralPath "$PSScriptRoot\..\..\VERSION" -Raw).Trim()
function Invoke-NestLinkInstaller([string]$Path) {
    $job = Start-Process -FilePath $Path -ArgumentList '/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES','/SP-' -PassThru -WindowStyle Hidden -Wait
    if ($job.ExitCode -ne 0) { throw "Installer failed with exit code $($job.ExitCode)" }
}
$tests = Join-Path $Build 'client\Release'
try {
    Invoke-NestLinkInstaller $Installer
    Invoke-NestLinkInstaller $Installer
    if ((Get-Item "$root\NestLink.exe").VersionInfo.ProductVersion -ne $version) { throw 'Installed version mismatch' }
    foreach ($name in @('NestLink.exe','wintun.dll','licenses\Wintun.txt','licenses\json.txt','licenses\NestLink.txt')) {
        if ((Get-FileHash -LiteralPath "$root\$name").Hash -ne (Get-FileHash -LiteralPath "$Build\payload\$name").Hash) { throw "Installed file mismatch: $name" }
    }
    foreach ($place in @('CommonPrograms','CommonDesktopDirectory')) {
        $path = Join-Path ([Environment]::GetFolderPath($place)) 'NestLink.lnk'
        if (!(Test-Path -LiteralPath $path) -or (New-Object -ComObject WScript.Shell).CreateShortcut($path).TargetPath -ine "$root\NestLink.exe") { throw "Shortcut missing: $place" }
    }
    Copy-Item -LiteralPath "$root\wintun.dll" -Destination "$tests\wintun.dll" -Force
    & "$tests\adapter_tests.exe" --isolated
} finally {
    if (Test-Path -LiteralPath "$root\unins000.exe") { Invoke-NestLinkInstaller "$root\unins000.exe" }
}
if ((Test-Path "$root\NestLink.exe") -or (Test-Path "$root\wintun.dll")) { throw 'Uninstall did not remove the client' }
