# Use only on a fresh, disposable Windows worker.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Installer, [Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Needs a disposable Windows CI host' }
$root = "$env:ProgramFiles\NestLink"
if (Test-Path -LiteralPath $root) { throw 'Existing installation' }
$version = (Get-Content -LiteralPath "$PSScriptRoot\..\..\VERSION" -Raw).Trim()
function Invoke-NestLinkInstaller([string]$Path, [switch]$ExpectRejection) {
    $job = Start-Process -FilePath $Path -ArgumentList '/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES','/SP-' -PassThru -WindowStyle Hidden -Wait
    # Inno Setup returns 7 when PrepareToInstall stops an unattended installation.
    $expected = if ($ExpectRejection) { 7 } else { 0 }
    if ($job.ExitCode -ne $expected) { throw "Installer exited with $($job.ExitCode), expected $expected" }
}
$tests = Join-Path $Build 'client\Release'
try {
    Invoke-NestLinkInstaller $Installer
    Invoke-NestLinkInstaller $Installer
    if ((Get-Item "$root\NestLink.exe").VersionInfo.ProductVersion -ne $version) { throw 'Installed version mismatch' }
    $files = @('NestLink.exe','wintun.dll','datachannel.dll','msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll',
        'licenses\Wintun.txt','licenses\json.txt','licenses\NestLink.txt','licenses\libdatachannel.txt')
    foreach ($name in $files) {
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
