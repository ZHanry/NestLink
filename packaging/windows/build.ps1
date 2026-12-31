[CmdletBinding()]
param(
    [string]$Build = "$PSScriptRoot\..\..\build\win",
    [string]$Output = "$PSScriptRoot\..\..\dist",
    [string]$Compiler,
    [switch]$PackageOnly,
    [string]$PrivateHevcBundle
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$version = (Get-Content -Raw -LiteralPath "$root\VERSION").Trim()
if ($version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Invalid version' }
# Resolve relative paths against the PowerShell location, even after
# Set-Location when the process-wide working directory has not changed.
$Build = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Build)
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$payload = "$Build\payload"
$outputBase = "NestLink-$version-win-x64-setup"
$extraDefines = @()
if ($PrivateHevcBundle) {
    # 仅供已获授权的个人电脑离线使用。常规构建和发布流程不附带微软扩展。
    if ($env:GITHUB_ACTIONS -eq 'true') { throw '个人 HEVC 安装包不能用于自动发布。' }
    $bundle = (Resolve-Path -LiteralPath $PrivateHevcBundle).Path
    $expected = '06c76aa2ec4367b4b884d845d229be8dca631e22aa36312dfba1fbf596437ea4'
    $signature = Get-AuthenticodeSignature -LiteralPath $bundle
    if ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ine $expected -or
        $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike 'CN=Microsoft Corporation,*') {
        throw '请提供签名与摘要匹配的微软 HEVC 设备厂商版 2.4.171.0。'
    }
    $outputBase = "NestLink-$version-relay-hevc-win-x64-setup"
    $extraDefines = @("/DHevcBundle=$bundle", "/DHevcHash=$expected", "/DHevcProbe=$Build\client\Release\hevc_probe.exe")
}
New-Item -ItemType Directory -Force -Path "$payload\licenses",$Output | Out-Null

function Get-NestLinkDependency([string]$Url,[string]$Destination,[string]$Expected) {
    if (!(Test-Path -LiteralPath $Destination) -or (Get-FileHash -LiteralPath $Destination).Hash -ine $Expected) {
        Invoke-WebRequest -Uri $Url -OutFile $Destination -MaximumRetryCount 3 -TimeoutSec 180
    }
    if ((Get-FileHash -LiteralPath $Destination).Hash -ine $Expected) { throw "Hash mismatch for $Destination" }
}

if (!$PackageOnly) {
    $finder = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    # vswhere emits UTF-8 even when a background PowerShell process uses an OEM code page.
    # Decode its pipe explicitly without changing the user's console encoding.
    $info = [Diagnostics.ProcessStartInfo]::new($finder)
    $info.Arguments = '-latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -format json -utf8'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $probe = [Diagnostics.Process]::Start($info)
    try {
        $inventory = $probe.StandardOutput.ReadToEnd()
        $probe.WaitForExit()
        if ($probe.ExitCode) { throw "Visual Studio detection failed: $($probe.ExitCode)" }
        $vs = $inventory | ConvertFrom-Json
    } finally { $probe.Dispose() }
    if (!$vs) { throw 'Install Visual Studio with Desktop development with C++' }
    $major = ([version]$vs.installationVersion).Major

    $tools = "$($vs.installationPath)\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin"
    if (Test-Path -LiteralPath "$tools\cmake.exe") { $env:PATH = "$tools;$env:PATH" }
    $capabilities = cmake -E capabilities | ConvertFrom-Json
    $generator = $capabilities.generators.name | Where-Object { $_ -like "Visual Studio $major *" } | Select-Object -First 1
    if (!$generator) { throw "This CMake does not support Visual Studio $major" }
    cmake -S $root -B $Build -G $generator -A x64
    cmake --build $Build --config Release --parallel 3
    if ($PrivateHevcBundle) { cmake --build $Build --config Release --target hevc_probe }
    ctest --test-dir $Build -C Release --output-on-failure
}
$binary = "$Build\client\Release\NestLink.exe"
$info = (Get-Item -LiteralPath $binary).VersionInfo
if ($info.ProductVersion -ne $version) { throw 'Client version mismatch' }
$fileVersion = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
Copy-Item -LiteralPath $binary -Destination "$payload\NestLink.exe"
Copy-Item -LiteralPath "$root\LICENSE" -Destination "$payload\licenses\NestLink.txt"
Copy-Item -LiteralPath "$Build\deps\nlohmann\LICENSE.txt" -Destination "$payload\licenses\json.txt"
$rtc = "$Build\deps\rtc"
Copy-Item -LiteralPath "$rtc\LICENSE" -Destination "$payload\licenses\libdatachannel.txt"
Copy-Item -LiteralPath "$rtc\deps\libjuice\LICENSE" -Destination "$payload\licenses\libjuice.txt"
Copy-Item -LiteralPath "$rtc\deps\plog\LICENSE" -Destination "$payload\licenses\plog.txt"
Copy-Item -LiteralPath "$rtc\deps\usrsctp\LICENSE.md" -Destination "$payload\licenses\usrsctp.txt"
Copy-Item -LiteralPath "$Build\deps\mbedtls\LICENSE" -Destination "$payload\licenses\MbedTLS.txt"
Copy-Item -LiteralPath "$Build\client\Release\datachannel.dll" -Destination $payload
@"
NestLink $version uses modified libdatachannel and libjuice (MPL-2.0).
The build recipe below lists upstream source archives and SHA-256 digests.
Our MPL-2.0 modifications follow. Apply ice.patch to the pinned source tree
as described by the recipe. The project is at https://github.com/ZHanry/NestLink.
"@ | Set-Content -Encoding utf8NoBOM -LiteralPath "$payload\licenses\Sources.txt"
foreach ($part in @('CMakeLists.txt','ice.patch','nl_ice.h','probe.c')) {
    Add-Content -Encoding utf8NoBOM -LiteralPath "$payload\licenses\Sources.txt" -Value "---- client/rtc/$part ----"
    Get-Content -Raw -LiteralPath "$root\client\rtc\$part" | Add-Content -Encoding utf8NoBOM -LiteralPath "$payload\licenses\Sources.txt"
}
$archive = "$Build\wintun.zip"
Get-NestLinkDependency 'https://www.wintun.net/builds/wintun-0.14.1.zip' $archive '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('wintun/bin/amd64/wintun.dll'), "$payload\wintun.dll", $true)
    [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('wintun/LICENSE.txt'), "$payload\licenses\Wintun.txt", $true)
} finally { $zip.Dispose() }
$signature = Get-AuthenticodeSignature "$payload\wintun.dll"
if ((Get-FileHash "$payload\wintun.dll").Hash -ine 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce' -or
    $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
    throw 'Invalid Wintun image or provider signature'
}
# Bundle the unmodified Amyuni USB Mobile Monitor driver for standard installations.
# Do not ship its batch file or device-management programs.
$display = "$Build\usbmmidd_v2.zip"
Get-NestLinkDependency 'https://www.amyuni.com/downloads/usbmmidd_v2.zip' $display '629b51e9944762bae73948171c65d09a79595cf4c771a82ebc003fbba5b24f51'
New-Item -ItemType Directory -Force -Path "$payload\display\x64" | Out-Null
$zip = [IO.Compression.ZipFile]::OpenRead($display)
try {
    foreach ($file in 'usbmmIdd.inf', 'usbmmidd.cat', 'x64/usbmmIdd.dll', 'License.txt') {
        $dest = if ($file -eq 'License.txt') { "$payload\licenses\Amyuni.txt" } else { "$payload\display\$file" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry("usbmmidd_v2/$file"), $dest, $true)
    }
} finally { $zip.Dispose() }
$catalog = Get-AuthenticodeSignature "$payload\display\usbmmidd.cat"
if ($catalog.Status -ne 'Valid' -or $catalog.SignerCertificate.Subject -notmatch 'Microsoft Windows Hardware Compatibility Publisher' -or
    (Get-FileHash "$payload\display\x64\usbmmIdd.dll").Hash -ine 'dc135d675127113915a7e5aa9fe57c84edad6be41d0890b265ef124ab26ea9e3') {
    throw 'Invalid virtual display driver package'
}
if (!$Compiler) {
    $installer = "$Build\innosetup.exe"
    Get-NestLinkDependency 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_3/innosetup-6.7.3.exe' $installer '9c73c3bae7ed48d44112a0f48e66742c00090bdb5bef71d9d3c056c66e97b732'
    if ((Get-AuthenticodeSignature $installer).Status -ne 'Valid') { throw 'Invalid compiler signature' }
    $argsList = @('/PORTABLE=1','/CURRENTUSER','/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',('/DIR="' + $Build + '\inno"'))
    $setup = Start-Process -FilePath $installer -ArgumentList $argsList -WindowStyle Hidden -Wait -PassThru
    if ($setup.ExitCode) { throw "Compiler extraction failed: $($setup.ExitCode)" }
    $Compiler = "$Build\inno\ISCC.exe"
}
& $Compiler '/Qp' "/DVersion=$version" "/DFileVersion=$fileVersion" "/DPayload=$payload" "/DOutput=$Output" "/DOutputBase=$outputBase" @extraDefines "$PSScriptRoot\NestLink.iss"
Get-FileHash -LiteralPath "$Output\$outputBase.exe"
