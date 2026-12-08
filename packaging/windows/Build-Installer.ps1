param(
    [Parameter(Mandatory)][string]$BinDirectory,
    [Parameter(Mandatory)][string]$MiniRtcDirectory,
    [Parameter(Mandatory)][string]$Compiler,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$version = (Get-Content -LiteralPath (Join-Path $root 'VERSION') -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'A stable product version is required.' }
$revision = git -C $root rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not identify the installer source.' }
$origin = Get-Content -LiteralPath (Join-Path $MiniRtcDirectory 'origin.json') -Raw | ConvertFrom-Json -AsHashtable
if ($origin.source_revision -ne $revision -or $origin.runner_environment -ne 'github-hosted') {
    throw 'MiniRTC must come from the same source revision on GitHub Actions.'
}
if ($env:GITHUB_RUN_ID -and ($origin.run_id -ne $env:GITHUB_RUN_ID -or $origin.run_attempt -ne $env:GITHUB_RUN_ATTEMPT)) {
    throw 'MiniRTC must come from this build attempt.'
}

$output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $output -Force | Out-Null
$stage = Join-Path $output ('.payload-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    $names = @('nestlink-shell.exe', 'nestlink-viewer.exe', 'nestlink-daemon.exe', 'nestlink-desktop.exe')
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $BinDirectory $name) -Destination $stage
    }
    $notices = Join-Path $stage 'minirtc/licenses'
    New-Item -ItemType Directory -Path $notices | Out-Null
    $runtime = @(Get-ChildItem -LiteralPath (Join-Path $MiniRtcDirectory 'install/bin') -File -Filter '*.dll')
    if ($runtime.Name -notcontains 'nestlink_minirtc.dll') { throw 'MiniRTC DLL is missing.' }
    $materials = @('LICENSE', 'THIRD_PARTY_NOTICES.md', 'UPSTREAM.json', 'minirtc-corresponding-source.tar.gz')
    $inputs = @($runtime | ForEach-Object { 'install/bin/' + $_.Name }) + $materials
    foreach ($relative in $inputs) {
        $source = Get-Item -LiteralPath (Join-Path $MiniRtcDirectory $relative)
        $record = $origin.files[$relative]
        if (!$record -or $record.bytes -ne $source.Length -or (Get-FileHash -LiteralPath $source.FullName).Hash -ine $record.sha256) {
            throw "MiniRTC material does not match its build manifest: $relative"
        }
        if ($relative -like '*.dll') {
            Copy-Item -LiteralPath $source.FullName -Destination $stage
        } elseif ($relative -ne 'minirtc-corresponding-source.tar.gz') {
            Copy-Item -LiteralPath $source.FullName -Destination $notices
        }
    }
    [IO.Compression.ZipFile]::CreateFromDirectory(
        (Join-Path $root 'packaging/notices'), (Join-Path $stage 'THIRD-PARTY-NOTICES.zip'))
    $bootstrapper = Join-Path $stage 'MicrosoftEdgeWebview2Setup.exe'
    $download = 'https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/7f8d8b9e-ec50-49d5-8c71-dd24b007cb3e/MicrosoftEdgeWebview2Setup.exe'
    Invoke-WebRequest -Uri $download -OutFile $bootstrapper -MaximumRetryCount 3 -TimeoutSec 180
    $signature = Get-AuthenticodeSignature -LiteralPath $bootstrapper
    if ((Get-FileHash -LiteralPath $bootstrapper).Hash -ine '10fd2720374297d03886c70bb3ef26dcdf985d55b30ef885da05233037fa0375' -or
        $signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -ne 'Microsoft Corporation') {
        throw 'The WebView2 bootstrapper did not match the pinned Microsoft installer.'
    }
    @(
        "NestLink $version"
        "Source: $revision"
        'This installer preserves the local NestLink state created by the 1.0 RC installer.'
        'NestLink opens the WebView2 workspace. The legacy shortcut remains available.'
    ) | Set-Content -LiteralPath (Join-Path $stage 'README.candidate.txt') -Encoding utf8BOM
    $template = Join-Path $root 'packaging/candidate/windows.iss'
    $compile = @('/Qp', '/DStable=1', '/DPrivileged=0', "/DVersion=$version", "/DPayloadDir=$stage",
        "/DOutputDir=$output", "/DOutputBase=NestLink-$version-windows-x64-setup", $template)
    & $Compiler @compile
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed to compile the installer.' }
    $sourceArchive = Join-Path $MiniRtcDirectory 'minirtc-corresponding-source.tar.gz'
    $distribution = Join-Path $output 'NestLink-MiniRTC-corresponding-source.tar.gz'
    Copy-Item -LiteralPath $sourceArchive -Destination $distribution
} finally {
    if (Test-Path -LiteralPath $stage -PathType Container) {
        $resolvedStage = (Resolve-Path -LiteralPath $stage).Path
        if ([IO.Path]::GetDirectoryName($resolvedStage) -eq (Get-Item -LiteralPath $output).FullName) {
            Remove-Item -LiteralPath $resolvedStage -Recurse -Force
        }
    }
}
