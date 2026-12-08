param(
    [Parameter(Mandatory)]
    [string]$BinDirectory,
    [Parameter(Mandatory)]
    [string]$OutputFile
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$bin = (Resolve-Path -LiteralPath $BinDirectory).Path
$output = [IO.Path]::GetFullPath($OutputFile)
$temporary = Join-Path ([IO.Path]::GetDirectoryName($output)) ('.nestlink-' + [Guid]::NewGuid() + '.zip')
$compression = [IO.Compression.CompressionLevel]::Optimal

try {
    $archive = [IO.Compression.ZipFile]::Open($temporary, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in @('nestlink-shell.exe', 'nestlink-viewer.exe', 'nestlink-daemon.exe')) {
            $binary = Get-Item -LiteralPath (Join-Path $bin $name)
            if ($binary.PSIsContainer -or $binary.Length -eq 0) {
                throw "The Windows build is missing $name."
            }
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $binary.FullName, $name, $compression) | Out-Null
        }
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $root 'LICENSE'), 'LICENSE', $compression) | Out-Null
        Get-ChildItem -LiteralPath (Join-Path $root 'packaging/notices') -File -Recurse | ForEach-Object {
            $entry = [IO.Path]::GetRelativePath((Join-Path $root 'packaging'), $_.FullName).Replace('\', '/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $_.FullName, $entry, $compression) | Out-Null
        }
        $launcher = $archive.CreateEntry('Open NestLink.cmd').Open()
        try {
            $command = @(
                '@echo off'
                'start "" /d "%~dp0" "%~dp0nestlink-shell.exe" --state-dir "%LOCALAPPDATA%\NestLink-WebView2-Preview"'
                ''
            ) -join [Environment]::NewLine
            $bytes = [Text.Encoding]::ASCII.GetBytes($command)
            $launcher.Write($bytes, 0, $bytes.Length)
        } finally {
            $launcher.Dispose()
        }
    } finally {
        $archive.Dispose()
    }
    [IO.File]::Move($temporary, $output, $true)
} finally {
    if ([IO.File]::Exists($temporary)) {
        [IO.File]::Delete($temporary)
    }
}
