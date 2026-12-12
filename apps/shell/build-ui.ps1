param(
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'release'
)
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = Join-Path $PSScriptRoot 'ui/dist'
$buildOptions = @('--locked', '--manifest-path', $manifest, '--package',
    'nestlink-shell-ui', '--target', 'wasm32-unknown-unknown')
if ($Profile -eq 'release') {
    $buildOptions += '--release'
}

$metadata = cargo metadata --locked --manifest-path $manifest --no-deps --format-version 1
if ($LASTEXITCODE -ne 0) { throw 'Could not read the shell workspace.' }
$target = ($metadata | ConvertFrom-Json).target_directory
cargo build @buildOptions
if ($LASTEXITCODE -ne 0) { throw 'The shell UI build failed.' }

New-Item -ItemType Directory -Path $output -Force | Out-Null
$wasm = Join-Path $target "wasm32-unknown-unknown/$Profile/nestlink_shell_ui.wasm"
wasm-bindgen --target web --out-dir $output $wasm
if ($LASTEXITCODE -ne 0) { throw 'wasm-bindgen could not bundle the shell UI.' }

$assets = @{
    'ui/index.html' = 'index.html'
    'ui/main.js' = 'main.js'
    'ui/shell.css' = 'shell.css'
    'ui/desktop.css' = 'desktop.css'
    'ui/connection.svg' = 'connection.svg'
    'brand/icon.svg' = 'icon.svg'
    'apps/web/static/nestlink-tokens.css' = 'nestlink-tokens.css'
    'apps/web/static/nestlink.css' = 'nestlink.css'
    'apps/web/static/console.css' = 'console.css'
    'apps/web/static/tunnels.css' = 'tunnels.css'
    'crates/web-ui/static/sign-in.css' = 'sign-in.css'
    'crates/web-ui/static/devices.css' = 'devices.css'
    'crates/web-ui/static/administration.css' = 'administration.css'
    'crates/web-ui/static/command-menu.css' = 'command-menu.css'
    'crates/web-ui/static/settings.css' = 'settings.css'
    'crates/web-ui/static/workspace.css' = 'workspace.css'
    'crates/web-ui/static/host-notice.css' = 'host-notice.css'
}
foreach ($hostView in @('host-request.html', 'host-session.html')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ui/host.html') -Destination (Join-Path $output $hostView) -Force
}
foreach ($asset in $assets.Keys) {
    $base = if ($asset.StartsWith('ui/')) { $PSScriptRoot } else { $workspace }
    Copy-Item -LiteralPath (Join-Path $base $asset) -Destination (Join-Path $output $assets[$asset])
}
