param(
    [Parameter(Mandatory)] [string]$RuntimeDirectory,
    [Parameter(Mandatory)] [string]$SiteDirectory,
    [Parameter(Mandatory)] [string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$scratch = $env:RUNNER_TEMP
$dir = Join-Path $scratch 'minirtc-product-browser'
New-Item -ItemType Directory -Path $dir | Out-Null
$origin = Get-Content -Raw -LiteralPath (Join-Path $RuntimeDirectory 'origin.json') | ConvertFrom-Json -AsHashtable
$checkout = git rev-parse HEAD
if ($LASTEXITCODE -or $origin.source_revision -cne $checkout -or $origin.runner_environment -ne 'github-hosted') { throw 'MiniRTC runtime checkout differs' }
$dlls = @(Get-ChildItem -LiteralPath "$RuntimeDirectory/install/bin" -Filter '*.dll' -File)
$expected = @($origin.files.Keys | Where-Object { $_ -match '^install/bin/[^/]+[.]dll$' })
if (!($dlls.Name -contains 'nestlink_minirtc.dll') -or $dlls.Count -ne $expected.Count) { throw 'MiniRTC runtime inventory differs' }
foreach ($dll in $dlls) {
    $metadata = $origin.files["install/bin/" + $dll.Name]
    if (!$metadata -or $metadata.sha256 -ne (Get-FileHash $dll.FullName -Algorithm SHA256).Hash) { throw 'MiniRTC runtime bytes differ' }
}
$deps = Join-Path $env:CARGO_TARGET_DIR "$env:RUST_TARGET/release/deps"
New-Item -ItemType Directory -Force -Path $deps | Out-Null
$dlls | Copy-Item -Destination $deps
cargo test --release --locked --target $env:RUST_TARGET -p nestlink-sdk --test native_session -- --ignored --exact packaged_minirtc_native_endpoints_prove_and_exchange_authorized_frames --nocapture
$nativeExit = $LASTEXITCODE
$release = Join-Path $env:CARGO_TARGET_DIR "$env:RUST_TARGET/release"
cargo build --release --locked --target $env:RUST_TARGET --manifest-path scripts/fixtures/browser-native-host/Cargo.toml
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Get-ChildItem -LiteralPath "$RuntimeDirectory/install/bin" -Filter '*.dll' -File | Copy-Item -Destination $release
$archive = Join-Path $dir 'caddy.zip'
curl.exe --fail --silent --show-error --location --retry 3 --output $archive https://github.com/caddyserver/caddy/releases/download/v2.11.7/caddy_2.11.7_windows_amd64.zip
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne '0a1edc0b799512051c57071ce0e798d3f2cf67dc98171366f1d2b326072e3b06') { throw 'TLS proxy archive checksum differs' }
Expand-Archive -LiteralPath $archive -DestinationPath $dir
python -m pip install pywin32==311
if ($LASTEXITCODE) { exit $LASTEXITCODE }
npm install --prefix $dir --ignore-scripts --no-audit --no-fund --package-lock=false puppeteer-core@25.14.0
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$chrome = Join-Path $env:ProgramFiles 'Google/Chrome/Application/chrome.exe'
python scripts/refactor-browser-native-run.py --files-only --require-minirtc-host-offer --site $SiteDirectory --fixture "$release/nestlink-browser-native-host-fixture.exe" --caddy "$dir/caddy.exe" --browser-executable $chrome --tools "$dir/node_modules/puppeteer-core" --output $EvidenceDirectory
$browserExit = $LASTEXITCODE
if (Test-Path -LiteralPath $EvidenceDirectory -PathType Container) {
    @{
        passed = ($nativeExit -eq 0)
        exit_code = $nativeExit
        source_revision = $checkout
        minirtc_dll_sha256 = $origin.files['install/bin/nestlink_minirtc.dll'].sha256
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'native-sdk-result.json')
}
if ($nativeExit) { exit $nativeExit }
exit $browserExit
