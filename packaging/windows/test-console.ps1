# Only the manually dispatched, disposable hosted Windows jobs can lock a session.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Tests, [switch]$Transition)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:NESTLINK_RUNNER -ne 'github-hosted' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch') {
    throw 'Needs an explicitly dispatched disposable Windows CI host'
}
$probe = Join-Path $env:ProgramFiles 'NestLink-Console-Test'
if ((Test-Path -LiteralPath $probe) -or (Get-Service -Name NestLinkConsole -ErrorAction SilentlyContinue)) {
    throw 'Expected a clean console test VM'
}
New-Item -ItemType Directory -Path $probe | Out-Null
foreach ($name in @('console_tests.exe','datachannel.dll')) {
    Copy-Item -LiteralPath "$tests\$name" -Destination $probe
}
if ($Transition) {
    & "$probe\console_tests.exe" --hosted-transition
} else {
    & "$probe\console_tests.exe" --hosted-console
}
if (Get-Service -Name NestLinkConsole -ErrorAction SilentlyContinue) { throw 'Test service left behind' }
