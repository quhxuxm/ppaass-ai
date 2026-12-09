$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Version = (Select-String -Path (Join-Path $Root "desktop-agent-ui\Cargo.toml") -Pattern '^version = "(.*)"$').Matches[0].Groups[1].Value
$OutDir = Join-Path $Root "dist\windows"
$Stage = Join-Path $OutDir "stage"

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path (Join-Path $Stage "resources\config") | Out-Null

cargo build --release --locked -p desktop-agent-ui --manifest-path (Join-Path $Root "Cargo.toml")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Copy-Item (Join-Path $Root "target\release\desktop-agent-ui.exe") (Join-Path $Stage "desktop-agent-ui.exe")
Copy-Item (Join-Path $Root "config\agent.toml") (Join-Path $Stage "resources\config\agent.toml")
Copy-Item (Join-Path $Root "desktop-agent-ui\icons\icon.ico") (Join-Path $Stage "icon.ico")

$Makensis = (Get-Command makensis -ErrorAction SilentlyContinue).Source
if (-not $Makensis) {
    $Makensis = "C:\Program Files (x86)\NSIS\makensis.exe"
}
if (-not (Test-Path $Makensis)) {
    throw "makensis not found. Install NSIS first."
}

Push-Location (Join-Path $Root "desktop-agent-ui\windows")
& $Makensis "/DPRODUCT_VERSION=$Version" "installer.nsi"
$ExitCode = $LASTEXITCODE
Pop-Location
if ($ExitCode -ne 0) { exit $ExitCode }

Get-ChildItem (Join-Path $OutDir "*.exe")
