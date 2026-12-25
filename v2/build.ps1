# Compila o oni v2 no Windows (alvo stable-x86_64-pc-windows-gnu).
# Uso: .\v2\build.ps1 [-Release]
param([switch]$Release)

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$binutils = Join-Path $env:USERPROFILE ".local\oni-mingw-binutils\mingw64\bin"
$selfContained = Join-Path $env:USERPROFILE ".rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
$sqliteLib = Join-Path $env:USERPROFILE ".local\oni-sqlite\lib"
$sqliteBin = Join-Path $env:USERPROFILE ".local\oni-sqlite\bin"

$paths = @($cargoBin, $binutils, $selfContained) | Where-Object { Test-Path $_ }
$env:Path = ($paths -join ";") + ";" + $env:Path

if (-not (Test-Path (Join-Path $binutils "as.exe"))) {
    Write-Warning "as.exe nao encontrado em $binutils; o link pode falhar (dlltool precisa do assembler no PATH)."
}

# O Arti (via tor-dirmgr) liga contra sqlite3; este host nao tem compilador C,
# entao usamos a sqlite3.dll oficial e o import library gerado com dlltool.
if (-not (Test-Path (Join-Path $sqliteLib "libsqlite3.a"))) {
    Write-Error "libsqlite3.a nao encontrado em $sqliteLib (rode o setup do oni-sqlite)."
    exit 1
}
$prevRustFlags = $env:RUSTFLAGS
$nativeFlag = "-L native=$sqliteLib"
$env:RUSTFLAGS = if ($prevRustFlags) { "$prevRustFlags $nativeFlag" } else { $nativeFlag }

$manifest = Join-Path $PSScriptRoot "Cargo.toml"
$buildArgs = @("build", "--manifest-path", $manifest)
if ($Release) { $buildArgs += "--release" }

& cargo @buildArgs
$code = $LASTEXITCODE
$env:RUSTFLAGS = $prevRustFlags
if ($code -ne 0) { exit $code }

$profile = if ($Release) { "release" } else { "debug" }
$outDir = Join-Path $PSScriptRoot "target\$profile"
$exe = Join-Path $outDir "oni-v2.exe"
Copy-Item (Join-Path $sqliteBin "sqlite3.dll") (Join-Path $outDir "sqlite3.dll") -Force
Write-Host "built: $exe"
