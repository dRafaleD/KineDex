[CmdletBinding()]
param(
    [string] $ReleaseDir = 'target/release',
    [string] $OutputDirectory = 'target/dist',
    [switch] $SkipBuild
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
if (-not $SkipBuild) {
    Push-Location -LiteralPath $root
    try {
        cargo build --release --workspace --locked
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --workspace --locked failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}
$relDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path $root $ReleaseDir))
$distDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path $root $OutputDirectory))

function Assert-Win64Pe([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Expected executable not found: $Path"
    }
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) {
            throw "Expected a Windows PE executable: $Path"
        }
        $stream.Position = 0x3c
        $offset = $reader.ReadInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 6)) {
            throw "Invalid Windows PE header: $Path"
        }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "Expected a Windows x64 executable: $Path"
        }
    } finally {
        $stream.Dispose()
    }
}

$guiExe = Join-Path $relDir 'kinedex-gui.exe'
$cliExe = Join-Path $relDir 'kinedex.exe'
$agentExe = Join-Path $relDir 'kinedex-agent.exe'

Assert-Win64Pe $guiExe
Assert-Win64Pe $cliExe
Assert-Win64Pe $agentExe

Push-Location -LiteralPath $root
try {
    $metadata = cargo metadata --offline --no-deps --format-version 1 | ConvertFrom-Json
    $pkg = $metadata.packages | Where-Object { $_.name -eq 'kinedex-gui' } | Select-Object -First 1
    $version = $pkg.version
} finally {
    Pop-Location
}

$cliVersionOutput = (& $cliExe --version) -join ' '
if ($cliVersionOutput -notmatch [regex]::Escape($version)) {
    throw "Release binary version mismatch: expected '$version', got '$cliVersionOutput'"
}

$packageName = "KineDex-$version-windows-x64"
$bundleDir = Join-Path $distDir $packageName
if (Test-Path -LiteralPath $bundleDir) {
    $resolvedBundle = [IO.Path]::GetFullPath($bundleDir).TrimEnd('\') + '\'
    $lockingProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
        try {
            $_.Path -and [IO.Path]::GetFullPath($_.Path).StartsWith($resolvedBundle, [StringComparison]::OrdinalIgnoreCase)
        } catch {
            $false
        }
    }
    if ($lockingProcs) {
        $details = ($lockingProcs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ', '
        throw "Cannot overwrite '$bundleDir' because binaries inside it are still running: $details. Close them and re-run package-windows.ps1."
    }
    Remove-Item -LiteralPath $bundleDir -Recurse -Force
}
[IO.Directory]::CreateDirectory($bundleDir) | Out-Null

$files = [ordered]@{
    'kinedex-gui.exe'                  = $guiExe
    'kinedex.exe'                      = $cliExe
    'guest/kinedex-agent.exe'          = $agentExe
    'rules/default_rules.json'         = Join-Path $root 'rules/default_rules.json'
    'scripts/setup-hyperv-sandbox.ps1' = Join-Path $root 'scripts/setup-hyperv-sandbox.ps1'
    'Start-KineDex.cmd'                = Join-Path $root 'packaging/windows/Start-KineDex.cmd'
    'README.md'                        = Join-Path $root 'README.md'
    'README.tr.md'                     = Join-Path $root 'README.tr.md'
    'SECURITY.md'                      = Join-Path $root 'SECURITY.md'
    'LICENSE'                          = Join-Path $root 'LICENSE'
    'docs/ARCHITECTURE.md'             = Join-Path $root 'docs/ARCHITECTURE.md'
    'docs/VM_SETUP.md'                 = Join-Path $root 'docs/VM_SETUP.md'
}

$hashes = foreach ($rel in ($files.Keys | Sort-Object -CaseSensitive)) {
    $dst = Join-Path $bundleDir $rel
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst)) | Out-Null
    Copy-Item -LiteralPath $files[$rel] -Destination $dst -Force
    "$((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant())  $rel"
}
[IO.File]::WriteAllLines((Join-Path $bundleDir 'PACKAGE-SHA256SUMS.txt'), [string[]]$hashes)

$zipPath = Join-Path $distDir "$packageName.zip"
if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
[IO.Compression.ZipFile]::CreateFromDirectory($bundleDir, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $false)
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllLines((Join-Path $distDir 'SHA256SUMS.txt'), [string[]]@("$zipHash  $packageName.zip"))

Write-Output "Portable folder : $bundleDir"
Write-Output "Portable archive: $zipPath"
