[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version = 'v1.25.0',

    [Parameter(Mandatory = $false)]
    [string]$YaraXRepositoryPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet('linux-x64', 'linux-musl-x64')]
    [string[]]$RuntimeIdentifiers = @('linux-x64', 'linux-musl-x64'),

    [Parameter(Mandatory = $false)]
    [string]$DebianBuilderImage = 'rust:bookworm',

    [Parameter(Mandatory = $false)]
    [string]$AlpineBuilderImage = 'rust:alpine'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')
$tempArchive = $null

try {
    if (-not [string]::IsNullOrWhiteSpace($YaraXRepositoryPath)) {
        $resolvedSourceRepo = Resolve-Path -LiteralPath $YaraXRepositoryPath
        $tempArchive = Join-Path ([System.IO.Path]::GetTempPath()) "yara-x-$Version-$([Guid]::NewGuid().ToString('N')).tar"

        Write-Host "==> Exporting yara-x $Version archive from $resolvedSourceRepo..." -ForegroundColor Cyan
        git -C $resolvedSourceRepo archive --format=tar -o $tempArchive $Version
        if ($LASTEXITCODE -ne 0) {
            throw "git archive failed for ref '$Version' with exit code $LASTEXITCODE."
        }
    }

    foreach ($rid in $RuntimeIdentifiers) {
        $outputDir = Join-Path $repoRoot (Join-Path 'lib' $rid)
        New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

        $dockerArgs = @('run', '--rm', '-v', "${outputDir}:/out")
        if ($null -ne $tempArchive) {
            $dockerArgs += @('-v', "${tempArchive}:/src/yara-x.tar:ro")
            $sourcePrepScript = @'
mkdir -p /work
tar -xf /src/yara-x.tar -C /work
'@
        }
        else {
            $sourcePrepScript = @"
git clone --depth 1 --branch '$Version' https://github.com/VirusTotal/yara-x.git /work
"@
        }

        if ($rid -eq 'linux-x64') {
            $image = $DebianBuilderImage
            $buildScript = @"
set -eux
$sourcePrepScript
cd /work
RUSTFLAGS="-C link-arg=-Wl,-soname,libyara_x_capi.so" cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-gnu
SO=/work/target/x86_64-unknown-linux-gnu/release-lto/libyara_x_capi.so
strip --strip-unneeded "`$SO"
ldd "`$SO"
readelf -d "`$SO" | grep -E 'NEEDED|SONAME'
echo "Exported yrx_* symbols: `$(nm -D --defined-only "`$SO" | grep -c ' yrx_')"
cp "`$SO" /out/libyara_x_capi.so
"@
        }
        elseif ($rid -eq 'linux-musl-x64') {
            $image = $AlpineBuilderImage
            $apkPackages = if ($null -ne $tempArchive) { 'gcc musl-dev binutils' } else { 'git gcc musl-dev binutils' }
            $buildScript = @"
set -eux
apk add --no-cache $apkPackages
$sourcePrepScript
cd /work
rm -f /work/.cargo/config.toml
RUSTFLAGS="-C target-feature=-crt-static -C link-arg=-Wl,-soname,libyara_x_capi.so" cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-musl
SO=/work/target/x86_64-unknown-linux-musl/release-lto/libyara_x_capi.so
strip --strip-unneeded "`$SO"
ldd "`$SO"
readelf -d "`$SO" | grep -E 'NEEDED|SONAME'
echo "Exported yrx_* symbols: `$(nm -D --defined-only "`$SO" | grep -c ' yrx_')"
cp "`$SO" /out/libyara_x_capi.so
"@
        }
        else {
            throw "Unsupported RuntimeIdentifier '$rid'."
        }

        # Normalize to LF for POSIX sh inside the Linux container.
        $buildScriptLf = $buildScript -replace "`r`n", "`n"

        Write-Host "==> Building $rid (libyara_x_capi.so $Version) using $image..." -ForegroundColor Cyan
        & docker @dockerArgs $image sh -c $buildScriptLf
        if ($LASTEXITCODE -ne 0) {
            throw "Docker build for $rid failed with exit code $LASTEXITCODE."
        }

        $builtFile = Get-Item -LiteralPath (Join-Path $outputDir 'libyara_x_capi.so')
        Write-Host "==> Built $($builtFile.FullName) ($($builtFile.Length) bytes)" -ForegroundColor Green
    }
}
finally {
    if ($null -ne $tempArchive -and (Test-Path -LiteralPath $tempArchive)) {
        Remove-Item -LiteralPath $tempArchive -Force
    }
}
