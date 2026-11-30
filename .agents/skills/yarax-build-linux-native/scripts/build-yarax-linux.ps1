[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version = 'v1.25.0',

    [Parameter(Mandatory = $false)]
    [string]$OutputRoot = (Join-Path (Get-Location).Path 'lib'),

    [Parameter(Mandatory = $false)]
    [string]$YaraXRepositoryPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet('linux-x64', 'linux-musl-x64')]
    [string[]]$RuntimeIdentifiers = @('linux-x64', 'linux-musl-x64'),

    [Parameter(Mandatory = $false)]
    [string]$DebianBuilderImage = 'rust:bookworm',

    [Parameter(Mandatory = $false)]
    [string]$AlpineBuilderImage = 'rust:alpine',

    [Parameter(Mandatory = $false)]
    [string]$MaxGlibcVersion = '2.34'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$resolvedOutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$tempArchive = $null

try {
    $dockerOsType = (& docker info --format '{{.OSType}}' 2>$null)
    if ($LASTEXITCODE -ne 0 -or $dockerOsType.Trim() -ne 'linux') {
        throw "Docker must be running in Linux container mode (detected OSType: '$dockerOsType')."
    }

    if (-not [string]::IsNullOrWhiteSpace($YaraXRepositoryPath)) {
        $resolvedSourceRepo = (Resolve-Path -LiteralPath $YaraXRepositoryPath).Path
        $tempArchive = Join-Path ([System.IO.Path]::GetTempPath()) "yara-x-$Version-$([Guid]::NewGuid().ToString('N')).tar"

        Write-Host "==> Exporting yara-x '$Version' archive from $resolvedSourceRepo..." -ForegroundColor Cyan
        & git -C $resolvedSourceRepo archive --format=tar -o $tempArchive $Version
        if ($LASTEXITCODE -ne 0) {
            throw "git archive failed for ref '$Version' with exit code $LASTEXITCODE."
        }
    }

    foreach ($rid in $RuntimeIdentifiers) {
        $outputDir = Join-Path $resolvedOutputRoot $rid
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

echo "=== ELF Verification (linux-x64) ==="
ldd "`$SO"
if ldd "`$SO" | grep -q 'not found'; then
    echo "ERROR: Unresolved shared library dependency in `$SO" >&2
    exit 1
fi
readelf -d "`$SO" | grep -E 'NEEDED|SONAME'
readelf -d "`$SO" | grep -q 'SONAME.*\[libyara_x_capi\.so\]'
readelf -d "`$SO" | grep -q 'NEEDED.*\[libc\.so\.6\]'
if readelf -d "`$SO" | grep -qi 'musl'; then
    echo "ERROR: Unexpected musl dependency in glibc build" >&2
    exit 1
fi

MAX_GLIBC=`$(readelf --version-info "`$SO" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -V | tail -n 1)
echo "Max GLIBC symbol version: `$MAX_GLIBC (ceiling: $MaxGlibcVersion)"
HIGHEST=`$(printf '%s\n%s\n' "$MaxGlibcVersion" "`$MAX_GLIBC" | sort -V | tail -n 1)
if [ "`$HIGHEST" != "$MaxGlibcVersion" ]; then
    echo "ERROR: GLIBC symbol version `$MAX_GLIBC exceeds ceiling $MaxGlibcVersion" >&2
    exit 1
fi

YRX_COUNT=`$(nm -D --defined-only "`$SO" | grep -c ' yrx_')
echo "Exported yrx_* symbols: `$YRX_COUNT"
if [ "`$YRX_COUNT" -le 0 ]; then
    echo "ERROR: No exported yrx_* symbols found" >&2
    exit 1
fi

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

echo "=== ELF Verification (linux-musl-x64) ==="
ldd "`$SO"
if ldd "`$SO" | grep -q 'not found'; then
    echo "ERROR: Unresolved shared library dependency in `$SO" >&2
    exit 1
fi
readelf -d "`$SO" | grep -E 'NEEDED|SONAME'
readelf -d "`$SO" | grep -q 'SONAME.*\[libyara_x_capi\.so\]'
readelf -d "`$SO" | grep -q 'NEEDED.*\[libc\.musl-x86_64\.so\.1\]'
if readelf -d "`$SO" | grep -q 'NEEDED.*\[libc\.so\.6\]'; then
    echo "ERROR: Unexpected glibc dependency (libc.so.6) in Alpine musl build" >&2
    exit 1
fi

YRX_COUNT=`$(nm -D --defined-only "`$SO" | grep -c ' yrx_')
echo "Exported yrx_* symbols: `$YRX_COUNT"
if [ "`$YRX_COUNT" -le 0 ]; then
    echo "ERROR: No exported yrx_* symbols found" >&2
    exit 1
fi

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
