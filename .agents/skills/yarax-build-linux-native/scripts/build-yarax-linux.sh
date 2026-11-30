#!/usr/bin/env bash
set -euo pipefail

VERSION="v1.25.0"
OUTPUT_ROOT="$(pwd)/lib"
YARAX_REPO=""
RIDS="linux-x64,linux-musl-x64"
DEBIAN_IMAGE="rust:bookworm"
ALPINE_IMAGE="rust:alpine"
MAX_GLIBC="2.34"

usage() {
    cat <<'EOF'
Usage: build-yarax-linux.sh [options]

Options:
  --version <tag>          yara-x Git tag/ref to build (default: v1.25.0)
  --output-root <dir>      Output root directory for <rid>/libyara_x_capi.so (default: ./lib)
  --yara-x-repo <dir>      Optional local VirusTotal/yara-x Git repository (uses git archive)
  --rids <csv>             Comma-separated RIDs: linux-x64,linux-musl-x64 (default: both)
  --debian-image <image>   Debian glibc builder image (default: rust:bookworm)
  --alpine-image <image>   Alpine musl builder image (default: rust:alpine)
  --max-glibc <ver>        Maximum allowed GLIBC symbol version (default: 2.34)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --output-root) OUTPUT_ROOT="$2"; shift 2 ;;
        --yara-x-repo) YARAX_REPO="$2"; shift 2 ;;
        --rids) RIDS="$2"; shift 2 ;;
        --debian-image) DEBIAN_IMAGE="$2"; shift 2 ;;
        --alpine-image) ALPINE_IMAGE="$2"; shift 2 ;;
        --max-glibc) MAX_GLIBC="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

DOCKER_OS="$(docker info --format '{{.OSType}}')"
if [[ "$DOCKER_OS" != "linux" ]]; then
    echo "ERROR: Docker must be running in Linux container mode (detected: '$DOCKER_OS')." >&2
    exit 1
fi

mkdir -p "$OUTPUT_ROOT"
OUTPUT_ROOT="$(cd "$OUTPUT_ROOT" && pwd)"

TEMP_ARCHIVE=""
cleanup() {
    if [[ -n "$TEMP_ARCHIVE" && -f "$TEMP_ARCHIVE" ]]; then
        rm -f "$TEMP_ARCHIVE"
    fi
}
trap cleanup EXIT

if [[ -n "$YARAX_REPO" ]]; then
    YARAX_REPO="$(cd "$YARAX_REPO" && pwd)"
    TEMP_ARCHIVE="$(mktemp "/tmp/yara-x-${VERSION}-XXXXXX.tar")"
    echo "==> Exporting yara-x '$VERSION' archive from $YARAX_REPO..."
    git -C "$YARAX_REPO" archive --format=tar -o "$TEMP_ARCHIVE" "$VERSION"
fi

IFS=',' read -r -a RID_LIST <<< "$RIDS"

for RID in "${RID_LIST[@]}"; do
    OUT_DIR="${OUTPUT_ROOT}/${RID}"
    mkdir -p "$OUT_DIR"

    DOCKER_ARGS=(run --rm -v "${OUT_DIR}:/out")
    if [[ -n "$TEMP_ARCHIVE" ]]; then
        DOCKER_ARGS+=(-v "${TEMP_ARCHIVE}:/src/yara-x.tar:ro")
        SOURCE_PREP="mkdir -p /work && tar -xf /src/yara-x.tar -C /work"
    else
        SOURCE_PREP="git clone --depth 1 --branch '${VERSION}' https://github.com/VirusTotal/yara-x.git /work"
    fi

    if [[ "$RID" == "linux-x64" ]]; then
        IMAGE="$DEBIAN_IMAGE"
        BUILD_SCRIPT=$(cat <<EOF
set -eux
${SOURCE_PREP}
cd /work
RUSTFLAGS="-C link-arg=-Wl,-soname,libyara_x_capi.so" cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-gnu
SO=/work/target/x86_64-unknown-linux-gnu/release-lto/libyara_x_capi.so
strip --strip-unneeded "\$SO"

echo "=== ELF Verification (linux-x64) ==="
ldd "\$SO"
if ldd "\$SO" | grep -q 'not found'; then
    echo "ERROR: Unresolved shared library dependency in \$SO" >&2
    exit 1
fi
readelf -d "\$SO" | grep -E 'NEEDED|SONAME'
readelf -d "\$SO" | grep -q 'SONAME.*\[libyara_x_capi\.so\]'
readelf -d "\$SO" | grep -q 'NEEDED.*\[libc\.so\.6\]'
if readelf -d "\$SO" | grep -qi 'musl'; then
    echo "ERROR: Unexpected musl dependency in glibc build" >&2
    exit 1
fi

MAX_VER=\$(readelf --version-info "\$SO" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -V | tail -n 1)
echo "Max GLIBC symbol version: \$MAX_VER (ceiling: ${MAX_GLIBC})"
HIGHEST=\$(printf '%s\n%s\n' "${MAX_GLIBC}" "\$MAX_VER" | sort -V | tail -n 1)
if [ "\$HIGHEST" != "${MAX_GLIBC}" ]; then
    echo "ERROR: GLIBC symbol version \$MAX_VER exceeds ceiling ${MAX_GLIBC}" >&2
    exit 1
fi

YRX_COUNT=\$(nm -D --defined-only "\$SO" | grep -c ' yrx_')
echo "Exported yrx_* symbols: \$YRX_COUNT"
if [ "\$YRX_COUNT" -le 0 ]; then
    echo "ERROR: No exported yrx_* symbols found" >&2
    exit 1
fi

cp "\$SO" /out/libyara_x_capi.so
EOF
)
    elif [[ "$RID" == "linux-musl-x64" ]]; then
        IMAGE="$ALPINE_IMAGE"
        APK_PACKAGES="gcc musl-dev binutils"
        if [[ -z "$TEMP_ARCHIVE" ]]; then
            APK_PACKAGES="git ${APK_PACKAGES}"
        fi
        BUILD_SCRIPT=$(cat <<EOF
set -eux
apk add --no-cache ${APK_PACKAGES}
${SOURCE_PREP}
cd /work
rm -f /work/.cargo/config.toml
RUSTFLAGS="-C target-feature=-crt-static -C link-arg=-Wl,-soname,libyara_x_capi.so" cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-musl
SO=/work/target/x86_64-unknown-linux-musl/release-lto/libyara_x_capi.so
strip --strip-unneeded "\$SO"

echo "=== ELF Verification (linux-musl-x64) ==="
ldd "\$SO"
if ldd "\$SO" | grep -q 'not found'; then
    echo "ERROR: Unresolved shared library dependency in \$SO" >&2
    exit 1
fi
readelf -d "\$SO" | grep -E 'NEEDED|SONAME'
readelf -d "\$SO" | grep -q 'SONAME.*\[libyara_x_capi\.so\]'
readelf -d "\$SO" | grep -q 'NEEDED.*\[libc\.musl-x86_64\.so\.1\]'
if readelf -d "\$SO" | grep -q 'NEEDED.*\[libc\.so\.6\]'; then
    echo "ERROR: Unexpected glibc dependency (libc.so.6) in Alpine musl build" >&2
    exit 1
fi

YRX_COUNT=\$(nm -D --defined-only "\$SO" | grep -c ' yrx_')
echo "Exported yrx_* symbols: \$YRX_COUNT"
if [ "\$YRX_COUNT" -le 0 ]; then
    echo "ERROR: No exported yrx_* symbols found" >&2
    exit 1
fi

cp "\$SO" /out/libyara_x_capi.so
EOF
)
    else
        echo "ERROR: Unsupported RuntimeIdentifier '$RID'." >&2
        exit 2
    fi

    echo "==> Building ${RID} (libyara_x_capi.so ${VERSION}) using ${IMAGE}..."
    docker "${DOCKER_ARGS[@]}" "$IMAGE" sh -c "$BUILD_SCRIPT"
    ls -lh "${OUT_DIR}/libyara_x_capi.so"
done
