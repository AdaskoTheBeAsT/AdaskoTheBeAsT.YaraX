# ELF & ABI Verification Reference for `libyara_x_capi.so`

## Baseline Verified Output (`yara-x` `v1.25.0`)

### 1. Debian / Ubuntu / Chiseled / Azure Linux (`linux-x64`, glibc)

Built in `rust:bookworm` (`x86_64-unknown-linux-gnu`, `--profile release-lto`, stripped):

- **File size:** ~22.3 MB (`22,286,768` bytes for `v1.25.0`)
- **`DT_SONAME`:** `libyara_x_capi.so`
- **`DT_NEEDED`:**
  - `libgcc_s.so.1`
  - `libm.so.6`
  - `libc.so.6`
  - `ld-linux-x86-64.so.2`
- **Maximum `GLIBC_*` version:** `GLIBC_2.34`
  - Compatible with Debian 12 (glibc 2.36), Debian 13 (glibc 2.41), Ubuntu 22.04 (glibc 2.35), Ubuntu 24.04 (glibc 2.39), Ubuntu 26.04 / Resolute Chiseled (glibc 2.41+), and Azure Linux 3.0 / 4.0.
- **Exported `yrx_*` symbols (`nm -D --defined-only`):** `55`

Manual re-verification command against an existing binary:

```bash
docker run --rm -v "$(pwd)/lib/linux-x64:/lib-in:ro" rust:bookworm sh -ec '
  SO=/lib-in/libyara_x_capi.so
  file "$SO"
  ldd "$SO"
  readelf -d "$SO" | grep -E "NEEDED|SONAME"
  readelf --version-info "$SO" | grep -oE "GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?" | sort -uV
  echo "yrx_* exports: $(nm -D --defined-only "$SO" | grep -c " yrx_")"
'
```

### 2. Alpine Linux (`linux-musl-x64`, musl)

Built in `rust:alpine` (`x86_64-unknown-linux-musl`, `--profile release-lto`, `-C target-feature=-crt-static`, stripped):

- **File size:** ~22.2 MB (`22,195,816` bytes for `v1.25.0`)
- **`DT_SONAME`:** `libyara_x_capi.so`
- **`DT_NEEDED`:**
  - `libgcc_s.so.1` (preinstalled in `mcr.microsoft.com/dotnet/aspnet:*-alpine`)
  - `libc.musl-x86_64.so.1`
- **GLIBC dependencies:** None (zero `libc.so.6`, `libm.so.6`, or `ld-linux*` entries in `DT_NEEDED` or `Version needs`; note that on Alpine `aarch64`, musl-linked `libgcc_s.so.1` exports DWARF unwind symbols tagged `GLIBC_2.0`, so verify `DT_NEEDED` and `Version needs` `File:` entries rather than grepping all of `readelf --version-info` for `GLIBC_`)
- **Exported `yrx_*` symbols (`nm -D --defined-only`):** `55`

Manual re-verification command against an existing binary:

```bash
docker run --rm -v "$(pwd)/lib/linux-musl-x64:/lib-in:ro" mcr.microsoft.com/dotnet/aspnet:11.0-alpine sh -ec '
  SO=/lib-in/libyara_x_capi.so
  ldd "$SO"
'
```

Running `ldd` inside the exact target `dotnet/aspnet:*-alpine` image confirms `libgcc_s.so.1` and `libc.musl-x86_64.so.1` resolve with zero missing dependencies.

## Extending to ARM64 (`linux-arm64` / `linux-musl-arm64`)

If ARM64 support is added later, adjust these values per RID:

| RID | Docker Platform | Rust Target | Expected `DT_NEEDED` Loader / Libc |
| --- | --- | --- | --- |
| `linux-arm64` | `--platform linux/arm64` on `rust:bookworm` | `aarch64-unknown-linux-gnu` | `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`, `ld-linux-aarch64.so.1` |
| `linux-musl-arm64` | `--platform linux/arm64` on `rust:alpine` | `aarch64-unknown-linux-musl` | `libc.musl-aarch64.so.1`, `libgcc_s.so.1` |
