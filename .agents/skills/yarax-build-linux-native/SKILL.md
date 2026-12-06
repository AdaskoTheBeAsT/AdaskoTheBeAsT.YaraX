---
name: yarax-build-linux-native
description: Compile and ELF-verify Linux libyara_x_capi.so shared libraries from VirusTotal yara-x for Debian/Ubuntu/Chiseled (linux-x64, glibc) and Alpine (linux-musl-x64, musl) inside Docker. Use when building, upgrading, or troubleshooting Linux YARA-X native C API binaries. Do not use for .NET csproj/NuGet wiring (use yarax-package-dotnet-linux) or ASP.NET Core runtime Dockerfiles (use yarax-docker-linux-dotnet).
allowed-tools:
  - Read
  - Create
  - Edit
  - Glob
  - Grep
  - LS
  - Execute
license: MIT
compatibility: Requires Docker with Linux containers enabled. Compatible with Droid, Copilot, Codex, and Agent Skills tools.
version: 1.0.0
metadata:
  author: AdaskoTheBeAsT
  skillset: yarax-linux
---

# Build YARA-X Linux Native Libraries (`libyara_x_capi.so`)

Compile stripped, ABI-verified `libyara_x_capi.so` C API shared libraries from [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) for both Linux glibc (`linux-x64`) and Alpine musl (`linux-musl-x64`) inside isolated Rust Docker containers.

## Why Separate Builds Are Required

- Official `VirusTotal/yara-x` GitHub releases publish prebuilt Windows C API DLLs (`yara-x-capi-*-x86_64-pc-windows-msvc.zip`), not Linux `.so` binaries.
- Debian/Ubuntu/Chiseled/Azure Linux containers use **glibc** (`libc.so.6`), whereas Alpine containers use **musl** (`libc.musl-x86_64.so.1`). The two ABIs are not interchangeable.
- Building the glibc artifact on **Debian 12 Bookworm** (`rust:bookworm`) keeps symbol versions at `GLIBC <= 2.34`, making one binary portable across Debian 12/13, Ubuntu 22.04+/24.04+/26.04+, Ubuntu Chiseled, and Azure Linux.

## Supporting Files

- [scripts/build-yarax-linux.ps1](scripts/build-yarax-linux.ps1) — Reproducible PowerShell 7 build & ELF-verification script for Windows/cross-platform hosts.
- [scripts/build-yarax-linux.sh](scripts/build-yarax-linux.sh) — Reproducible POSIX/Bash build & ELF-verification script for Linux/macOS/CI hosts.
- [references/elf-verification.md](references/elf-verification.md) — Expected `readelf`, `ldd`, `nm`, GLIBC ceiling checks, and ARM64 adaptation notes.

## Prerequisites

1. Docker Desktop or Docker Engine running in **Linux container** mode (`docker info --format '{{.OSType}}'` returns `linux`).
2. Target `yara-x` Git tag (for example `v1.25.0`), plus either:
   - Outbound network access to clone `https://github.com/VirusTotal/yara-x.git` and fetch crates, or
   - A local `yara-x` clone containing the requested tag (exported via `git archive` so the local checkout stays clean).
3. Target output directory for bundled binaries (default: `<repo>/lib`, producing `lib/linux-x64/libyara_x_capi.so` and `lib/linux-musl-x64/libyara_x_capi.so`).

## Workflow

### Step 1: Confirm Target Version, RIDs, and Output Root

Confirm with the user or target repository:
- `Version` (e.g. `v1.25.0` — check `YaraXNativeLibrary.MajorVersion/MinorVersion/PatchVersion` if updating an existing .NET wrapper).
- `RuntimeIdentifiers`: `linux-x64` (Debian/Ubuntu/Chiseled/Azure Linux), `linux-musl-x64` (Alpine), or both.
- `OutputRoot`: directory where `<rid>/libyara_x_capi.so` should be written (typically `<target-repo>/lib`).
- Optional local `YaraXRepositoryPath` if a local `VirusTotal/yara-x` checkout already exists.

### Step 2: Run the Containerized Build

**On Windows (PowerShell 7):**

```powershell
# Clone release tag directly inside Docker
.\.agents\skills\yarax-build-linux-native\scripts\build-yarax-linux.ps1 `
    -Version v1.25.0 `
    -OutputRoot D:\path\to\repo\lib

# Or export cleanly from an existing local yara-x clone (no dirty tree risk)
.\.agents\skills\yarax-build-linux-native\scripts\build-yarax-linux.ps1 `
    -Version v1.25.0 `
    -YaraXRepositoryPath D:\GitHub\yara-x `
    -OutputRoot D:\path\to\repo\lib

# Build a single RID only
.\.agents\skills\yarax-build-linux-native\scripts\build-yarax-linux.ps1 `
    -Version v1.25.0 `
    -RuntimeIdentifiers linux-musl-x64 `
    -OutputRoot D:\path\to\repo\lib
```

**On Linux / macOS / CI (Bash):**

```bash
./.agents/skills/yarax-build-linux-native/scripts/build-yarax-linux.sh \
    --version v1.25.0 \
    --output-root ./lib

# With local clone and specific target
./.agents/skills/yarax-build-linux-native/scripts/build-yarax-linux.sh \
    --version v1.25.0 \
    --yara-x-repo /path/to/yara-x \
    --rids linux-x64,linux-musl-x64 \
    --output-root ./lib
```

### Step 3: Critical Build Flags (When Building Manually)

If running commands manually instead of the provided scripts, preserve every flag below:

1. **Debian / glibc (`linux-x64`) in `rust:bookworm`:**
   ```sh
   RUSTFLAGS="-C link-arg=-Wl,-soname,libyara_x_capi.so" \
     cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-gnu
   strip --strip-unneeded target/x86_64-unknown-linux-gnu/release-lto/libyara_x_capi.so
   ```

2. **Alpine / musl (`linux-musl-x64`) in `rust:alpine`:**
   ```sh
   apk add --no-cache gcc musl-dev binutils git
   rm -f .cargo/config.toml
   RUSTFLAGS="-C target-feature=-crt-static -C link-arg=-Wl,-soname,libyara_x_capi.so" \
     cargo build --locked -p yara-x-capi --profile release-lto --target x86_64-unknown-linux-musl
   strip --strip-unneeded target/x86_64-unknown-linux-musl/release-lto/libyara_x_capi.so
   ```

**Why each Alpine flag matters:**
- `rm -f .cargo/config.toml`: clears upstream workspace linker/CRT settings that conflict with dynamic `cdylib` linking on Alpine.
- `-C target-feature=-crt-static`: mandatory on `*-linux-musl` because Rust defaults to static CRT (`+crt-static`), which fails or produces broken relocations for a shared library (`cdylib`).
- `-C link-arg=-Wl,-soname,libyara_x_capi.so`: sets `DT_SONAME` so dynamic loaders and tooling identify the library consistently.

### Step 4: Verify ELF Metadata and Symbols

Both build scripts run these verification gates automatically inside the build container and fail on any violation. See [references/elf-verification.md](references/elf-verification.md) for full details and exact expected outputs:

| Check | `linux-x64` (glibc) | `linux-musl-x64` (musl) |
| --- | --- | --- |
| `DT_SONAME` | `libyara_x_capi.so` | `libyara_x_capi.so` |
| `DT_NEEDED` | `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` (no `musl`) | `libgcc_s.so.1`, `libc.musl-x86_64.so.1` (no `libc.so.6`) |
| `ldd` | Zero `not found` entries | Zero `not found` entries |
| Max `GLIBC_*` version | `<= 2.34` (guarantees Debian 12+, Ubuntu 22.04+, Chiseled, Azure Linux) | No glibc `DT_NEEDED` or `Version needs` (`File: libc.so.6`/`ld-linux*`); note Alpine `aarch64` `libgcc_s.so.1` tags unwind symbols `GLIBC_2.0` |
| Exported `yrx_*` symbols | `> 0` (`55` in `v1.25.0`) | `> 0` (`55` in `v1.25.0`) |
| Stripped binary size | ~22 MB (for `v1.25.0`) | ~22 MB (for `v1.25.0`) |

### Step 5: Sync C Header & Version Constants (On Upgrades)

When upgrading `yara-x` to a newer tag (for example `v1.25.0` -> `v1.26.0`):
1. Check `capi/include/yara_x.h` (or generated header from `cargo cbuild` / upstream release zip) for added or changed `yrx_*` signatures.
2. Update any managed version constants (such as `YaraXNativeLibrary.MajorVersion/MinorVersion/PatchVersion`) and P/Invoke bindings if signatures changed.
3. Proceed to `yarax-package-dotnet-linux` and `yarax-docker-linux-dotnet` to verify .NET interop tests and Docker runtime images.

## Troubleshooting

- **PowerShell `sh -c` syntax errors inside Linux container**: Always normalize CRLF to LF (`-replace "\`r\`n", "\`n"`) before passing multi-line shell scripts from Windows PowerShell into `docker run ... sh -c`.
- **Alpine build fails with `cannot produce cdylib ... crt-static` or relocation errors**: Ensure `-C target-feature=-crt-static` is in `RUSTFLAGS` and `.cargo/config.toml` was removed in the ephemeral container `/work` directory.
- **GLIBC version exceeds target distro (e.g. `GLIBC_2.38` on Debian 12)**: Do not switch `DebianBuilderImage` to `rust:latest` (Debian Trixie/newer glibc); keep `rust:bookworm` (Debian 12) or an older glibc builder.
- **Docker build slow on repeated runs**: Mount a named Cargo cache volume (`-v yarax-cargo-cache:/usr/local/cargo/registry`) if iterating frequently.

## Completion Criteria

Before finishing:
1. Both requested `<OutputRoot>/linux-x64/libyara_x_capi.so` and/or `<OutputRoot>/linux-musl-x64/libyara_x_capi.so` exist and are non-empty stripped ELF shared objects.
2. `SONAME`, `NEEDED`, `ldd`, GLIBC ceiling (for glibc), and `yrx_*` export count checks all passed and are reported with exact observed values.
3. No temporary `.tar` archives or leftover containers remain.
