# 0010: Multi-platform native build pipeline and upstream YARA-X versioning

- **Status:** Accepted (amends [ADR 0002](0002-process-pinned-native-interop-and-cross-platform-binaries.md))
- **Date:** 2026-12-05

## Context

[ADR 0002](0002-process-pinned-native-interop-and-cross-platform-binaries.md) established process-pinned native loading (`PinnedLibraryCache`) and local x64 binary builds (`lib/yara_x_capi.dll`, `lib/linux-x64/`, `lib/linux-musl-x64/`). With the split per-RID package architecture ([ADR 0009](0009-split-interop-core-and-per-rid-native-packages.md)), the repository must support all 8 desktop/server/container RIDs (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `osx-arm64`, `osx-x64`) without forcing maintainers to manually cross-compile on every OS or coupling native NuGet package versions to managed C# release versions.

## Decision

1. **Symmetric repository layout and 8-RID runtime/publish support:**
   - Standardize Windows x64 C API artifacts under `lib/windows-x64/` (moving `yara_x_capi.dll`, `yara_x.h`, `yara_x_capi.def`, `yara_x_capi.lib`, and `yara_x_capi.dll.lib` out of `lib/` root) alongside `lib/windows-arm64/`, `lib/linux-x64/`, `lib/linux-arm64/`, `lib/linux-musl-x64/`, `lib/linux-musl-arm64/`, `lib/osx-arm64/`, and `lib/osx-x64/`.
   - Probe standard NuGet `runtimes/<rid>/native/` paths before the legacy `YaraXLib/` path in `YaraXNativeLibrary`, with automatic musl vs glibc detection on both Linux `x64` and `ARM64`.
   - Expand `_PruneForeignYaraXNativeLibrariesOnPublish` in `Directory.Build.targets` to prune non-matching native binaries across all 8 RIDs during RID-specific `dotnet publish`.

2. **Native package versioning follows upstream `VirusTotal/yara-x` (`YARAX_VERSION`) with optional `YARAX_NATIVE_PACKAGE_VERSION` override:**
   - `AdaskoTheBeAsT.YaraX.Native` and all 8 `AdaskoTheBeAsT.YaraX.Native.<rid>` packages resolve their NuGet version in order: dispatch input `package_version` -> repository variable `YARAX_NATIVE_PACKAGE_VERSION` -> `YARAX_VERSION` with any leading `v` stripped (e.g., `v1.25.0` -> `1.25.0`), independent of the managed solution version in root `Directory.Build.props`.
   - `src/Native/Directory.Build.props` defaults `<YaraXNativeVersion>` to `1.25.0` and sets `<Version>$(YaraXNativeVersion)</Version>`, overridable via `-p:Version=<version>` during native CI packing.

3. **Dedicated manual GitHub Actions native build workflow (`.github/workflows/build-native.yml`):**
   - Triggered exclusively via `workflow_dispatch` (never on PRs or `main` pushes) so Rust LTO builds do not slow down managed CI.
   - Reads repository variables `YARAX_VERSION` and `YARAX_NATIVE_PACKAGE_VERSION` (with optional `yarax_version`, `package_version`, `publish_to_nuget`, and `create_interop_update_pr` inputs), validates the tag against `VirusTotal/yara-x`, and compiles all 8 flavors in parallel:
     - **Windows (`win-x64` on `windows-latest`, `win-arm64` on `windows-11-arm`):** `RUSTFLAGS="-C target-feature=+crt-static"`, PE verified via `.NET` `PEReader` for target architecture, zero dynamic CRT imports (Nano Server safe), and exported `yrx_*` symbols.
     - **Linux glibc (`linux-x64` on `ubuntu-latest`, `linux-arm64` on `ubuntu-24.04-arm` inside `rust:bookworm`):** `SONAME=libyara_x_capi.so`, `strip --strip-unneeded`, ELF verified for target architecture, `GLIBC <= 2.36` ceiling, and exported `yrx_*` symbols.
     - **Linux musl (`linux-musl-x64` on `ubuntu-latest`, `linux-musl-arm64` on `ubuntu-24.04-arm` inside `rust:alpine`):** removes upstream `.cargo/config.toml`, links dynamically against `libc.musl-*.so.1` (`-C target-feature=-crt-static`), ELF verified for zero `GLIBC_` references and exported `yrx_*` symbols.
     - **macOS (`osx-arm64` and `osx-x64` on `macos-latest`):** `MACOSX_DEPLOYMENT_TARGET=14.0`, `-install_name @rpath/libyara_x_capi.dylib`, `strip -x`, Mach-O verified via `lipo`/`otool`/`nm` for single-arch layout, system-only dependencies, and `_yrx_*` exports.
   - Stages all 8 artifacts, executes `AdaskoTheBeAsT.YaraX.Interop.Test` on Linux x64 against the freshly built binary to verify ABI compatibility, packs all 9 `.nupkg`s with `-p:PackYaraXNativePackages=true -p:RequireAllYaraXNativeBinaries=true -p:Version=<version>`, inspects every `.nupkg`, uploads the artifact, optionally publishes to NuGet.org via OIDC Trusted Publishing (`publish-nuget-packages@v2`), and (when `create_interop_update_pr` is enabled) waits for NuGet.org indexing and opens a PR bumping `<YaraXNativePackageVersion>` in `AdaskoTheBeAsT.YaraX.Interop.csproj`.

4. **Decoupled version sync into `AdaskoTheBeAsT.YaraX.Interop.csproj`:**
   - `AdaskoTheBeAsT.YaraX.Interop.csproj` declares `<YaraXNativePackageVersion>` and references `AdaskoTheBeAsT.YaraX.Native` via `<PackageReference>` once pinned (falling back to the local `src/Native` `ProjectReference` while `<YaraXNativePackageVersion>` is empty before the first native publish, with a pack-time guard `_ValidateYaraXInteropNativeDependencyBeforePack` preventing accidental packing without a pinned version).
   - `scripts/update-native-package-version.ps1` queries NuGet.org's v3 flatcontainer index for the latest version of `AdaskoTheBeAsT.YaraX.Native`, verifies all 8 per-RID packages publish that version, and updates `<YaraXNativePackageVersion>` in `AdaskoTheBeAsT.YaraX.Interop.csproj` (and `<YaraXNativeVersion>` in `src/Native/Directory.Build.props`). It also accepts `-Version` or `-FromYaraXVersionEnv` (`YARAX_VERSION`) and `-CheckOnly` / `-WhatIf`.

```mermaid
flowchart LR
    Var["Repo Variable<br/>YARAX_VERSION (v1.25.0)"]
    Wf["build-native.yml<br/>(manual workflow_dispatch)"]
    Mat["8-way Parallel Build<br/>Win / glibc / musl / macOS<br/>(x64 + ARM64)"]
    Smoke["ABI Smoke Test + Pack 9 .nupkg<br/>Version = 1.25.0"]
    NuGet["NuGet.org<br/>Native.* 1.25.0"]
    Sync["scripts/update-native-package-version.ps1"]
    Interop["Interop.csproj<br/>YaraXNativePackageVersion=1.25.0"]
    Ci["ci.yml (v* tag)<br/>Packs managed packages only"]

    Var --> Wf --> Mat --> Smoke --> NuGet
    NuGet --> Sync --> Interop --> Ci
```

## Alternatives Considered

1. **Build all 8 native libraries on every PR or `v*` managed tag inside `ci.yml`:** Adds 15–25 minutes of Rust LTO compilation across 4 OS families to every managed change and re-publishes identical native binaries. Rejected.
2. **Version native packages using the managed library version (`1.x.y`):** Obscures which upstream `VirusTotal/yara-x` C API release a native package wraps and forces needless native package releases whenever managed code changes. Rejected in favor of mirroring `YARAX_VERSION`.

## Consequences

- Native package versions on NuGet.org directly communicate the bundled `VirusTotal/yara-x` release (for example `AdaskoTheBeAsT.YaraX.Native.linux-x64` `1.25.0`).
- Managed releases (`ci.yml`) stay fast and never re-pack or re-publish native `.nupkg` files.
- Updating to a newer upstream YARA-X release is a clean two-step operation: update `YARAX_VERSION` and run `build-native.yml`, then run `.\scripts\update-native-package-version.ps1`.
