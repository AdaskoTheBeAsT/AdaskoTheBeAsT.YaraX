# 0002: Process-pinned native interop and multi-platform container binaries

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

VirusTotal YARA-X is implemented in Rust and exposed via a C ABI (`yara_x_capi`, currently `1.25.0`). Internally, YARA-X embeds a process-wide `wasmtime` engine that installs process-global signal handlers (Linux) and Vectored Exception Handlers (Windows). If a .NET host dynamically loads `yara_x_capi` via `NativeLibrary.Load` and later unloads it (for example during `AssemblyLoadContext` unload or test teardown), process-wide handlers point at unmapped memory and crash the process.

In addition, production .NET 10/11 deployments span Windows Nano Server, Debian/Ubuntu glibc, Ubuntu Chiseled (distroless, non-root, no shell), Azure Linux, and Alpine musl. Microsoft retired Debian runtime tags starting with .NET 10/11, making glibc compatibility and Alpine musl parity critical.

## Decision

1. **Process-pinned native loading (`YaraXNativeLibrary`):**
   - Load `yara_x_capi` through `AdaskoTheBeAsT.Interop.Unmanaged.PinnedLibraryCache<string, YaraXNativeApi>`, keeping loaded native module handles pinned for the lifetime of the process.
   - Use `NativeExecutionGuard.EnterScope()` by default. Callers with a trusted native library can opt out of the scan guard when creating a scanner.
   - Register a static unmanaged matching callback once per scanner and use thread-local state for each synchronous scan. Keep console and profiling callbacks rooted for their native lifetime. Capture managed callback exceptions so they never unwind across the Rust FFI boundary.
   - Provide runtime platform detection on Linux to distinguish `linux-musl-x64` (Alpine) from `linux-x64` (glibc) automatically when resolving `libyara_x_capi.so`.
2. **Bundled prebuilt x64 binaries with wide libc compatibility:**
   - **Windows x64 (`lib/yara_x_capi.dll` -> `runtimes/win-x64/native/`):** depends only on core Windows API sets (`kernel32`, `ntdll`, `bcryptprimitives`, `api-ms-win-core-synch-l1-2-0`), compatible with Windows Nano Server.
   - **Linux glibc x64 (`lib/linux-x64/libyara_x_capi.so` -> `runtimes/linux-x64/native/`):** compiled via Docker on Debian 12 Bookworm (`GLIBC <= 2.34`) so a single binary runs on Debian 12/13, Ubuntu 22.04+, Ubuntu Chiseled (`11.0-resolute-chiseled`), and Azure Linux (`4.0`).
   - **Alpine musl x64 (`lib/linux-musl-x64/libyara_x_capi.so` -> `runtimes/linux-musl-x64/native/`):** compiled against musl for `aspnet:11.0-alpine`.
   - Reproducible native rebuilds are scripted via `scripts/build-native-linux.ps1`.
3. **Four hardened container targets in `AdaskoTheBeAsT.YaraX.WebApi`:**
   - `Dockerfile.chiseled`: Ubuntu Chiseled distroless non-root image (smallest production Linux image; pre-creates non-root writable `/app/rules` and `/app/temp` directories in the build stage since Chiseled has no shell).
   - `Dockerfile.alpine`: Alpine musl non-root image (`USER ${APP_UID}`).
   - `Dockerfile.debian`: Ubuntu glibc image with shell and full ICU for troubleshooting.
   - `Dockerfile`: Windows Nano Server image.

```mermaid
flowchart LR
    Call["YaraXNativeLibrary.GetApi()"]
    Detect{"Detect OS & libc"}
    Win["runtimes/win-x64/native/<br/>yara_x_capi.dll<br/>(Nano Server safe)"]
    Glibc["runtimes/linux-x64/native/<br/>libyara_x_capi.so<br/>(GLIBC <= 2.34: Ubuntu/Chiseled/AzureLinux)"]
    Musl["runtimes/linux-musl-x64/native/<br/>libyara_x_capi.so<br/>(Alpine musl)"]
    Cache["PinnedLibraryCache<br/>(Process-Pinned Handle)<br/>Prevents wasmtime unload crash"]
    FFI["YaraXNativeApi<br/>NativeExecutionGuard + DelegatePin"]

    Call --> Detect
    Detect -->|Windows x64| Win
    Detect -->|Linux glibc x64| Glibc
    Detect -->|Linux musl x64| Musl
    Win --> Cache
    Glibc --> Cache
    Musl --> Cache
    Cache --> FFI
```

## Alternatives Considered

1. **Allow `NativeLibrary.Free` on `Dispose`:** Unsafe because YARA-X's embedded `wasmtime` engine registers process-global signal/VEH handlers. Rejected.
2. **Compile Linux `.so` on latest Ubuntu (GLIBC 2.38+):** Breaks Debian 12 and older enterprise Linux hosts due to versioned `GLIBC_*` symbols. Rejected in favor of Debian 12 baseline (`GLIBC <= 2.34`).
3. **Ship a single Debian container image only:** Prevents adoption in distroless Chiseled, Alpine-only, and Windows container environments. Rejected.

## Consequences

- Zero native unload crashes across long-running hosts and parallel test suites.
- One NuGet package (`AdaskoTheBeAsT.YaraX.Interop`) works out of the box on Windows, Ubuntu/Chiseled/Debian/Azure Linux, and Alpine without installing system packages at runtime.
- Native binaries must be rebuilt and ELF-verified when bumping `YaraXNativeLibrary` versions (automated via `scripts/build-native-linux.ps1`).
