# 0009: Split Interop.Core and per-RID native NuGet packages

- **Status:** Accepted (amends [ADR 0001](0001-modular-package-topology-and-aot-contracts.md))
- **Date:** 2026-12-05

## Context

[ADR 0001](0001-modular-package-topology-and-aot-contracts.md) placed the managed `yara_x_capi` wrapper together with precompiled x64 native binaries inside a single `AdaskoTheBeAsT.YaraX.Interop` NuGet package (`MIT AND BSD-3-Clause`). As platform support expands from 3 x64 targets to 8 targets across Windows, Linux glibc, Alpine musl, and macOS (`x64` and `ARM64`), bundling all native binaries directly inside `AdaskoTheBeAsT.YaraX.Interop` creates three problems:

1. **Package bloat on every restore and update:** Shipping 8 compiled Rust `yara_x_capi` libraries (~8 MiB compressed each) in one `.nupkg` inflates the package to ~65 MiB+, even for single-RID Linux containers or Windows services.
2. **Mixed license surface for pure-managed libraries:** Downstream libraries such as `AdaskoTheBeAsT.YaraX.Storage.Abstractions` only compile against managed `Interop` types and should remain purely `MIT`-licensed without pulling `BSD-3-Clause` native binaries.
3. **Coupled release cadences:** Every managed bugfix or feature release forced re-uploading unchanged ~65 MiB native binaries to NuGet.org, while upstream `VirusTotal/yara-x` releases could not be shipped independently.

## Decision

Split `AdaskoTheBeAsT.YaraX.Interop` into a layered package topology while preserving 100% binary, namespace, and NuGet upgrade compatibility for existing consumers:

| Package | TFMs | Artifact | License | Responsibility |
| --- | --- | --- | --- | --- |
| `AdaskoTheBeAsT.YaraX.Interop.Core` | `net10.0;net11.0` | NuGet Library | `MIT` | Pure-managed `yara_x_capi` wrapper (`AssemblyName=AdaskoTheBeAsT.YaraX.Interop`, `RootNamespace=AdaskoTheBeAsT.YaraX.Interop`), process-pinned loader, worker pool, hot reload, spool gate, and YARA Forge sync. Zero bundled native binaries. |
| `AdaskoTheBeAsT.YaraX.Native.<rid>` (8 packages) | `netstandard2.0` | Native NuGet Packages | `BSD-3-Clause` | One SDK-style `.csproj` per RID under `src/Native/` (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `osx-arm64`, `osx-x64`), packing only `runtimes/<rid>/native/<binary>`, `THIRD-PARTY-NOTICES.txt`, and `README.md` with `IncludeBuildOutput=false`. |
| `AdaskoTheBeAsT.YaraX.Native` | `netstandard2.0` | Native Meta-package | `BSD-3-Clause` | Convenience meta-package referencing all available `AdaskoTheBeAsT.YaraX.Native.<rid>` packages. |
| `AdaskoTheBeAsT.YaraX.Interop` | `net10.0;net11.0` | NuGet Meta-package | `MIT AND BSD-3-Clause` | Batteries-included meta-package (`IncludeBuildOutput=false`) combining `AdaskoTheBeAsT.YaraX.Interop.Core` (`MIT`) and `AdaskoTheBeAsT.YaraX.Native` (`BSD-3-Clause`) plus `THIRD-PARTY-NOTICES.txt`. Drop-in upgrade for v1.0.0 consumers. |

```mermaid
flowchart TB
    Interop["AdaskoTheBeAsT.YaraX.Interop<br/>(Meta-package · MIT AND BSD-3-Clause)"]
    Core["AdaskoTheBeAsT.YaraX.Interop.Core<br/>(MIT · net10.0;net11.0)<br/>Assembly: AdaskoTheBeAsT.YaraX.Interop.dll"]
    NativeMeta["AdaskoTheBeAsT.YaraX.Native<br/>(Meta-package · BSD-3-Clause)<br/>Versioned from YARAX_VERSION"]
    RidWin["Native.win-x64 / win-arm64"]
    RidGlibc["Native.linux-x64 / linux-arm64"]
    RidMusl["Native.linux-musl-x64 / -arm64"]
    RidOsx["Native.osx-arm64 / osx-x64"]
    Contracts["AdaskoTheBeAsT.YaraX.Contracts<br/>(MIT · AOT JSON)"]
    StorageAbs["Storage.Abstractions<br/>(MIT · zero native binaries)"]

    Interop --> Core
    Interop --> NativeMeta
    Core --> Contracts
    StorageAbs --> Core
    NativeMeta --> RidWin
    NativeMeta --> RidGlibc
    NativeMeta --> RidMusl
    NativeMeta --> RidOsx
```

### Build and Packaging Invariants

1. **No stub DLL leakage:** Because `Native*` and `Interop` meta-packages use SDK-style `.csproj` projects with `IncludeBuildOutput=false`, `Directory.Build.targets` strips their placeholder build assemblies (`AdaskoTheBeAsT.YaraX.Native*.dll`, `AdaskoTheBeAsT.YaraX.Interop.MetaPackage.dll`) from `ProjectReference` build and publish outputs via `_ExcludeYaraXMetaPackageStubAssemblies` and `_ExcludeYaraXMetaPackageStubAssembliesOnPublish`.
2. **Clean managed consumer boundaries:** `AdaskoTheBeAsT.YaraX.Storage.Abstractions` references `AdaskoTheBeAsT.YaraX.Interop.Core` only (staying pure `MIT`). Executable hosts and integration/unit test projects (`WebApi`, `Worker`, `RuleSync`, `Benchmarks`, `Interop.Test`, `Interop.IntegrationTest`) reference `Interop.Core` plus `src/Native/AdaskoTheBeAsT.YaraX.Native` (`ReferenceOutputAssembly="false"`).
3. **Managed vs native packing separation:** All `src/Native/*` `.csproj` files default to `IsPackable=false` and enable `IsPackable=true` only when `-p:PackYaraXNativePackages=true` is passed (and the target binary exists), so normal `ci.yml` `v*` tag releases never re-pack or re-publish native packages.

## Alternatives Considered

1. **Hand-authored `.nuspec` files packed via `nuget.exe`:** Works for native payloads, but breaks seamless `ProjectReference` integration inside Visual Studio, Rider, `dotnet build`, `dotnet test`, and `dotnet publish`. Rejected in favor of SDK-style `.csproj` projects.
2. **Rename the managed assembly to `AdaskoTheBeAsT.YaraX.Interop.Core.dll`:** Would break binary compatibility for existing consumers upgrading `AdaskoTheBeAsT.YaraX.Interop` or referencing compiled assemblies. Rejected; keeping `AssemblyName=AdaskoTheBeAsT.YaraX.Interop` and `RootNamespace=AdaskoTheBeAsT.YaraX.Interop` ensures zero breaking changes.

## Consequences

- Existing consumers of `AdaskoTheBeAsT.YaraX.Interop` upgrade with zero code or namespace changes and keep out-of-the-box cross-platform support.
- Single-platform deployments (for example Ubuntu Chiseled `linux-x64` or Alpine `linux-musl-x64` containers) can reference `AdaskoTheBeAsT.YaraX.Interop.Core` + a single `AdaskoTheBeAsT.YaraX.Native.<rid>` package (~8 MiB instead of ~65 MiB) with explicit per-package licensing.
- Dockerfiles for `WebApi` and `Worker` copy `src/AdaskoTheBeAsT.YaraX.Interop.Core/` and `src/Native/` (`.csproj` metadata only) during restore.
