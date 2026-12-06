---
name: yarax-package-dotnet-linux
description: Wire prebuilt Linux glibc (linux-x64), Alpine musl (linux-musl-x64), and Windows (win-x64) YARA-X native libraries into .NET interop projects, NuGet packages, RID-filtered publish outputs, and Linux unit test runs. Use when packaging libyara_x_capi.so in .NET or fixing missing/foreign native binaries in .nupkg or publish outputs. Do not use for compiling libyara_x_capi.so (use yarax-build-linux-native) or authoring Dockerfiles (use yarax-docker-linux-dotnet).
allowed-tools:
  - Read
  - Create
  - Edit
  - Glob
  - Grep
  - LS
  - Execute
license: MIT
compatibility: Requires .NET SDK and Docker (for Linux test runs). Compatible with Droid, Copilot, Codex, and Agent Skills tools.
version: 1.0.0
metadata:
  author: AdaskoTheBeAsT
  skillset: yarax-linux
---

# Package YARA-X Linux Native Libraries for .NET

Integrate `lib/linux-x64/libyara_x_capi.so`, `lib/linux-musl-x64/libyara_x_capi.so`, and `lib/windows-x64/yara_x_capi.dll` into a .NET interop project so NuGet packing, local `ProjectReference` builds, RID-specific publishes, and Linux runtime loading all work cleanly.

## Supporting Files

- [references/msbuild-templates.md](references/msbuild-templates.md) — Verified MSBuild XML snippets for Interop `.csproj`, `Directory.Build.targets` publish pruning, and Windows-only `<PublishRuntimeIdentifier>` guards.

## Workflow

### Step 1: Verify Runtime Library Resolution (`YaraXNativeLibrary`)

Ensure the managed native loader handles all three runtime targets and fallback paths:

1. **Default filename:**
   - Windows -> `yara_x_capi.dll`
   - macOS -> `libyara_x_capi.dylib`
   - Linux (glibc & musl) -> `libyara_x_capi.so`
2. **Musl / Alpine RID detection:**
   - Check `RuntimeInformation.RuntimeIdentifier` for `"musl"` (`Contains("musl", StringComparison.OrdinalIgnoreCase)`) or `"alpine"` prefix (`StartsWith("alpine", StringComparison.OrdinalIgnoreCase)`).
   - Add a filesystem fallback when the RID is generic (for example portable `linux-x64` or custom distro ID): treat Linux as musl when the musl dynamic loader exists (`/lib/ld-musl-x86_64.so.1` on x64, `/lib/ld-musl-aarch64.so.1` on arm64) and the glibc loader (`/lib64/ld-linux-x86-64.so.2` / `/lib/ld-linux-aarch64.so.1`) does not.
3. **Fallback RID token:**
   - Produce `win-{arch}`, `osx-{arch}`, `linux-musl-{arch}` (when musl detected), or `linux-{arch}`.
4. **Candidate search order (deduplicating identical RID/fallback paths):**
   1. `{BaseDirectory}/runtimes/{runtimeIdentifier}/native/{fileName}` (standard NuGet RID layout)
   2. `{BaseDirectory}/runtimes/{fallbackRuntimeIdentifier}/native/{fileName}` (portable RID fallback)
   3. `{BaseDirectory}/YaraXLib/{fileName}` (legacy backward-compatible layout)
   4. `{BaseDirectory}/{fileName}` (NuGet RID-specific publish layout)
5. **Process pinning:**
   - YARA-X embeds `wasmtime`, which registers process-wide signal/VEH handlers. Keep loaded native handles pinned for process lifetime (for example via `PinnedLibraryCache`) and never unload `libyara_x_capi.so` while the process is alive.

### Step 2: Configure Split Native SDK `.csproj` Projects and Meta-Packages

Separate managed MIT code (`src/AdaskoTheBeAsT.YaraX.Interop.Core`) from per-RID BSD-3-Clause native packages under `src/Native/` (`AdaskoTheBeAsT.YaraX.Native.<rid>` + `AdaskoTheBeAsT.YaraX.Native` meta-package) and expose the batteries-included `src/AdaskoTheBeAsT.YaraX.Interop` meta-package:
- In `src/Native/Directory.Build.props`, set `<YaraXNativeVersion>` (mirroring upstream `VirusTotal/yara-x` without leading `v`, e.g. `1.25.0`), `<Version>$(YaraXNativeVersion)</Version>`, `<IncludeBuildOutput>false</IncludeBuildOutput>`, and `<PackageLicenseExpression>BSD-3-Clause</PackageLicenseExpression>`.
- Gate `<IsPackable>true</IsPackable>` in every `src/Native/*` `.csproj` on `'$(PackYaraXNativePackages)' == 'true'` AND binary existence so normal managed CI releases (`ci.yml`) do not re-pack native packages, while `.github/workflows/build-native.yml` passes `-p:PackYaraXNativePackages=true -p:RequireAllYaraXNativeBinaries=true -p:Version=<ver>`.
- In each per-RID `Native.<rid>.csproj`, use a **single `<None>` item** (see [references/msbuild-templates.md](references/msbuild-templates.md)) with:
  - Absolute-rooted path via `$(MSBuildThisFileDirectory)..\..\..\lib\<dir>\<file>` so `Condition="Exists(...)"` evaluates reliably in every context.
  - `Link="runtimes\$(_YaraXNativeRid)\native\$(_YaraXNativeFileName)"`, `CopyToOutputDirectory="PreserveNewest"`, and `CopyToPublishDirectory="PreserveNewest"` so `ProjectReference` consumers (WebApi, Worker, RuleSync, test projects) receive the native binaries on both build and publish.
  - `Pack="true"`, `PackagePath="runtimes/$(_YaraXNativeRid)/native"` (forward slashes, no trailing backslash — a trailing `\` makes Linux `dotnet pack` emit `runtimes/<rid>/native//<file>`), and `Visible="false"`.
- In `Directory.Build.targets`, add `_ExcludeYaraXMetaPackageStubAssemblies` and `_ExcludeYaraXMetaPackageStubAssembliesOnPublish` so the empty stub DLLs from `Native*` / `Interop.MetaPackage` `ProjectReference`s never leak into build or publish outputs.

**Critical NuGet Pack Gotcha:**
Never define both `<Content Include="..." Pack="false" />` and `<None Include="..." Pack="true" />` pointing at the same file path. NuGet's `PackTask` feeds every `Pack="false"` item into `PackageFilesToExclude`, which overrides `Pack="true"` and silently drops all `runtimes/` binaries from the `.nupkg`. Using a single `<None>` item avoids both that bug and `contentFiles/` pollution.

### Step 3: Prune Foreign Native Binaries on RID-Specific Publish

Add `_PruneForeignYaraXNativeLibrariesOnPublish` (`AfterTargets="ComputeFilesToPublish"`, `Condition="'$(RuntimeIdentifier)' != ''"`) in `Directory.Build.targets` (see [references/msbuild-templates.md](references/msbuild-templates.md)) so publishing for a specific RID keeps only its matching binary across all 8 RIDs (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `osx-arm64`, `osx-x64`):
- `win*-x64` -> keeps only `runtimes/win-x64/native/yara_x_capi.dll` (and legacy `YaraXLib/yara_x_capi.dll` if present)
- `win*-arm64` -> keeps only `runtimes/win-arm64/native/yara_x_capi.dll`
- `*musl*-x64` / `alpine*-x64` -> keeps only `runtimes/linux-musl-x64/native/libyara_x_capi.so`
- `*musl*-arm64` / `alpine*-arm64` -> keeps only `runtimes/linux-musl-arm64/native/libyara_x_capi.so`
- Other Linux `*-x64` / `*-arm64` -> keeps only `runtimes/linux-x64/native/libyara_x_capi.so` / `runtimes/linux-arm64/native/libyara_x_capi.so`
- `osx*-arm64` / `osx*-x64` -> keeps only `runtimes/osx-arm64/native/libyara_x_capi.dylib` / `runtimes/osx-x64/native/libyara_x_capi.dylib`
- Portable publish (empty `RuntimeIdentifier`) -> skips target and keeps all available binaries.

**Critical MSBuild Whitespace Gotcha:**
Place each `Condition="..."` on `<PropertyGroup>`, keeping `<_KeepWinX64YaraXNative>true</_KeepWinX64YaraXNative>` on a single line. If a property element wraps across lines (either manually or via ReSharper `jb cleanupcode` / XML formatters), MSBuild preserves leading/trailing whitespace and newlines in the property value, causing `'$(_Keep...)' != 'true'` to evaluate true and prune **every** native binary.

### Step 4: Guard Host-Default `<PublishRuntimeIdentifier>` and Test Platform Attributes

1. In executable/host `.csproj` files (such as WebApi and CLI tools), guard Windows default RIDs so Linux builds do not inherit `win-x64`:
   ```xml
   <PublishRuntimeIdentifier Condition="'$(RuntimeIdentifier)' == '' And $([MSBuild]::IsOSPlatform('Windows'))">win-x64</PublishRuntimeIdentifier>
   ```
2. Add `[assembly: SupportedOSPlatform("linux")]` alongside `[assembly: SupportedOSPlatform("windows")]` in test `AssemblyInfo.cs` files where CA1416 platform analyzers are enabled.
3. Add unit tests covering:
   - `IsMuslRuntimeIdentifier` (`linux-musl-x64`, `alpine-x64`, `alpine.3.24-x64` vs `linux-x64`, `ubuntu.26.04-x64`, `win-x64`)
   - `GetFallbackRuntimeIdentifier` for Windows, macOS, glibc Linux, and musl Linux
   - Candidate ordering & deduplication when `runtimeIdentifier == fallbackRuntimeIdentifier`
   - `EnsureLoaded()` exercising the real platform native library at runtime

### Step 5: Validate Packing, RID Publish, and Linux Container Tests

1. **Verify native `.nupkg` contents** (each `Native.<rid>` contains only its `runtimes/<rid>/native/*`, `THIRD-PARTY-NOTICES.txt`, and `README.md` with zero `lib/` or `contentFiles/`; `AdaskoTheBeAsT.YaraX.Native` references the packed `Native.<rid>` packages):
   ```powershell
   $out = Join-Path $env:TEMP "yarax-pack-check"
   Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $out
   foreach ($proj in @(
     'src\Native\AdaskoTheBeAsT.YaraX.Native.win-x64\AdaskoTheBeAsT.YaraX.Native.win-x64.csproj',
     'src\Native\AdaskoTheBeAsT.YaraX.Native.linux-x64\AdaskoTheBeAsT.YaraX.Native.linux-x64.csproj',
     'src\Native\AdaskoTheBeAsT.YaraX.Native.linux-musl-x64\AdaskoTheBeAsT.YaraX.Native.linux-musl-x64.csproj',
     'src\Native\AdaskoTheBeAsT.YaraX.Native\AdaskoTheBeAsT.YaraX.Native.csproj'
   )) {
     dotnet pack $proj -c Release -p:PackYaraXNativePackages=true -o $out
   }
   Add-Type -AssemblyName System.IO.Compression.FileSystem
   Get-ChildItem "$out\*.nupkg" | ForEach-Object {
     Write-Host "=== $($_.Name) ==="
     $zip = [System.IO.Compression.ZipFile]::OpenRead($_.FullName)
     $zip.Entries | ForEach-Object { "  $($_.FullName) ($($_.Length))" }
     $zip.Dispose()
   }
   ```

2. **Verify RID-filtered `dotnet publish`** (each RID must contain **only** its matching binary):
   ```powershell
   foreach ($rid in @("win-x64", "linux-x64", "linux-musl-x64")) {
       $pub = Join-Path $env:TEMP "yarax-pub-$rid"
       Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $pub
       dotnet publish src\AdaskoTheBeAsT.YaraX.WebApi\AdaskoTheBeAsT.YaraX.WebApi.csproj -c Release -r $rid --self-contained false -p:UseAppHost=false -o $pub -v:quiet
       Write-Host "=== $rid ==="
       Get-ChildItem -Recurse $pub -Filter "*yara_x_capi*" | ForEach-Object { $_.FullName.Substring($pub.Length + 1) }
   }
   ```

3. **Run unit tests in clean Linux glibc and Alpine musl containers** (mount repo `:ro` and copy to `/work` so Linux `obj/`/`bin/` never pollute the Windows working tree):
   ```powershell
   # Ubuntu / glibc
   docker run --rm -v "${PWD}:/src-ro:ro" mcr.microsoft.com/dotnet/sdk:11.0 bash -lc '
     set -euo pipefail
     mkdir -p /work && cp -a /src-ro/. /work/
     rm -rf /work/src/*/bin /work/src/*/obj /work/test/*/*/bin /work/test/*/*/obj /work/.vs
     cd /work
     dotnet test test/unit/AdaskoTheBeAsT.YaraX.Interop.Test/AdaskoTheBeAsT.YaraX.Interop.Test.csproj -f net11.0
     dotnet test test/integ/AdaskoTheBeAsT.YaraX.Interop.IntegrationTest/AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.csproj -f net11.0
     dotnet test test/integ/AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest/AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.csproj -f net11.0
   '

   # Alpine / musl
   docker run --rm -v "${PWD}:/src-ro:ro" mcr.microsoft.com/dotnet/sdk:11.0-alpine sh -ec '
     mkdir -p /work && cp -a /src-ro/. /work/
     rm -rf /work/src/*/bin /work/src/*/obj /work/test/*/*/bin /work/test/*/*/obj /work/.vs
     cd /work
     dotnet test test/unit/AdaskoTheBeAsT.YaraX.Interop.Test/AdaskoTheBeAsT.YaraX.Interop.Test.csproj -f net11.0
     dotnet test test/integ/AdaskoTheBeAsT.YaraX.Interop.IntegrationTest/AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.csproj -f net11.0
     dotnet test test/integ/AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest/AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.csproj -f net11.0
   '
   ```

4. If the repository requires a formatting script (such as `.\format.ps1`), run it and re-verify `Directory.Build.targets` was not wrapped into multi-line property values, then run a clean `--no-incremental` build.

## Completion Criteria

Before finishing:
1. `.nupkg` inspection proves all available `runtimes/{win-x64,linux-x64,linux-musl-x64}/native/*` binaries are packaged with zero `contentFiles/` pollution.
2. RID-specific publish inspection proves `win-x64`, `linux-x64`, and `linux-musl-x64` each emit only their single matching native binary.
3. Unit tests pass on host OS and inside both `mcr.microsoft.com/dotnet/sdk:11.0` (glibc) and `mcr.microsoft.com/dotnet/sdk:11.0-alpine` (musl).
4. Any temporary check folders under `$env:TEMP` or repo root are removed.
