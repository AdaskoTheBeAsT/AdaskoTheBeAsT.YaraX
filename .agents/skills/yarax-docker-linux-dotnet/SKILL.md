---
name: yarax-docker-linux-dotnet
description: Author, build, and end-to-end verify Linux Dockerfiles for .NET YARA-X services on Ubuntu Chiseled (distroless glibc), Ubuntu/Debian glibc, and Alpine musl. Use when adding or validating Linux container images for YARA-X .NET APIs or workers. Do not use for compiling libyara_x_capi.so (use yarax-build-linux-native) or .NET csproj/NuGet packaging (use yarax-package-dotnet-linux).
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

# Linux Dockerfiles & Container Verification for .NET YARA-X Services

Build minimal, non-root Linux container images for .NET YARA-X services across **Ubuntu Chiseled** (distroless glibc), **Ubuntu/Debian glibc**, and **Alpine musl**, and verify live scanning behavior end-to-end.

## Supporting Files

- [references/dockerfile-templates.md](references/dockerfile-templates.md) — Verified multi-stage Dockerfile templates for `Dockerfile.chiseled`, `Dockerfile.debian`, and `Dockerfile.alpine`.
- [scripts/verify-yarax-containers.ps1](scripts/verify-yarax-containers.ps1) — Automated E2E verification script testing image contents, non-root `Config.User`, health probes, clean/match scans, non-root `/app/temp` disk spill, and read-only rules mounts.

## Microsoft .NET 10/11 Base Image Matrix

Microsoft retired Debian runtime tags starting with .NET 10/11 and publishes Ubuntu, Ubuntu Chiseled, Alpine, and Azure Linux images. A `lib/linux-x64/libyara_x_capi.so` compiled on Debian 12 (`GLIBC <= 2.34`) works across every glibc base below:

| Variant | Dockerfile | Default Base Image | Native Binary | Notes |
| --- | --- | --- | --- | --- |
| Ubuntu Chiseled (glibc, distroless) | `Dockerfile.chiseled` | `mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled` | `lib/linux-x64/libyara_x_capi.so` | Smallest glibc image (~225 MB built); no shell; non-root `APP_UID=1654`; invariant globalization by default (use `-chiseled-extra` for ICU/tzdata). |
| Debian-family / Ubuntu (glibc) | `Dockerfile.debian` | `mcr.microsoft.com/dotnet/aspnet:11.0` | `lib/linux-x64/libyara_x_capi.so` | Shell + full ICU (~427 MB built); non-root `APP_UID=1654`; override `BASE_IMAGE` for Azure Linux (`11.0-azurelinux4.0`) or custom Debian images. |
| Alpine (musl) | `Dockerfile.alpine` | `mcr.microsoft.com/dotnet/aspnet:11.0-alpine` | `lib/linux-musl-x64/libyara_x_capi.so` | Smallest overall image (~218 MB built); non-root `APP_UID=1654`; `libgcc_s.so.1` preinstalled; invariant globalization by default (use `-alpine-extra` for ICU/tzdata). |

## Workflow

### Step 1: Audit Invariant Globalization Compatibility

Both `*-chiseled` and `*-alpine` runtime images enable `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` by default.
Before using those base images, grep the service's source code for `CultureInfo` or locale-dependent APIs:
- Confirm numeric/date formatting uses `CultureInfo.InvariantCulture`.
- If the app requires specific locales or time zone conversions, either pass `--build-arg BASE_IMAGE=mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled-extra` / `11.0-alpine-extra` or default to the `-extra` tag.

### Step 2: Author Multi-Stage Dockerfiles

Use [references/dockerfile-templates.md](references/dockerfile-templates.md) and ensure every Dockerfile follows these rules:

1. **Layer caching:** Copy root MSBuild props/targets and `.csproj` files first, run `dotnet restore -r <rid>`, then copy only the single matching `lib/<rid>/libyara_x_capi.so` and source folders.
2. **Matching RID publish:**
   - `Dockerfile.chiseled` & `Dockerfile.debian` -> `dotnet restore -r linux-x64` and `dotnet publish -c Release -r linux-x64 --no-restore --self-contained false -p:UseAppHost=false -o /out`
   - `Dockerfile.alpine` -> `dotnet restore -r linux-musl-x64` and `dotnet publish -c Release -r linux-musl-x64 --no-restore --self-contained false -p:UseAppHost=false -o /out`
3. **Chiseled distroless writable directories (no shell in final stage!):**
   - Do **not** run `RUN mkdir` or `RUN chown` in the Chiseled final stage (there is no `/bin/sh`).
   - Instead, prepare `/out-writable/rules` and `/out-writable/temp` in the `build` stage (moving any default published `/out/rules/*` into `/out-writable/rules/`), then copy them with `COPY --from=build --chown=$APP_UID:$APP_UID /out-writable/ /app/`.
4. **Non-root execution & temp directory:**
   - Set `USER $APP_UID` (UID `1654`).
   - Set `YaraXConfiguration__TempDirectory=/app/temp` so large stream scans spill into the writable non-root directory.
5. **`.dockerignore`:** Exclude `bin/`, `obj/`, `.git/`, `TestResults/`, `scripts/`, and unrelated host artifacts so build contexts stay small and deterministic.

### Step 3: Build All Target Images

Run from the target repository root (with Linux Docker engine active):

```powershell
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.chiseled -t adaskothebeast/yarax-api:chiseled .
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.debian   -t adaskothebeast/yarax-api:debian   .
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.alpine   -t adaskothebeast/yarax-api:alpine   .
```

### Step 4: Run End-to-End Verification Against Live Containers

Run [scripts/verify-yarax-containers.ps1](scripts/verify-yarax-containers.ps1) (adapting `-ImagePrefix` or `-Tags` as needed):

```powershell
.\.agents\skills\yarax-docker-linux-dotnet\scripts\verify-yarax-containers.ps1 `
    -ImagePrefix adaskothebeast/yarax-api `
    -Tags chiseled,debian,alpine
```

The verification script proves all of the following for every image:
1. **Single native binary isolation:** `docker create` + `docker export | tar -tf -` contains **only** the expected `libyara_x_capi.so` (`linux-x64` for Chiseled/Debian, `linux-musl-x64` for Alpine) and zero Windows `.dll` or foreign `.so` files.
2. **Non-root user:** `docker inspect --format '{{.Config.User}}'` equals `1654`.
3. **Startup & probes:** `GET /healthz` and `GET /readyz` return `200 Healthy`.
4. **Rules & diagnostics:** `GET /api/yarax/rules`, `GET /api/yarax/rules/status`, and `GET /api/diagnostics` report compiled rules and healthy workers (`faultedWorkerCount == 0`).
5. **In-memory scan (`POST /api/yarax/scan/bytes`):** Clean payload returns `isMatch=false`; marker payload returns `isMatch=true` with the expected rule identifier.
6. **Non-root temp-file spill (`POST /api/yarax/scan`):** Container runs with `-e YaraXConfiguration__MaxInMemoryScanBytes=16`, forcing payloads > 16 bytes to spool to `/app/temp` under UID `1654` — catches broken directory permissions on Chiseled/Alpine immediately.
7. **Read-only mounted rules (`-v <host-dir>:/app/rules:ro`):** Verifies the service starts, loads custom `.yar` rules from a read-only bind mount, and matches against them.

## Troubleshooting

- **Chiseled build fails with `exec /bin/sh: no such file or directory`:** Move any `RUN mkdir` / `RUN chown` commands out of the Chiseled stage into the `build` stage and copy with `COPY --from=build --chown=$APP_UID:$APP_UID`.
- **Stream scan returns HTTP 500 `Access to the path '/app/temp/...' is denied`:** Verify `/app/temp` ownership is `$APP_UID:$APP_UID` (`1654:1654`) and `YaraXConfiguration__TempDirectory=/app/temp` is set.
- **`DllNotFoundException` for `libyara_x_capi.so` at runtime:** Inspect the image with `docker export <cid> | tar -tf - | grep yara_x_capi`. If missing, check `Directory.Build.targets` publish pruning (see `yarax-package-dotnet-linux`) and confirm `lib/<rid>/libyara_x_capi.so` is not excluded by `.dockerignore`.
- **Alpine fails loading `libyara_x_capi.so` with `Error relocating` or `libc.so.6: not found`:** A glibc `.so` was accidentally copied instead of the `linux-musl-x64` build, or the Alpine binary was built without `-C target-feature=-crt-static` (see `yarax-build-linux-native`).

## Completion Criteria

Before finishing:
1. All target Dockerfiles build cleanly with zero errors.
2. Each image contains only its matching native library and runs as non-root `1654`.
3. Live HTTP verification passes for health probes, rules/diagnostics, clean/match scans, non-root temp-file spill, and read-only rules mount.
4. All temporary test containers and temp rule folders are removed.
