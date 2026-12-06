# Linux Dockerfile Templates for .NET YARA-X WebApi

Adapt project paths (`src/AdaskoTheBeAsT.YaraX.*`) and entry assembly names to match the target repository.

## 1. Ubuntu Chiseled (`Dockerfile.chiseled` — distroless, non-root, glibc)

```dockerfile
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0
ARG BASE_IMAGE=mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled

FROM ${SDK_IMAGE} AS build

WORKDIR /src

# Cache restore separately from source and native binary.
COPY Directory.Build.props Directory.Build.targets DeterministicBuild.targets stylecop.json SecurityCodeScan.config.yml .editorconfig global.json ./
COPY src/AdaskoTheBeAsT.YaraX.Contracts/AdaskoTheBeAsT.YaraX.Contracts.csproj src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/AdaskoTheBeAsT.YaraX.Interop.Core.csproj src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/Native/ src/Native/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet restore src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj -r linux-x64

COPY lib/linux-x64/libyara_x_capi.so lib/linux-x64/libyara_x_capi.so
COPY src/AdaskoTheBeAsT.YaraX.Contracts/ src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/ src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/ src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet publish src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj \
    -c Release \
    -r linux-x64 \
    --no-restore \
    --self-contained false \
    -p:UseAppHost=false \
    -o /out

# Chiseled images have no shell; prepare writable directories in the build stage
# and copy them with non-root ownership into the distroless runtime image.
RUN mkdir -p /out-writable/rules /out-writable/temp \
    && if [ -d /out/rules ]; then mv /out/rules/* /out-writable/rules/ && rmdir /out/rules; fi

FROM ${BASE_IMAGE}

WORKDIR /app

COPY --from=build /out/ /app/
COPY --from=build --chown=$APP_UID:$APP_UID /out-writable/ /app/

USER $APP_UID

ENV ASPNETCORE_URLS=http://+:8080 \
    YaraXConfiguration__TempDirectory=/app/temp
EXPOSE 8080

ENTRYPOINT ["dotnet", "AdaskoTheBeAsT.YaraX.WebApi.dll"]
```

## 2. Ubuntu / Debian-Family (`Dockerfile.debian` — glibc, shell + full ICU)

```dockerfile
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0
ARG BASE_IMAGE=mcr.microsoft.com/dotnet/aspnet:11.0

FROM ${SDK_IMAGE} AS build

WORKDIR /src

COPY Directory.Build.props Directory.Build.targets DeterministicBuild.targets stylecop.json SecurityCodeScan.config.yml .editorconfig global.json ./
COPY src/AdaskoTheBeAsT.YaraX.Contracts/AdaskoTheBeAsT.YaraX.Contracts.csproj src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/AdaskoTheBeAsT.YaraX.Interop.Core.csproj src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/Native/ src/Native/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet restore src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj -r linux-x64

COPY lib/linux-x64/libyara_x_capi.so lib/linux-x64/libyara_x_capi.so
COPY src/AdaskoTheBeAsT.YaraX.Contracts/ src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/ src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/ src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet publish src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj \
    -c Release \
    -r linux-x64 \
    --no-restore \
    --self-contained false \
    -p:UseAppHost=false \
    -o /out

FROM ${BASE_IMAGE}

WORKDIR /app

COPY --from=build /out/ /app/

RUN mkdir -p /app/rules /app/temp \
    && chown -R ${APP_UID}:${APP_UID} /app/rules /app/temp

USER ${APP_UID}

ENV ASPNETCORE_URLS=http://+:8080 \
    YaraXConfiguration__TempDirectory=/app/temp
EXPOSE 8080

ENTRYPOINT ["dotnet", "AdaskoTheBeAsT.YaraX.WebApi.dll"]
```

## 3. Alpine Linux (`Dockerfile.alpine` — musl, non-root)

```dockerfile
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0-alpine
ARG BASE_IMAGE=mcr.microsoft.com/dotnet/aspnet:11.0-alpine

FROM ${SDK_IMAGE} AS build

WORKDIR /src

COPY Directory.Build.props Directory.Build.targets DeterministicBuild.targets stylecop.json SecurityCodeScan.config.yml .editorconfig global.json ./
COPY src/AdaskoTheBeAsT.YaraX.Contracts/AdaskoTheBeAsT.YaraX.Contracts.csproj src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/AdaskoTheBeAsT.YaraX.Interop.Core.csproj src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/Native/ src/Native/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet restore src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj -r linux-musl-x64

COPY lib/linux-musl-x64/libyara_x_capi.so lib/linux-musl-x64/libyara_x_capi.so
COPY src/AdaskoTheBeAsT.YaraX.Contracts/ src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/ src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/ src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet publish src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj \
    -c Release \
    -r linux-musl-x64 \
    --no-restore \
    --self-contained false \
    -p:UseAppHost=false \
    -o /out

FROM ${BASE_IMAGE}

WORKDIR /app

COPY --from=build /out/ /app/

RUN mkdir -p /app/rules /app/temp \
    && chown -R ${APP_UID}:${APP_UID} /app/rules /app/temp

USER ${APP_UID}

ENV ASPNETCORE_URLS=http://+:8080 \
    YaraXConfiguration__TempDirectory=/app/temp
EXPOSE 8080

ENTRYPOINT ["dotnet", "AdaskoTheBeAsT.YaraX.WebApi.dll"]
```
