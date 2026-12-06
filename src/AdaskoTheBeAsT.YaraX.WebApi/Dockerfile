# escape=`
# Build from the repository root (Windows Docker engine):
#   docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile -t adaskothebeast/yarax-webapi .
# Run with external RuleSync CLI updating a read-only mounted folder (hot-reloaded automatically):
#   docker run --rm -p 127.0.0.1:8080:8080 -v C:\path\to\rules:C:\app\rules:ro adaskothebeast/yarax-webapi
# Run with built-in YARA Forge auto-update (Core / Extended / Full) cached in a writable mounted folder:
#   docker run --rm -p 127.0.0.1:8080:8080 -v C:\path\to\rules:C:\app\rules -e YaraXConfiguration__YaraForge__AutoUpdate=true -e YaraXConfiguration__YaraForge__Package=Core adaskothebeast/yarax-webapi
ARG BASE_IMAGE=adaskothebeast/nanoserver:aspnet-x64-11.0.0-ltsc2025-v3.0.0
FROM mcr.microsoft.com/dotnet/sdk:11.0-windowsservercore-ltsc2025 AS build

SHELL ["cmd", "/S", "/C"]
WORKDIR C:\src

# Cache restore separately from source and native binary.
COPY Directory.Build.props Directory.Build.targets DeterministicBuild.targets stylecop.json SecurityCodeScan.config.yml .editorconfig global.json ./
COPY src/AdaskoTheBeAsT.YaraX.Contracts/AdaskoTheBeAsT.YaraX.Contracts.csproj src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/AdaskoTheBeAsT.YaraX.Interop.Core.csproj src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/Native/ src/Native/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/AdaskoTheBeAsT.YaraX.Storage.Abstractions.csproj src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/
COPY src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/AdaskoTheBeAsT.YaraX.Storage.FileSystem.csproj src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet restore src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj -r win-x64

COPY THIRD-PARTY-NOTICES.txt ./
COPY lib/windows-x64/yara_x_capi.dll lib/windows-x64/yara_x_capi.dll
COPY src/Shared/ src/Shared/
COPY src/AdaskoTheBeAsT.YaraX.Contracts/ src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/ src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/ src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/
COPY src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/ src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/
COPY src/AdaskoTheBeAsT.YaraX.WebApi/ src/AdaskoTheBeAsT.YaraX.WebApi/

RUN dotnet publish src/AdaskoTheBeAsT.YaraX.WebApi/AdaskoTheBeAsT.YaraX.WebApi.csproj `
    -c Release `
    -r win-x64 `
    --no-restore `
    --self-contained false `
    -p:UseAppHost=false `
    -o C:\out

FROM ${BASE_IMAGE}

SHELL ["cmd", "/S", "/C"]
USER ContainerAdministrator
WORKDIR C:\app

COPY --from=build ["C:/out/", "C:/app/"]

RUN if not exist C:\app\rules mkdir C:\app\rules `
    && if not exist C:\app\temp mkdir C:\app\temp `
    && icacls C:\app\rules /grant *S-1-5-32-545:(OI)(CI)M /T >nul `
    && icacls C:\app\temp /grant *S-1-5-32-545:(OI)(CI)M /T >nul

USER ContainerUser

ENV ASPNETCORE_URLS=http://+:8080 `
    YaraXConfiguration__TempDirectory=C:\app\temp
EXPOSE 8080

ENTRYPOINT ["dotnet", "AdaskoTheBeAsT.YaraX.WebApi.dll"]
