# escape=`
# Build from the repository root (Windows Docker engine):
#   docker build -f src/AdaskoTheBeAsT.YaraX.Worker/Dockerfile -t adaskothebeast/yarax-worker .
#   docker build -f src/AdaskoTheBeAsT.YaraX.Worker/Dockerfile --build-arg YARAX_WORKER_PROVIDERS=azure -t adaskothebeast/yarax-worker:azure .
ARG BASE_IMAGE=adaskothebeast/nanoserver:aspnet-x64-11.0.0-ltsc2025-v3.0.0
ARG YARAX_WORKER_PROVIDERS=all
FROM mcr.microsoft.com/dotnet/sdk:11.0-windowsservercore-ltsc2025 AS build
ARG YARAX_WORKER_PROVIDERS

SHELL ["cmd", "/S", "/C"]
WORKDIR C:\src

COPY Directory.Build.props Directory.Build.targets DeterministicBuild.targets stylecop.json SecurityCodeScan.config.yml .editorconfig global.json ./
COPY src/AdaskoTheBeAsT.YaraX.Contracts/AdaskoTheBeAsT.YaraX.Contracts.csproj src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/AdaskoTheBeAsT.YaraX.Interop.Core.csproj src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/Native/ src/Native/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/AdaskoTheBeAsT.YaraX.Storage.Abstractions.csproj src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/
COPY src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/AdaskoTheBeAsT.YaraX.Storage.FileSystem.csproj src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Azure/AdaskoTheBeAsT.YaraX.Storage.Azure.csproj src/AdaskoTheBeAsT.YaraX.Storage.Azure/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Aws/AdaskoTheBeAsT.YaraX.Storage.Aws.csproj src/AdaskoTheBeAsT.YaraX.Storage.Aws/
COPY src/AdaskoTheBeAsT.YaraX.Storage.GoogleCloud/AdaskoTheBeAsT.YaraX.Storage.GoogleCloud.csproj src/AdaskoTheBeAsT.YaraX.Storage.GoogleCloud/
COPY src/AdaskoTheBeAsT.YaraX.Verdict.Webhook/AdaskoTheBeAsT.YaraX.Verdict.Webhook.csproj src/AdaskoTheBeAsT.YaraX.Verdict.Webhook/
COPY src/AdaskoTheBeAsT.YaraX.Worker/AdaskoTheBeAsT.YaraX.Worker.csproj src/AdaskoTheBeAsT.YaraX.Worker/

RUN dotnet restore src/AdaskoTheBeAsT.YaraX.Worker/AdaskoTheBeAsT.YaraX.Worker.csproj -r win-x64 -p:YaraXWorkerProviders=%YARAX_WORKER_PROVIDERS%

COPY THIRD-PARTY-NOTICES.txt ./
COPY lib/windows-x64/yara_x_capi.dll lib/windows-x64/yara_x_capi.dll
COPY src/AdaskoTheBeAsT.YaraX.Contracts/ src/AdaskoTheBeAsT.YaraX.Contracts/
COPY src/AdaskoTheBeAsT.YaraX.Interop.Core/ src/AdaskoTheBeAsT.YaraX.Interop.Core/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/ src/AdaskoTheBeAsT.YaraX.Storage.Abstractions/
COPY src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/ src/AdaskoTheBeAsT.YaraX.Storage.FileSystem/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Azure/ src/AdaskoTheBeAsT.YaraX.Storage.Azure/
COPY src/AdaskoTheBeAsT.YaraX.Storage.Aws/ src/AdaskoTheBeAsT.YaraX.Storage.Aws/
COPY src/AdaskoTheBeAsT.YaraX.Storage.GoogleCloud/ src/AdaskoTheBeAsT.YaraX.Storage.GoogleCloud/
COPY src/AdaskoTheBeAsT.YaraX.Verdict.Webhook/ src/AdaskoTheBeAsT.YaraX.Verdict.Webhook/
COPY src/AdaskoTheBeAsT.YaraX.Worker/ src/AdaskoTheBeAsT.YaraX.Worker/

RUN dotnet publish src/AdaskoTheBeAsT.YaraX.Worker/AdaskoTheBeAsT.YaraX.Worker.csproj `
    -c Release `
    -r win-x64 `
    --no-restore `
    --self-contained false `
    -p:UseAppHost=false `
    -p:YaraXWorkerProviders=%YARAX_WORKER_PROVIDERS% `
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

ENTRYPOINT ["dotnet", "AdaskoTheBeAsT.YaraX.Worker.dll"]
