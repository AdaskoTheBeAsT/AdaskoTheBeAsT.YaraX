# MSBuild Templates for YARA-X Cross-Platform Native Packaging

## 1. Per-RID Native `.csproj` (`src/Native/AdaskoTheBeAsT.YaraX.Native.<rid>/`)

Use a single `<None>` item per RID (never duplicate `<Content Pack="false">` + `<None Pack="true">` on the same file path, or NuGet `PackTask` excludes the file via `PackageFilesToExclude`). Gate `<IsPackable>` behind `$(PackYaraXNativePackages) == 'true'` so normal managed CI releases do not re-pack native packages.

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <_YaraXNativeRid>linux-x64</_YaraXNativeRid>
    <_YaraXNativeFileName>libyara_x_capi.so</_YaraXNativeFileName>
    <_YaraXNativeBinaryPath>$(MSBuildThisFileDirectory)..\..\..\lib\linux-x64\$(_YaraXNativeFileName)</_YaraXNativeBinaryPath>
    <SuppressDependenciesWhenPacking>true</SuppressDependenciesWhenPacking>
    <PackageId>AdaskoTheBeAsT.YaraX.Native.linux-x64</PackageId>
    <Title>AdaskoTheBeAsT.YaraX.Native.linux-x64</Title>
    <Description>Precompiled VirusTotal YARA-X C API native library (libyara_x_capi.so, BSD 3-Clause) for Linux glibc x64.</Description>
  </PropertyGroup>

  <PropertyGroup Condition="'$(PackYaraXNativePackages)' == 'true' And Exists('$(_YaraXNativeBinaryPath)')">
    <IsPackable>true</IsPackable>
  </PropertyGroup>

  <ItemGroup>
    <None Include="$(MSBuildThisFileDirectory)..\..\..\THIRD-PARTY-NOTICES.txt"
          Pack="true"
          PackagePath="\"
          Visible="false" />
    <None Include="$(_YaraXNativeBinaryPath)"
          Condition="Exists('$(_YaraXNativeBinaryPath)')"
          Link="runtimes\$(_YaraXNativeRid)\native\$(_YaraXNativeFileName)"
          CopyToOutputDirectory="PreserveNewest"
          CopyToPublishDirectory="PreserveNewest"
          Pack="true"
          PackagePath="runtimes\$(_YaraXNativeRid)\native\"
          Visible="false" />
  </ItemGroup>

</Project>
```

## 2. `Directory.Build.targets` Stub-DLL Filter & Foreign Native Library Pruner

Exclude the empty `Native*` / `Interop.MetaPackage` stub assemblies from `ProjectReference` outputs, and put `Condition` on `<PropertyGroup>` so each `<_Keep...>true</_Keep...>` stays single-line with zero embedded whitespace even after XML formatters (`dotnet jb cleanupcode`, Rider, Visual Studio).

```xml
  <Target Name="_ExcludeYaraXMetaPackageStubAssemblies"
          AfterTargets="ResolveProjectReferences">
    <ItemGroup>
      <ReferenceCopyLocalPaths Remove="@(ReferenceCopyLocalPaths)"
                               Condition="$([System.String]::Copy('%(ReferenceCopyLocalPaths.Filename)').StartsWith('AdaskoTheBeAsT.YaraX.Native')) Or '%(ReferenceCopyLocalPaths.Filename)' == 'AdaskoTheBeAsT.YaraX.Interop.MetaPackage'" />
    </ItemGroup>
  </Target>

  <Target Name="_ExcludeYaraXMetaPackageStubAssembliesOnPublish"
          AfterTargets="ComputeFilesToPublish">
    <ItemGroup>
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="$([System.String]::Copy('%(ResolvedFileToPublish.Filename)').StartsWith('AdaskoTheBeAsT.YaraX.Native')) Or '%(ResolvedFileToPublish.Filename)' == 'AdaskoTheBeAsT.YaraX.Interop.MetaPackage'" />
    </ItemGroup>
  </Target>

  <Target Name="_PruneForeignYaraXNativeLibrariesOnPublish"
          AfterTargets="ComputeFilesToPublish"
          Condition="'$(RuntimeIdentifier)' != ''">
    <PropertyGroup Condition="$(RuntimeIdentifier.StartsWith('win')) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepWinX64YaraXNative>true</_KeepWinX64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="$(RuntimeIdentifier.StartsWith('win')) And $(RuntimeIdentifier.EndsWith('-arm64'))">
      <_KeepWinArm64YaraXNative>true</_KeepWinArm64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="($(RuntimeIdentifier.Contains('musl')) Or $(RuntimeIdentifier.StartsWith('alpine'))) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepLinuxMuslX64YaraXNative>true</_KeepLinuxMuslX64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="($(RuntimeIdentifier.Contains('musl')) Or $(RuntimeIdentifier.StartsWith('alpine'))) And $(RuntimeIdentifier.EndsWith('-arm64'))">
      <_KeepLinuxMuslArm64YaraXNative>true</_KeepLinuxMuslArm64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="!$(RuntimeIdentifier.StartsWith('win')) And !$(RuntimeIdentifier.StartsWith('osx')) And !$(RuntimeIdentifier.Contains('musl')) And !$(RuntimeIdentifier.StartsWith('alpine')) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepLinuxGlibcX64YaraXNative>true</_KeepLinuxGlibcX64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="!$(RuntimeIdentifier.StartsWith('win')) And !$(RuntimeIdentifier.StartsWith('osx')) And !$(RuntimeIdentifier.Contains('musl')) And !$(RuntimeIdentifier.StartsWith('alpine')) And $(RuntimeIdentifier.EndsWith('-arm64'))">
      <_KeepLinuxGlibcArm64YaraXNative>true</_KeepLinuxGlibcArm64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="$(RuntimeIdentifier.StartsWith('osx')) And $(RuntimeIdentifier.EndsWith('-arm64'))">
      <_KeepOsxArm64YaraXNative>true</_KeepOsxArm64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="$(RuntimeIdentifier.StartsWith('osx')) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepOsxX64YaraXNative>true</_KeepOsxX64YaraXNative>
    </PropertyGroup>
    <ItemGroup>
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepWinX64YaraXNative)' != 'true' And ($([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'YaraXLib/yara_x_capi.dll' Or $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/win-x64/native/yara_x_capi.dll')" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepWinArm64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/win-arm64/native/yara_x_capi.dll'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxGlibcX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-x64/native/libyara_x_capi.so'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxGlibcArm64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-arm64/native/libyara_x_capi.so'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxMuslX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-musl-x64/native/libyara_x_capi.so'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxMuslArm64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-musl-arm64/native/libyara_x_capi.so'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepOsxArm64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/osx-arm64/native/libyara_x_capi.dylib'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepOsxX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/osx-x64/native/libyara_x_capi.dylib'" />
    </ItemGroup>
  </Target>
```

## 3. Executable / Host `.csproj` Default RID Guard

Prevent Linux `dotnet publish` invocations from inheriting a Windows `PublishRuntimeIdentifier`:

```xml
  <PropertyGroup>
    <PublishRuntimeIdentifier Condition="'$(RuntimeIdentifier)' == '' And $([MSBuild]::IsOSPlatform('Windows'))">win-x64</PublishRuntimeIdentifier>
  </PropertyGroup>
```
