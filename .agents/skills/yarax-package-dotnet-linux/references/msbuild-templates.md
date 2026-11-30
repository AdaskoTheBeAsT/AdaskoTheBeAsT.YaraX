# MSBuild Templates for YARA-X Cross-Platform Native Packaging

## 1. Interop `.csproj` Native Binary Items

Use a single `<None>` item per RID (never duplicate `<Content Pack="false">` + `<None Pack="true">` on the same file path, or NuGet `PackTask` excludes the file via `PackageFilesToExclude`).

```xml
  <PropertyGroup>
    <_YaraXWinX64NativePath>$(MSBuildThisFileDirectory)..\..\lib\yara_x_capi.dll</_YaraXWinX64NativePath>
    <_YaraXLinuxX64NativePath>$(MSBuildThisFileDirectory)..\..\lib\linux-x64\libyara_x_capi.so</_YaraXLinuxX64NativePath>
    <_YaraXLinuxMuslX64NativePath>$(MSBuildThisFileDirectory)..\..\lib\linux-musl-x64\libyara_x_capi.so</_YaraXLinuxMuslX64NativePath>
  </PropertyGroup>

  <ItemGroup>
    <None Include="$(_YaraXWinX64NativePath)"
          Condition="Exists('$(_YaraXWinX64NativePath)')"
          Link="YaraXLib\yara_x_capi.dll"
          CopyToOutputDirectory="PreserveNewest"
          CopyToPublishDirectory="PreserveNewest"
          Pack="true"
          PackagePath="runtimes\win-x64\native\"
          Visible="false" />
    <None Include="$(_YaraXLinuxX64NativePath)"
          Condition="Exists('$(_YaraXLinuxX64NativePath)')"
          Link="runtimes\linux-x64\native\libyara_x_capi.so"
          CopyToOutputDirectory="PreserveNewest"
          CopyToPublishDirectory="PreserveNewest"
          Pack="true"
          PackagePath="runtimes\linux-x64\native\"
          Visible="false" />
    <None Include="$(_YaraXLinuxMuslX64NativePath)"
          Condition="Exists('$(_YaraXLinuxMuslX64NativePath)')"
          Link="runtimes\linux-musl-x64\native\libyara_x_capi.so"
          CopyToOutputDirectory="PreserveNewest"
          CopyToPublishDirectory="PreserveNewest"
          Pack="true"
          PackagePath="runtimes\linux-musl-x64\native\"
          Visible="false" />
  </ItemGroup>
```

## 2. `Directory.Build.targets` Foreign Native Library Pruner

Put `Condition` on `<PropertyGroup>` so each `<_Keep...>true</_Keep...>` stays single-line with zero embedded whitespace even after XML formatters (`dotnet jb cleanupcode`, Rider, Visual Studio).

```xml
  <Target Name="_PruneForeignYaraXNativeLibrariesOnPublish"
          AfterTargets="ComputeFilesToPublish"
          Condition="'$(RuntimeIdentifier)' != ''">
    <PropertyGroup Condition="$(RuntimeIdentifier.StartsWith('win')) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepWinX64YaraXNative>true</_KeepWinX64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="($(RuntimeIdentifier.Contains('musl')) Or $(RuntimeIdentifier.StartsWith('alpine'))) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepLinuxMuslX64YaraXNative>true</_KeepLinuxMuslX64YaraXNative>
    </PropertyGroup>
    <PropertyGroup Condition="!$(RuntimeIdentifier.StartsWith('win')) And !$(RuntimeIdentifier.StartsWith('osx')) And !$(RuntimeIdentifier.Contains('musl')) And !$(RuntimeIdentifier.StartsWith('alpine')) And $(RuntimeIdentifier.EndsWith('-x64'))">
      <_KeepLinuxGlibcX64YaraXNative>true</_KeepLinuxGlibcX64YaraXNative>
    </PropertyGroup>
    <ItemGroup>
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepWinX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'YaraXLib/yara_x_capi.dll'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxGlibcX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-x64/native/libyara_x_capi.so'" />
      <ResolvedFileToPublish Remove="@(ResolvedFileToPublish)"
                             Condition="'$(_KeepLinuxMuslX64YaraXNative)' != 'true' And $([System.String]::Copy('%(ResolvedFileToPublish.RelativePath)').Replace('\', '/')) == 'runtimes/linux-musl-x64/native/libyara_x_capi.so'" />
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
