<#
.SYNOPSIS
    Updates the pinned AdaskoTheBeAsT.YaraX.Native NuGet package version in
    src/AdaskoTheBeAsT.YaraX.Interop/AdaskoTheBeAsT.YaraX.Interop.csproj and
    src/AdaskoTheBeAsT.YaraX.RuleSync/AdaskoTheBeAsT.YaraX.RuleSync.csproj
    (and optionally src/Native/Directory.Build.props).

.DESCRIPTION
    By default, queries the NuGet.org v3 flatcontainer index for the latest stable
    version of AdaskoTheBeAsT.YaraX.Native, verifies that all 8 per-RID packages
    (win-x64, win-arm64, linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64,
    osx-arm64, osx-x64) also publish that version, and updates <YaraXNativePackageVersion>
    in AdaskoTheBeAsT.YaraX.Interop.csproj.

    Alternatively, pass -Version (e.g. v1.25.0 or 1.25.0) or -FromYaraXVersionEnv
    (reads $env:YARAX_NATIVE_PACKAGE_VERSION first, falling back to $env:YARAX_VERSION)
    to set the native package version directly without querying NuGet.org.

.EXAMPLE
    .\scripts\update-native-package-version.ps1

.EXAMPLE
    .\scripts\update-native-package-version.ps1 -CheckOnly

.EXAMPLE
    .\scripts\update-native-package-version.ps1 -Version v1.25.0

.EXAMPLE
    $env:YARAX_VERSION = 'v1.25.0'
    .\scripts\update-native-package-version.ps1 -FromYaraXVersionEnv
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version,

    [Parameter(Mandatory = $false)]
    [switch]$FromYaraXVersionEnv,

    [Parameter(Mandatory = $false)]
    [string]$PackageId = 'AdaskoTheBeAsT.YaraX.Native',

    [Parameter(Mandatory = $false)]
    [string]$NuGetFlatContainerBaseUrl = 'https://api.nuget.org/v3-flatcontainer',

    [Parameter(Mandatory = $false)]
    [switch]$IncludePrerelease,

    [Parameter(Mandatory = $false)]
    [switch]$SkipRidVerification,

    [Parameter(Mandatory = $false)]
    [switch]$SkipNativePropsUpdate,

    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly,

    [Parameter(Mandatory = $false)]
    [string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$allRids = @(
    'win-x64',
    'win-arm64',
    'linux-x64',
    'linux-arm64',
    'linux-musl-x64',
    'linux-musl-arm64',
    'osx-arm64',
    'osx-x64'
)

function Normalize-NuGetVersion {
    param([Parameter(Mandatory)][string]$RawVersion)

    $normalized = $RawVersion.Trim() -replace '^[vV]', ''
    if ($normalized -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$') {
        throw "Invalid NuGet/YARA-X version '$RawVersion' (normalized: '$normalized')."
    }

    return $normalized
}

function ConvertTo-SortableVersion {
    param([Parameter(Mandatory)][string]$RawVersion)

    $withoutMeta = ($RawVersion -split '\+', 2)[0]
    $parts = $withoutMeta -split '-', 2
    $coreText = $parts[0]
    $prerelease = if ($parts.Length -gt 1) { $parts[1] } else { '' }

    $parsedCore = $null
    if (-not [version]::TryParse($coreText, [ref]$parsedCore)) {
        return $null
    }

    $normalizedCore = [version]::new(
        [Math]::Max(0, $parsedCore.Major),
        [Math]::Max(0, $parsedCore.Minor),
        [Math]::Max(0, $parsedCore.Build),
        [Math]::Max(0, $parsedCore.Revision))

    [pscustomobject]@{
        Raw          = $RawVersion
        Core         = $normalizedCore
        IsStable     = [string]::IsNullOrEmpty($prerelease)
        Prerelease   = $prerelease
    }
}

function Get-NuGetPackageVersions {
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [Parameter(Mandatory)][string]$Id
    )

    $trimmedBase = $BaseUrl.TrimEnd('/')
    $uri = "$trimmedBase/$($Id.ToLowerInvariant())/index.json"
    try {
        $response = Invoke-RestMethod -Uri $uri -MaximumRetryCount 3 -RetryIntervalSec 3
    }
    catch {
        $statusCode = $null
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }
        if ($statusCode -eq 404) {
            return @()
        }
        throw "Failed to query NuGet index '$uri': $($_.Exception.Message)"
    }

    if ($null -eq $response -or $null -eq $response.versions) {
        return @()
    }

    return @($response.versions)
}

function Update-XmlPropertyInFile {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$PropertyName,
        [Parameter(Mandatory)][string]$NewValue,
        [Parameter(Mandatory)][bool]$IsCheckOnly,
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet]$Cmdlet
    )

    $content = [System.IO.File]::ReadAllText($FilePath)
    $pattern = "(<$PropertyName(?:\s+[^>]*)?>)([^<]*)(</$PropertyName>)"
    $match = [regex]::Match($content, $pattern)
    if (-not $match.Success) {
        throw "Could not find <$PropertyName> element in '$FilePath'."
    }

    $currentValue = $match.Groups[2].Value.Trim()
    if ($currentValue -eq $NewValue) {
        Write-Host "  [up-to-date] $FilePath (<$PropertyName> = '$currentValue')" -ForegroundColor Green
        return $false
    }

    Write-Host "  [update]     $FilePath (<$PropertyName>: '$currentValue' -> '$NewValue')" -ForegroundColor Yellow

    if ($IsCheckOnly) {
        return $true
    }

    if ($Cmdlet.ShouldProcess($FilePath, "Set <$PropertyName> to '$NewValue'")) {
        $regex = [regex]::new($pattern)
        $updated = $regex.Replace(
            $content,
            ('${1}' + $NewValue + '${3}'),
            1)
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($FilePath, $updated, $utf8NoBom)
    }

    return $true
}

if (-not [string]::IsNullOrWhiteSpace($Version) -and $FromYaraXVersionEnv) {
    throw "Specify either -Version or -FromYaraXVersionEnv, not both."
}

$resolvedVersion = $null
$sourceDescription = $null

if ($FromYaraXVersionEnv) {
    if (-not [string]::IsNullOrWhiteSpace($env:YARAX_NATIVE_PACKAGE_VERSION)) {
        $resolvedVersion = Normalize-NuGetVersion -RawVersion $env:YARAX_NATIVE_PACKAGE_VERSION
        $sourceDescription = "environment variable YARAX_NATIVE_PACKAGE_VERSION ($($env:YARAX_NATIVE_PACKAGE_VERSION))"
    }
    elseif (-not [string]::IsNullOrWhiteSpace($env:YARAX_VERSION)) {
        $resolvedVersion = Normalize-NuGetVersion -RawVersion $env:YARAX_VERSION
        $sourceDescription = "environment variable YARAX_VERSION ($($env:YARAX_VERSION))"
    }
    else {
        throw "Neither environment variable 'YARAX_NATIVE_PACKAGE_VERSION' nor 'YARAX_VERSION' is set."
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($Version)) {
    $resolvedVersion = Normalize-NuGetVersion -RawVersion $Version
    $sourceDescription = "explicit -Version parameter ($Version)"
}
else {
    Write-Host "==> Querying NuGet for latest version of '$PackageId'..." -ForegroundColor Cyan
    $versions = @(Get-NuGetPackageVersions -BaseUrl $NuGetFlatContainerBaseUrl -Id $PackageId)
    if ($versions.Count -eq 0) {
        throw "Package '$PackageId' was not found on '$NuGetFlatContainerBaseUrl'. Publish native packages via .github/workflows/build-native.yml first, or pass -Version / -FromYaraXVersionEnv."
    }

    $candidates = @(foreach ($v in $versions) {
        $parsed = ConvertTo-SortableVersion -RawVersion $v
        if ($null -eq $parsed) {
            continue
        }
        if (-not $IncludePrerelease -and -not $parsed.IsStable) {
            continue
        }
        $parsed
    })

    if ($candidates.Count -eq 0) {
        throw "No matching $(if ($IncludePrerelease) { 'stable or prerelease' } else { 'stable' }) versions found for '$PackageId'."
    }

    $latest = $candidates |
        Sort-Object -Property @(
            @{ Expression = 'Core'; Ascending = $true },
            @{ Expression = 'IsStable'; Ascending = $true },
            @{ Expression = 'Prerelease'; Ascending = $true }
        ) |
        Select-Object -Last 1

    $resolvedVersion = $latest.Raw
    $sourceDescription = "NuGet ($NuGetFlatContainerBaseUrl)"

    if (-not $SkipRidVerification) {
        Write-Host "==> Verifying all $($allRids.Count) per-RID native packages publish version '$resolvedVersion'..." -ForegroundColor Cyan
        $missingRids = New-Object System.Collections.Generic.List[string]
        foreach ($rid in $allRids) {
            $ridPackageId = "$PackageId.$rid"
            $ridVersions = @(Get-NuGetPackageVersions -BaseUrl $NuGetFlatContainerBaseUrl -Id $ridPackageId)
            if ($ridVersions -contains $resolvedVersion) {
                Write-Host "  [ok]      $ridPackageId $resolvedVersion" -ForegroundColor DarkGreen
            }
            else {
                Write-Host "  [missing] $ridPackageId $resolvedVersion" -ForegroundColor Red
                $missingRids.Add($ridPackageId) | Out-Null
            }
        }

        if ($missingRids.Count -gt 0) {
            throw "Version '$resolvedVersion' of '$PackageId' is missing per-RID package(s) on NuGet: $($missingRids -join ', '). Pass -SkipRidVerification to override."
        }
    }
}

Write-Host "==> Target native version: $resolvedVersion (from $sourceDescription)" -ForegroundColor Cyan

$resolvedRepoRoot = if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
} else {
    (Resolve-Path -LiteralPath $RepoRoot).Path
}
$interopCsproj = Join-Path $resolvedRepoRoot 'src\AdaskoTheBeAsT.YaraX.Interop\AdaskoTheBeAsT.YaraX.Interop.csproj'
$ruleSyncCsproj = Join-Path $resolvedRepoRoot 'src\AdaskoTheBeAsT.YaraX.RuleSync\AdaskoTheBeAsT.YaraX.RuleSync.csproj'
$nativeProps = Join-Path $resolvedRepoRoot 'src\Native\Directory.Build.props'

$changed = $false
if (Update-XmlPropertyInFile -FilePath $interopCsproj -PropertyName 'YaraXNativePackageVersion' -NewValue $resolvedVersion -IsCheckOnly $CheckOnly.IsPresent -Cmdlet $PSCmdlet) {
    $changed = $true
}

if (Update-XmlPropertyInFile -FilePath $ruleSyncCsproj -PropertyName 'YaraXNativePackageVersion' -NewValue $resolvedVersion -IsCheckOnly $CheckOnly.IsPresent -Cmdlet $PSCmdlet) {
    $changed = $true
}

if (-not $SkipNativePropsUpdate) {
    if (Update-XmlPropertyInFile -FilePath $nativeProps -PropertyName 'YaraXNativeVersion' -NewValue $resolvedVersion -IsCheckOnly $CheckOnly.IsPresent -Cmdlet $PSCmdlet) {
        $changed = $true
    }
}

if ($CheckOnly -and $changed) {
    throw "Native package version is out of date (expected '$resolvedVersion'). Run .\scripts\update-native-package-version.ps1 to update."
}

if (-not $changed) {
    Write-Host "==> Already up to date at version $resolvedVersion." -ForegroundColor Green
}
elseif (-not $CheckOnly) {
    Write-Host "==> Updated native package version to $resolvedVersion." -ForegroundColor Green
}
