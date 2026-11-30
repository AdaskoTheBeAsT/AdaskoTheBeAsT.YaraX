[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ImagePrefix = 'adaskothebeast/yarax-api',

    [Parameter(Mandatory = $false)]
    [ValidateSet('chiseled', 'debian', 'alpine')]
    [string[]]$Tags = @('chiseled', 'debian', 'alpine'),

    [Parameter(Mandatory = $false)]
    [int]$BasePort = 18081,

    [Parameter(Mandatory = $false)]
    [string]$ExpectedRuleIdentifier = 'AdaskoTheBeAsT_YaraX_SmokeTest_Signature',

    [Parameter(Mandatory = $false)]
    [string]$MarkerPayload = 'prefix ADASKOTHEBEAST-YARAX-TEST-MARKER-7F9A3C suffix'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$expectedNativeByTag = @{
    chiseled = 'app/runtimes/linux-x64/native/libyara_x_capi.so'
    debian   = 'app/runtimes/linux-x64/native/libyara_x_capi.so'
    alpine   = 'app/runtimes/linux-musl-x64/native/libyara_x_capi.so'
}

Write-Host '=== IMAGE SIZES ===' -ForegroundColor Cyan
& docker images $ImagePrefix --format 'table {{.Repository}}:{{.Tag}}\t{{.Size}}'

Write-Host "`n=== VERIFY NATIVE BINARY ISOLATION & NON-ROOT USER ===" -ForegroundColor Cyan
foreach ($tag in $Tags) {
    $image = "${ImagePrefix}:${tag}"
    $cid = (& docker create $image).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "docker create failed for $image."
    }

    try {
        $natives = @(& docker export $cid | & tar -tf - 2>$null | Where-Object { $_ -like '*yara_x_capi*' })
        $expectedNative = $expectedNativeByTag[$tag]
        Write-Host "${tag}: $($natives -join ', ')"
        if ($natives.Count -ne 1 -or $natives[0] -ne $expectedNative) {
            throw "Expected only '$expectedNative' in $image, found: $($natives -join ', ')"
        }

        $user = (& docker inspect --format '{{.Config.User}}' $image).Trim()
        Write-Host "${tag} Config.User: $user"
        if ([string]::IsNullOrWhiteSpace($user) -or $user -eq '0' -or $user -eq 'root') {
            throw "Expected non-root Config.User for $image, found '$user'."
        }
    }
    finally {
        & docker rm -f $cid | Out-Null
    }
}

$cleanPayload = 'prefix BENIGN-CONTENT-NO-MATCH suffix'
$markerB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($markerPayload))
$cleanB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($cleanPayload))

$portOffset = 0
foreach ($tag in $Tags) {
    $image = "${ImagePrefix}:${tag}"
    $port = $BasePort + $portOffset
    $portOffset++
    $name = "yarax-verify-$tag-$port"

    Write-Host "`n=== END-TO-END HTTP CHECK: $image (port $port) ===" -ForegroundColor Cyan
    & docker rm -f $name 2>$null | Out-Null
    # Force MaxInMemoryScanBytes=16 so /api/yarax/scan spills to /app/temp under non-root UID.
    & docker run -d --name $name -p "127.0.0.1:${port}:8080" `
        -e YaraXConfiguration__MaxInMemoryScanBytes=16 `
        $image | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "docker run failed for $image."
    }

    try {
        $baseUrl = "http://127.0.0.1:$port"
        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            try {
                $r = Invoke-WebRequest -Uri "$baseUrl/readyz" -UseBasicParsing -TimeoutSec 2
                if ($r.StatusCode -eq 200) {
                    $ready = $true
                    break
                }
            }
            catch {
                Start-Sleep -Milliseconds 300
            }
        }

        if (-not $ready) {
            & docker logs $name
            throw "Container $name failed to become ready at $baseUrl/readyz."
        }

        $healthz = Invoke-WebRequest -Uri "$baseUrl/healthz" -UseBasicParsing
        $readyz = Invoke-WebRequest -Uri "$baseUrl/readyz" -UseBasicParsing
        Write-Host "GET /healthz => $($healthz.StatusCode) $($healthz.Content)"
        Write-Host "GET /readyz  => $($readyz.StatusCode) $($readyz.Content)"

        $rules = Invoke-RestMethod -Uri "$baseUrl/api/yarax/rules" -Method Get
        Write-Host "GET /api/yarax/rules => count=$($rules.ruleCount)"
        if ($rules.ruleCount -lt 1) {
            throw "Expected at least 1 loaded rule on $image."
        }

        $status = Invoke-RestMethod -Uri "$baseUrl/api/yarax/rules/status" -Method Get
        Write-Host "GET /api/yarax/rules/status => version=$($status.version), ruleCount=$($status.ruleCount), source=$($status.sourceDescription)"

        $cleanBytes = Invoke-RestMethod -Uri "$baseUrl/api/yarax/scan/bytes" -Method Post -ContentType 'application/json' -Body (@{ data = $cleanB64 } | ConvertTo-Json)
        if ($cleanBytes.isMatch) {
            throw "Expected clean bytes not to match on $image."
        }

        $hitBytes = Invoke-RestMethod -Uri "$baseUrl/api/yarax/scan/bytes" -Method Post -ContentType 'application/json' -Body (@{ data = $markerB64 } | ConvertTo-Json)
        if (-not $hitBytes.isMatch -or $hitBytes.matches[0].identifier -ne $ExpectedRuleIdentifier) {
            throw "Expected marker bytes to match '$ExpectedRuleIdentifier' on $image."
        }

        $cleanStream = Invoke-RestMethod -Uri "$baseUrl/api/yarax/scan" -Method Post -ContentType 'application/octet-stream' -Body ([Text.Encoding]::UTF8.GetBytes($cleanPayload))
        if ($cleanStream.isMatch) {
            throw "Expected clean stream not to match on $image."
        }

        $hitStream = Invoke-RestMethod -Uri "$baseUrl/api/yarax/scan" -Method Post -ContentType 'application/octet-stream' -Body ([Text.Encoding]::UTF8.GetBytes($markerPayload))
        if (-not $hitStream.isMatch -or $hitStream.matches[0].identifier -ne $ExpectedRuleIdentifier) {
            throw "Expected marker stream (temp-spill) to match '$ExpectedRuleIdentifier' on $image."
        }

        $diag = Invoke-RestMethod -Uri "$baseUrl/api/diagnostics" -Method Get
        if ($diag.faultedWorkerCount -ne 0 -or $diag.initializedWorkerCount -lt 1) {
            throw "Unhealthy worker diagnostics on ${image}: $($diag | ConvertTo-Json -Compress)"
        }

        Write-Host "PASS: $image (bytes + stream temp-spill + diagnostics)" -ForegroundColor Green
    }
    finally {
        & docker rm -f $name | Out-Null
    }
}

$roTag = if ($Tags -contains 'chiseled') { 'chiseled' } else { $Tags[0] }
$roImage = "${ImagePrefix}:${roTag}"
$roPort = $BasePort + $portOffset
$roName = "yarax-verify-ro-$roPort"
$tmpRules = Join-Path ([System.IO.Path]::GetTempPath()) "yarax-ro-rules-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Force -Path $tmpRules | Out-Null

Write-Host "`n=== READ-ONLY MOUNTED RULES CHECK ($roImage) ===" -ForegroundColor Cyan
try {
    Set-Content -Path (Join-Path $tmpRules 'custom.yar') -Value 'rule Custom_Mounted_Rule { strings: $s = "CUSTOM-MOUNT-999" condition: $s }' -NoNewline
    & docker rm -f $roName 2>$null | Out-Null
    & docker run -d --name $roName -p "127.0.0.1:${roPort}:8080" -v "${tmpRules}:/app/rules:ro" $roImage | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "docker run failed for read-only rules check on $roImage."
    }

    $baseUrl = "http://127.0.0.1:$roPort"
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "$baseUrl/readyz" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) {
                $ready = $true
                break
            }
        }
        catch {
            Start-Sleep -Milliseconds 300
        }
    }

    if (-not $ready) {
        & docker logs $roName
        throw "Read-only mounted container $roName failed to become ready."
    }

    $hit = Invoke-RestMethod -Uri "$baseUrl/api/yarax/scan" -Method Post -ContentType 'application/octet-stream' -Body ([Text.Encoding]::UTF8.GetBytes('hello CUSTOM-MOUNT-999 world'))
    if (-not $hit.isMatch -or $hit.matches[0].identifier -ne 'Custom_Mounted_Rule') {
        throw "Expected Custom_Mounted_Rule match on read-only mount ($roImage)."
    }

    Write-Host "PASS: Read-only mounted rules on $roImage" -ForegroundColor Green
}
finally {
    & docker rm -f $roName 2>$null | Out-Null
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpRules
}

Write-Host "`nALL YARA-X CONTAINER VERIFICATION CHECKS PASSED!" -ForegroundColor Green
