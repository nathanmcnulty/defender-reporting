# Shared-helper regression fragment (Normalization). Dot-sourced by Run-SharedHelperRegression.ps1; not an entrypoint.

function Test-DashboardPayloadSummaryRootScan {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-summary-scan-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    try {
        $catalog = '{"groups":["expected"],"tags":["tag"],"devices":[{"id":"device","n":"name","g":0,"t":[0]}]}'
        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        $payloads = @(
            ('{"vulnsFormat":"rows-v1","vulns":[[1,2],{"lookups":{"groups":["decoy"]}}],"other":{"nested":[1,2]},"lookups":' + $catalog + '}')
            ('{"vulnsFormat":"columns-v1","vulns":{"d":[1,2],"extra":{"lookups":{"groups":["decoy"]}}},"lookups":' + $catalog + '}')
            ('{"lookups":' + $catalog + ',"vulns":[INVALID]}')
        )
        foreach ($payload in $payloads) {
            Write-GzipTextFile -Path $payloadPath -Content $payload
            $summary = Get-DashboardPayloadSummaryJson -PayloadPath $payloadPath | ConvertFrom-Json -Depth 20
            Assert-True ($summary.filterCatalog.groups[0] -eq 'expected' -and $summary.filterCatalog.tags[0] -eq 'tag' -and $summary.filterCatalog.devices[0].id -eq 'device') 'Expected the root lookup catalog for every payload ordering.'
        }
        foreach ($invalid in @(
                '[{"lookups":{}}]', '{"vulns":[{"lookups":{}}]}', '{"vulns":[INVALID],"lookups":{}}', '{"lookups":[]}',
                '{"vulns":[1,2', '{"vulns":{"nested":[1,2]}', '{"lookups":{"groups":["g"]',
                '{"lookups":{"devices":[{"id":"device"', '{"lookups":{"devices":[{"id":"device"}]',
                '{"lookups":{"devices":[{"id":"device","unused":{"nested":[1,2'
            )) {
            Write-GzipTextFile -Path $payloadPath -Content $invalid
            $failure = $null
            try { $null = Get-DashboardPayloadSummaryJson -PayloadPath $payloadPath } catch { $failure = $_ }
            Assert-True ($null -ne $failure) 'Expected malformed input or missing root lookups to fail.'
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Test-DashboardPayloadRowCountStreaming {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-row-count-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    try {
        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        $cases = @(
            @{ Payload = '{"vulns":[]}'; Count = 0 }
            @{ Payload = '{"vulns":[[1,[2,3]],{"nested":[4,{"id":5}]},null,6]}'; Count = 4 }
            @{ Payload = '{"vulnsFormat":"columns-v1","vulns":{"extra":[[1,2]],"d":[1,null,3]}}'; Count = 3 }
        )
        foreach ($case in $cases) {
            Write-GzipTextFile -Path $payloadPath -Content $case.Payload
            Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $case.Count) 'Expected the count of top-level vulnerability entries.'
        }
        foreach ($invalid in @('{"vulns":[[1,2]', '{"vulns":[{"nested":[1,2', '{"vulnsFormat":"columns-v1","vulns":{"d":[1,2')) {
            Write-GzipTextFile -Path $payloadPath -Content $invalid
            $failure = $null
            try { $null = Get-CompressedPayloadVulnCount -Path $payloadPath } catch { $failure = $_ }
            Assert-True ($null -ne $failure) 'Expected truncated vulnerability arrays to fail.'
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Test-NormalizedPayloadCacheRejectsManifestHashMismatch {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-cache-hash-mismatch-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)

    try {
        $currentRow = Get-TestVulnRow -Id 'cache-hash-001' -CveId 'CVE-2026-0801' -SnapshotDate '2026-03-20' -Version '8.0.0'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)

        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        Write-GzipTextFile -Path $payloadPath -Content '{"lookups":{"devices":[],"cves":[]},"vulnsFormat":"rows-v1","vulns":[]}'

        $cacheEntry = Publish-NormalizedPayloadCache -BasePath $tempRoot -PayloadPath $payloadPath -VulnCount 0 -DeviceCount 0 -CveCount 0 -Quality ([PSCustomObject]@{ FirstLastSwappedCount = 0 })
        Assert-True ($null -ne $cacheEntry) 'Expected normalized payload cache publish to create an entry.'
        Assert-True ($null -ne (Get-NormalizedPayloadCacheEntry -BasePath $tempRoot)) 'Expected normalized payload cache entry to be reusable before corruption.'

        Set-Content -LiteralPath $cacheEntry.PayloadPath -Value 'corrupt' -NoNewline -Encoding utf8
        $cacheMiss = Get-NormalizedPayloadCacheEntry -BasePath $tempRoot

        $throwFailure = $null
        try {
            $null = Confirm-NormalizedPayloadManifestPayloadSha -Manifest $cacheEntry.Manifest -PayloadPath $cacheEntry.PayloadPath -ThrowOnMismatch
        }
        catch {
            $throwFailure = $_
        }

        Assert-True ($null -eq $cacheMiss) 'Expected normalized payload cache lookup to reject a payload whose bytes do not match the manifest hash.'
        Assert-True ($null -ne $throwFailure) 'Expected strict normalized payload manifest confirmation to throw on hash mismatch.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizedPayloadManifestSourceSummary {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-source-metadata-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)

    try {
        Write-GzipTextFile -Path (Get-MachineCurrentPath -BasePath $tempRoot) -Content '[{"id":"device-001"}]'
        Write-GzipTextFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Content '[{"CveId":"CVE-2026-0802"}]'
        Write-GzipTextFile -Path (Get-NvdCveCurrentPath -BasePath $tempRoot) -Content '{"records":[{"CveId":"CVE-2026-0802"}]}'

        $sourceMetadata = Get-DashboardSourceSummary `
            -BasePath $tempRoot `
            -MachineCount 1 `
            -AdvancedHuntingCveCount 2 `
            -AdvancedHuntingDeviceUserCount 3 `
            -AdvancedHuntingInventoryTupleCount 4 `
            -NvdCveCount 5 `
            -NormalizationMode 'regression-test'

        Assert-True ($sourceMetadata.Version -eq 'dashboard-source-metadata-v1') 'Expected source metadata to include a version marker.'
        Assert-True ($sourceMetadata.MachineData.RecordCount -eq 1) 'Expected source metadata to preserve machine record count.'
        Assert-True ($sourceMetadata.MachineData.Source.FileCount -eq 1) 'Expected source metadata to include machine source file summary.'
        Assert-True ($sourceMetadata.AdvancedHunting.CveCount -eq 2) 'Expected source metadata to preserve Advanced Hunting CVE count.'
        Assert-True ($sourceMetadata.AdvancedHunting.DeviceUserCount -eq 3) 'Expected source metadata to preserve Advanced Hunting device-user count.'
        Assert-True ($sourceMetadata.AdvancedHunting.InventoryTupleCount -eq 4) 'Expected source metadata to preserve Advanced Hunting inventory tuple count.'
        Assert-True ($sourceMetadata.NvdCve.RecordCount -eq 5) 'Expected source metadata to preserve NVD CVE count.'

        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        Write-GzipTextFile -Path $payloadPath -Content '{"lookups":{"devices":[],"cves":[]},"vulnsFormat":"rows-v1","vulns":[]}'

        $cacheEntry = Publish-NormalizedPayloadCache -BasePath $tempRoot -PayloadPath $payloadPath -VulnCount 0 -DeviceCount 1 -CveCount 5 -Quality ([PSCustomObject]@{ FirstLastSwappedCount = 0 }) -SourceMetadata $sourceMetadata
        Assert-True ($null -ne $cacheEntry.Manifest.SourceMetadata) 'Expected normalized payload manifest to carry source metadata.'
        Assert-True ($cacheEntry.Manifest.SourceMetadata.AdvancedHunting.DeviceUserCount -eq 3) 'Expected manifest source metadata to retain enrichment counts.'

        $htmlPath = Join-Path $tempRoot 'dashboard.html'
        Set-Content -LiteralPath $htmlPath -Value '<html></html>' -NoNewline -Encoding utf8
        $sidecarPath = Write-DashboardValidationSidecar -HtmlPath $htmlPath -PayloadManifest $cacheEntry.Manifest -DashboardPayloadSha256 $cacheEntry.Manifest.PayloadSha256 -DashboardPayloadRowCount 0
        $sidecar = Get-Content -LiteralPath $sidecarPath -Raw | ConvertFrom-Json -Depth 20

        Assert-True ($null -ne $sidecar.SourceMetadata) 'Expected validation sidecar to copy source metadata from the payload manifest.'
        Assert-True ($sidecar.SourceMetadata.NvdCve.RecordCount -eq 5) 'Expected validation sidecar source metadata to retain NVD counts.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ReadNormalizedVulnStoreRow {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-vuln-reader-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)

    try {
        $historyRow = Get-TestVulnRow -Id 'normalized-001' -CveId 'CVE-2026-0006' -SnapshotDate '2026-03-17' -Version '1.0.0'
        $currentRow = Get-TestVulnRow -Id 'normalized-001' -CveId 'CVE-2026-0006' -SnapshotDate '2026-03-19' -Version '1.0.0'
        $currentRow.RecommendedSecurityUpdate = 'KB000777'
        $currentRow.RecommendedSecurityUpdateId = 'KB000777'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)

        $normalizedRows = @(Read-NormalizedVulnStoreRow -BasePath $tempRoot)

        Assert-True ($normalizedRows.Count -eq 1) 'Expected normalized vuln reader to collapse overlapping same-Id windows from store history.'
        Assert-True ($normalizedRows[0].FirstSeenTimestamp -eq '2026-03-17') 'Expected normalized vuln reader to preserve the earliest first-seen date.'
        Assert-True ($normalizedRows[0].LastSeenTimestamp -eq '2026-03-19') 'Expected normalized vuln reader to preserve the latest last-seen date.'
        Assert-True ($normalizedRows[0].RecommendedSecurityUpdate -eq 'KB000777') 'Expected normalized vuln reader to retain the newest row metadata.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ResolveNormalizedLookupIndexListHandlesScalarAndCollectionValues {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Regression test name intentionally covers both scalar and collection values.')]
    [CmdletBinding()]
    param()

    $lookupList = [System.Collections.Generic.List[string]]::new()
    $indexMap = @{}

    $singleValueIndices = Resolve-NormalizedLookupIndexList -Values 'C:\Windows\System32\kernel32.dll' -List $lookupList -IndexMap $indexMap
    $mixedValueIndices = Resolve-NormalizedLookupIndexList -Values @('C:\Windows\System32\kernel32.dll', $null, 'HKLM\Software\Microsoft\Windows') -List $lookupList -IndexMap $indexMap
    $emptyValueIndices = Resolve-NormalizedLookupIndexList -Values @() -List $lookupList -IndexMap $indexMap

    Assert-True ($singleValueIndices.Count -eq 1) 'Expected scalar lookup input to resolve to a single lookup index.'
    Assert-True ($singleValueIndices[0] -eq 0) 'Expected the first scalar lookup input to create lookup index 0.'
    Assert-True ($mixedValueIndices.Count -eq 2) 'Expected mixed lookup input to skip nulls and keep two resolved values.'
    Assert-True ($mixedValueIndices[0] -eq 0) 'Expected repeated lookup values to reuse the existing lookup index.'
    Assert-True ($mixedValueIndices[1] -eq 1) 'Expected a new lookup value to receive the next lookup index.'
    Assert-True ($lookupList.Count -eq 2) 'Expected lookup storage to contain only the two unique non-null values.'
    Assert-True ($null -eq $emptyValueIndices) 'Expected empty lookup input to return no indices.'
}

function Test-ResolveNormalizedInventoryLookupSkipsEmptyInventoryData {
    [CmdletBinding()]
    param()

    $context = Get-NormalizationContext
    $emptyInventoryIndex = Resolve-NormalizedInventoryLookup `
        -DeviceId 'device-001' `
        -SoftwareVendor 'contoso' `
        -SoftwareName 'legacy_agent' `
        -SoftwareVersion '6.0.0' `
        -Context $context

    $inventoryKey = Get-AdvancedHuntingInventoryMatchKey -DeviceId 'device-001' -SoftwareVendor 'contoso' -SoftwareName 'legacy_agent' -SoftwareVersion '6.0.0'
    $context.AdvancedHuntingInventoryData = @{
        $inventoryKey = [PSCustomObject]@{
            ProductCodeCpe = 'cpe:/a:contoso:legacy_agent:6.0.0'
            EndOfSupportStatus = 'supported'
            EndOfSupportDate = '2027-10-01'
        }
    }

    $populatedInventoryIndex = Resolve-NormalizedInventoryLookup `
        -DeviceId 'device-001' `
        -SoftwareVendor 'contoso' `
        -SoftwareName 'legacy_agent' `
        -SoftwareVersion '6.0.0' `
        -Context $context

    $compactIdentityInventoryIndex = Resolve-NormalizedInventoryLookup `
        -DeviceId 'device-001' `
        -SoftwareIdentityKey 'contoso|legacy_agent|6.0.0' `
        -Context $context

    Assert-True ($emptyInventoryIndex -eq -1) 'Expected empty inventory data to skip normalized inventory lookup creation.'
    Assert-True ($context.Lookups.inventory.Count -eq 1) 'Expected only the populated inventory lookup to materialize in the lookup table.'
    Assert-True ($populatedInventoryIndex -eq 0) 'Expected populated inventory data to create the first normalized inventory lookup.'
    Assert-True ($compactIdentityInventoryIndex -eq $populatedInventoryIndex) 'Expected the compact software identity key to resolve the same normalized inventory lookup.'
    Assert-True ([string]$context.Lookups.inventory[0].cpe -eq 'cpe:/a:contoso:legacy_agent:6.0.0') 'Expected populated inventory lookup to preserve ProductCodeCpe.'
}

function Test-AddNormalizedCveUsesStableSeverityIndexLookup {
    [CmdletBinding()]
    param()

    $context = Get-NormalizationContext

    $highCveIndex = Add-NormalizedCve -CveId 'CVE-2026-1001' -CvssScore '9.0' -SeverityLevel 'High' -ExploitabilityLevel 'High' -CveUrl 'https://example.test/CVE-2026-1001' -CveBatchTitle 'baseline' -Context $context
    $noneCveIndex = Add-NormalizedCve -CveId 'CVE-2026-1002' -CvssScore '0.0' -SeverityLevel 'None' -ExploitabilityLevel 'Unproven' -CveUrl 'https://example.test/CVE-2026-1002' -CveBatchTitle 'baseline' -Context $context
    $unknownCveIndex = Add-NormalizedCve -CveId 'CVE-2026-1003' -CvssScore '5.0' -SeverityLevel 'Unexpected' -ExploitabilityLevel 'ProofOfConcept' -CveUrl 'https://example.test/CVE-2026-1003' -CveBatchTitle 'baseline' -Context $context

    Assert-True ($context.Lookups.cves[$highCveIndex].sv -eq 1) 'Expected High severity CVEs to serialize severity lookup index 1.'
    Assert-True ($context.Lookups.cves[$noneCveIndex].sv -eq 4) 'Expected None severity CVEs to serialize severity lookup index 4.'
    Assert-True ($context.Lookups.cves[$unknownCveIndex].sv -eq -1) 'Expected unknown severity CVEs to preserve the fallback lookup index.'
}

function Test-GetNormalizedRecordLookupHandlesScalarPathInputs {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Regression test name intentionally refers to multiple path inputs.')]
    [CmdletBinding()]
    param()

    $context = Get-NormalizationContext

    $recordLookup = Get-NormalizedRecordLookup `
        -DeviceId 'device-001' `
        -DeviceName 'device-001.contoso.com' `
        -GroupName 'Pilot' `
        -OsPlatform 'Windows10' `
        -OsVersion '10.0.26100' `
        -MachineTags @('Pilot') `
        -SoftwareVendor 'contoso' `
        -SoftwareName 'legacy_agent' `
        -RecommendationReference '' `
        -CveId 'CVE-2026-1004' `
        -CvssScore '6.5' `
        -SeverityLevel 'Medium' `
        -ExploitabilityLevel 'High' `
        -CveUrl 'https://example.test/CVE-2026-1004' `
        -CveBatchTitle 'baseline' `
        -RecommendedSecurityUpdate '' `
        -RecommendedSecurityUpdateId '' `
        -RecommendedSecurityUpdateUrl '' `
        -SoftwareVersion '6.0.0' `
        -DiskPaths 'C:\Windows\System32\kernel32.dll' `
        -RegistryPaths 'HKLM\Software\Microsoft\Windows' `
        -SecurityUpdateAvailable $false `
        -Context $context

    Assert-True ($recordLookup.ContentLookup.dp.Count -eq 1) 'Expected scalar disk path input to resolve to a single normalized lookup index.'
    Assert-True ($recordLookup.ContentLookup.dp[0] -eq 0) 'Expected scalar disk path input to create lookup index 0.'
    Assert-True ($recordLookup.ContentLookup.rp.Count -eq 1) 'Expected scalar registry path input to resolve to a single normalized lookup index.'
    Assert-True ($recordLookup.ContentLookup.rp[0] -eq 0) 'Expected scalar registry path input to create lookup index 0.'
    Assert-True ($context.Lookups.diskPaths.Count -eq 1) 'Expected scalar disk path input to materialize one disk path lookup.'
    Assert-True ($context.Lookups.regPaths.Count -eq 1) 'Expected scalar registry path input to materialize one registry path lookup.'
}

function Test-InvokeNormalizationProgressCallbackUsesCountAndHeartbeat {
    [CmdletBinding()]
    param()

    $progressEvents = [System.Collections.Generic.List[object]]::new()
    $progressState = New-NormalizationProgressState -ProgressInterval 3 -HeartbeatIntervalSeconds 60 -CheckInterval 1

    Invoke-NormalizationProgressCallback -State $progressState -Count 1 -Callback {
        param($ProgressEvent)

        $progressEvents.Add($ProgressEvent) | Out-Null
    }
    Assert-True ($progressEvents.Count -eq 0) 'Expected normalization progress callback to remain quiet before the progress interval is reached.'

    Invoke-NormalizationProgressCallback -State $progressState -Count 3 -Callback {
        param($ProgressEvent)

        $progressEvents.Add($ProgressEvent) | Out-Null
    }

    Assert-True ($progressEvents.Count -eq 1) 'Expected normalization progress callback to fire when the progress interval is reached.'
    Assert-True ([string]$progressEvents[0].Kind -eq 'progress') 'Expected normalization progress callback events to identify progress updates.'
    Assert-True ([string]$progressEvents[0].MarkerType -eq 'progress') 'Expected interval-driven normalization callback events to be labeled as progress updates.'
    Assert-True ([long]$progressEvents[0].Count -eq 3) 'Expected normalization progress callback events to carry the processed row count.'

    $heartbeatEvents = [System.Collections.Generic.List[object]]::new()
    $heartbeatState = [PSCustomObject]@{
        ProgressInterval = 100
        HeartbeatIntervalSeconds = 60
        CheckInterval = 1
        Stopwatch = [PSCustomObject]@{
            Elapsed = [TimeSpan]::FromSeconds(61)
        }
        LastHeartbeatSecond = -1
    }

    Invoke-NormalizationProgressCallback -State $heartbeatState -Count 1 -Callback {
        param($ProgressEvent)

        $heartbeatEvents.Add($ProgressEvent) | Out-Null
    }

    Assert-True ($heartbeatEvents.Count -eq 1) 'Expected normalization progress callback to emit a heartbeat event after the heartbeat interval elapses.'
    Assert-True ([string]$heartbeatEvents[0].MarkerType -eq 'heartbeat') 'Expected elapsed-time normalization callback events to be labeled as heartbeats.'
}

function Test-ConvertToNormalizedDataReportsContentStoreNormalizationPhase {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-progress-callback-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $currentRow = Get-TestVulnRow -Id 'progress-callback-001' -CveId 'CVE-2026-0999' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $historyRow = Get-TestVulnRow -Id 'progress-callback-002' -CveId 'CVE-2026-1000' -SnapshotDate '2026-03-18' -Version '1.0.1'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $events = [System.Collections.Generic.List[object]]::new()
        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{} -SkipObservedWindowMerge -NormalizationProgressCallback {
            param($ProgressEvent)

            $events.Add([PSCustomObject]@{
                Kind = [string]$ProgressEvent.Kind
                Phase = [string]$ProgressEvent.Phase
                Message = [string]$ProgressEvent.Message
                }) | Out-Null
        }

        Assert-True ($result.VulnCount -eq 2) 'Expected content-store normalization to preserve both onboarded test rows.'
        Assert-True ($events.Count -gt 0) 'Expected ConvertTo-NormalizedData to forward normalization callback events when a callback is provided.'

        $phaseNames = @($events | Where-Object { [string]$_.Kind -eq 'phase' } | ForEach-Object { [string]$_.Phase })
        Assert-True ('LoadContentStoreDeviceProfiles' -in $phaseNames) 'Expected content-store normalization to report device-profile loading through the normalization callback.'
        Assert-True ('LoadContentStoreTemplates' -in $phaseNames) 'Expected content-store normalization to report template loading through the normalization callback.'
        Assert-True ('StreamContentStoreRefs' -in $phaseNames) 'Expected content-store normalization to report ref streaming through the normalization callback.'
        Assert-True ('StreamContentStoreCurrentRefs' -in $phaseNames) 'Expected content-store normalization to split current ref streaming into its own normalization phase.'
        Assert-True ('StreamContentStoreHistoryRefs' -in $phaseNames) 'Expected content-store normalization to split history ref streaming into its own normalization phase.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataUsesStableDeviceIdFallback {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-device-key-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $first = Get-TestVulnRow -Id 'device-fallback-001' -CveId 'CVE-2026-0007' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $second = Get-TestVulnRow -Id 'device-fallback-002' -CveId 'CVE-2026-0008' -SnapshotDate '2026-03-20' -Version '1.1.0'
        $second.DeviceName = 'device01-renamed.contoso.com'
        $second.RbacGroupName = 'Pilot'
        $second.OSVersion = '10.0.99999'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($first, $second)

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{}

        Assert-True ($result.Lookups.devices.Count -eq 1) 'Expected normalization to reuse DeviceId when machine enrichment is missing.'
        Assert-True ([string]$result.Lookups.devices[0].id -eq 'device-001') 'Expected normalized device entry to keep the stable DeviceId.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataWritesExpectedRowCount {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-row-count-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $currentRow = Get-TestVulnRow -Id 'row-count-001' -CveId 'CVE-2026-0009' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $historyRow = Get-TestVulnRow -Id 'row-count-002' -CveId 'CVE-2026-0010' -SnapshotDate '2026-03-18' -Version '1.1.0'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{}

        if ($result.VulnsPath) {
            $writtenRowCount = Get-CompactVulnJsonRowCount -Path $result.VulnsPath
        }
        elseif ($result.VulnColumnPaths) {
            # Column-store format: count entries in the device-index column
            $colJson = Get-Content -Path $result.VulnColumnPaths['d'] -Raw
            $writtenRowCount = ([Newtonsoft.Json.Linq.JArray]::Parse($colJson)).Count
        }
        else {
            throw 'ConvertTo-NormalizedData returned neither VulnsPath nor VulnColumnPaths.'
        }

        Assert-True ($result.VulnCount -eq 2) 'Expected normalized data to include both current and history vulnerability rows.'
        Assert-True ($writtenRowCount -eq $result.VulnCount) 'Expected normalized vuln file row count to match the processed vulnerability count.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataWritesDirectPayload {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-direct-payload-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $currentRow = Get-TestVulnRow -Id 'direct-payload-001' -CveId 'CVE-2026-0111' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $historyRow = Get-TestVulnRow -Id 'direct-payload-002' -CveId 'CVE-2026-0112' -SnapshotDate '2026-03-18' -Version '1.1.0'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)
        Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                CveId = 'CVE-2026-0111'
                PublishedDate = '2026-03-20'
                VulnerabilityDescription = 'Direct payload filtering regression.'
                EpssScore = 0.42
                AffectedSoftware = @(
                    'contoso:legacy_agent'
                    'microsoft:windows_11'
                )
            }
        )

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -PayloadOutputPath $payloadPath -Machines @{} -AdvancedHuntingData (Read-AdvancedHuntingData -Path $tempRoot)
        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100
        $payloadCve = @($payload.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-0111' })[0]
        $payloadAffectedSoftware = @($payloadCve.as | ForEach-Object { [string]$payload.lookups.affSoftware[[int]$_] } | Sort-Object)

        Assert-True ([string]::IsNullOrWhiteSpace([string]$result.VulnsPath)) 'Expected direct payload mode not to materialize a vuln rows file.'
        Assert-True ($null -eq $result.VulnColumnPaths) 'Expected direct payload mode not to materialize vuln column files.'
        Assert-True ([string]$result.PayloadPath -eq $payloadPath) 'Expected direct payload mode to return the payload path.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $result.VulnCount) 'Expected direct payload row count to match the processed vulnerability count.'
        Assert-True ($payloadAffectedSoftware.Count -eq 1) 'Expected direct payload mode to filter affected software down to dataset vendors.'
        Assert-True ($payloadAffectedSoftware[0] -eq 'contoso:legacy_agent') 'Expected direct payload mode to preserve only matching affected software vendor entries.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataPreservesOptionalNvdFallback {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-optional-nvd-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $ahPreferredRow = Get-TestVulnRow -Id 'optional-nvd-001' -CveId 'CVE-2026-0131' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $nvdFallbackRow = Get-TestVulnRow -Id 'optional-nvd-002' -CveId 'CVE-2026-0132' -SnapshotDate '2026-03-20' -Version '1.1.0'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($ahPreferredRow, $nvdFallbackRow)
        Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                CveId = 'CVE-2026-0131'
                PublishedDate = '2026-03-19'
                VulnerabilityDescription = 'Advanced Hunting description wins.'
                EpssScore = 0.73
                AffectedSoftware = @(
                    'contoso:legacy_agent'
                    'microsoft:windows_11'
                )
            }
        )

        $nvdDocument = [PSCustomObject]@{
            records = @(
                [PSCustomObject]@{
                    CveId = 'CVE-2026-0131'
                    PublishedDate = '2026-03-10'
                    LastModifiedDate = '2026-03-22'
                    VulnerabilityDescription = 'NVD description should remain fallback only.'
                    BaseScore = 9.8
                    BaseSeverity = 'Critical'
                    Vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
                    CisaExploitAdd = '2026-03-23'
                    CisaActionDue = '2026-04-01'
                    CisaRequiredAction = 'Patch now.'
                    Weaknesses = @('CWE-79')
                }
                [PSCustomObject]@{
                    CveId = 'CVE-2026-0132'
                    PublishedDate = '2026-02-11'
                    LastModifiedDate = '2026-03-25'
                    VulnerabilityDescription = 'NVD description fills missing Advanced Hunting data.'
                    BaseScore = 7.5
                    BaseSeverity = 'High'
                    Vector = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'
                    CisaExploitAdd = '2026-03-26'
                    CisaActionDue = '2026-04-05'
                    CisaRequiredAction = 'Prioritize patching.'
                    Weaknesses = @('CWE-416', 'CWE-787')
                }
            )
        }
        Write-GzipTextFile -Path (Get-NvdCveCurrentPath -BasePath $tempRoot) -Content ($nvdDocument | ConvertTo-Json -Compress -Depth 20)

        $result = ConvertTo-NormalizedData `
            -DataPath $tempRoot `
            -VulnOutputPath $outputPath `
            -PayloadOutputPath $payloadPath `
            -Machines @{} `
            -AdvancedHuntingData (Read-AdvancedHuntingData -Path $tempRoot) `
            -NvdCveData (Read-NvdCveData -Path $tempRoot)

        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100
        $ahPreferred = @($payload.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-0131' })[0]
        $nvdFallback = @($payload.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-0132' })[0]
        $ahAffectedSoftware = @($ahPreferred.as | ForEach-Object { [string]$payload.lookups.affSoftware[[int]$_] } | Sort-Object)
        $nvdWeaknesses = @($nvdFallback.nw | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })

        Assert-True ($result.VulnCount -eq 2) 'Expected optional NVD regression test to normalize both CVEs.'
        Assert-True ([string]$ahPreferred.pd -eq '2026-03-19') 'Expected Advanced Hunting PublishedDate to win when present.'
        Assert-True ([string]$ahPreferred.desc -eq 'Advanced Hunting description wins.') 'Expected Advanced Hunting description to win when present.'
        Assert-True ([math]::Abs(([double]$ahPreferred.ep) - 0.73) -lt 0.00001) 'Expected Advanced Hunting EPSS score to be preserved.'
        Assert-True ($ahAffectedSoftware.Count -eq 1) 'Expected Advanced Hunting affected software to stay filtered to dataset vendors.'
        Assert-True ($ahAffectedSoftware[0] -eq 'contoso:legacy_agent') 'Expected filtered affected software to preserve the matching vendor entry.'
        Assert-True ([string]$ahPreferred.nlm -eq '2026-03-22') 'Expected NVD last-modified metadata to be preserved alongside Advanced Hunting fields.'
        Assert-True ([double]$ahPreferred.nbs -eq 9.8) 'Expected NVD base score to be preserved.'
        Assert-True ([string]$ahPreferred.nsv -eq 'Critical') 'Expected NVD base severity to be preserved.'

        Assert-True ([string]$nvdFallback.pd -eq '2026-02-11') 'Expected NVD PublishedDate to backfill when Advanced Hunting data is missing.'
        Assert-True ([string]$nvdFallback.desc -eq 'NVD description fills missing Advanced Hunting data.') 'Expected NVD description to backfill when Advanced Hunting data is missing.'
        Assert-True ($null -eq $nvdFallback.ep) 'Expected EPSS score to stay empty when Advanced Hunting does not provide it.'
        Assert-True ($null -eq $nvdFallback.as) 'Expected affected software to stay empty when Advanced Hunting does not provide it.'
        Assert-True ([string]$nvdFallback.nact -eq 'Prioritize patching.') 'Expected NVD-required action to be preserved.'
        Assert-True ($nvdWeaknesses.Count -eq 2) 'Expected NVD weaknesses to be preserved as an array.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataCanConsumeLookupsOnPayloadClose {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-consume-lookups-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $currentRow = Get-TestVulnRow -Id 'consume-lookups-001' -CveId 'CVE-2026-0151' -SnapshotDate '2026-03-20' -Version '2.0.0'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -PayloadOutputPath $payloadPath -Machines @{} -AdvancedHuntingData @{} -ConsumeLookupsOnPayloadClose
        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100

        Assert-True ([string]::IsNullOrWhiteSpace([string]$result.VulnsPath)) 'Expected consuming payload mode not to materialize a vuln rows file.'
        Assert-True ([string]$result.PayloadPath -eq $payloadPath) 'Expected consuming payload mode to return the payload path.'
        Assert-True ($result.LookupsConsumed -eq $true) 'Expected consuming payload mode to report that lookups were released during payload close.'
        Assert-True ($null -eq $result.Lookups) 'Expected consuming payload mode not to retain the lookup record.'
        Assert-True ($result.DeviceCount -eq 1) 'Expected consuming payload mode to preserve the device count summary.'
        Assert-True ($result.CveCount -eq 1) 'Expected consuming payload mode to preserve the CVE count summary.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $result.VulnCount) 'Expected consuming payload mode to keep the payload row count aligned with processed vulnerabilities.'
        Assert-True ($payload.lookups.devices.Count -eq 1) 'Expected consuming payload mode to still serialize device lookups into the payload.'
        Assert-True ($payload.lookups.cves.Count -eq 1) 'Expected consuming payload mode to still serialize CVE lookups into the payload.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataContentStorePathDoesNotUseLegacyDictionaryReader {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-content-store-streaming-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'
    $originalDictionaryReader = $null

    try {
        $currentRow = Get-TestVulnRow -Id 'content-store-streaming-001' -CveId 'CVE-2026-0152' -SnapshotDate '2026-03-20' -Version '2.0.0'
        $historyRow = Get-TestVulnRow -Id 'content-store-streaming-002' -CveId 'CVE-2026-0153' -SnapshotDate '2026-03-18' -Version '2.0.1'
        $streamedDeviceProfiles = @(
            [PSCustomObject]@{
                id = [string]$currentRow.DeviceId
                n = [string]$currentRow.DeviceName
                g = [string]$currentRow.RbacGroupName
                o = [string]$currentRow.OSPlatform
                ov = [string]$currentRow.OSVersion
                t = @($currentRow.MachineTags)
                ob = ($currentRow.IsOnboarded -eq $true)
            }
            [PSCustomObject]@{
                id = [string]$historyRow.DeviceId
                n = [string]$historyRow.DeviceName
                g = [string]$historyRow.RbacGroupName
                o = [string]$historyRow.OSPlatform
                ov = [string]$historyRow.OSVersion
                t = @($historyRow.MachineTags)
                ob = ($historyRow.IsOnboarded -eq $true)
            }
        )
        $streamedContentTemplates = @(
            [PSCustomObject]@{
                c = [string]$currentRow.CveId
                sv = [string]$currentRow.SoftwareVendor
                sn = [string]$currentRow.SoftwareName
                ver = [string]$currentRow.SoftwareVersion
                sev = [string]$currentRow.VulnerabilitySeverityLevel
                sc = $currentRow.CvssScore
                ex = [string]$currentRow.ExploitabilityLevel
                rr = [string]$currentRow.RecommendationReference
                ru = [string]$currentRow.RecommendedSecurityUpdate
                rid = [string]$currentRow.RecommendedSecurityUpdateId
                url = [string]$currentRow.RecommendedSecurityUpdateUrl
                ua = ($currentRow.SecurityUpdateAvailable -eq $true)
                dp = @($currentRow.DiskPaths)
                rp = @($currentRow.RegistryPaths)
                bt = [string]$currentRow.CveBatchTitle
                bu = [string]$currentRow.CveBatchUrl
            }
            [PSCustomObject]@{
                c = [string]$historyRow.CveId
                sv = [string]$historyRow.SoftwareVendor
                sn = [string]$historyRow.SoftwareName
                ver = [string]$historyRow.SoftwareVersion
                sev = [string]$historyRow.VulnerabilitySeverityLevel
                sc = $historyRow.CvssScore
                ex = [string]$historyRow.ExploitabilityLevel
                rr = [string]$historyRow.RecommendationReference
                ru = [string]$historyRow.RecommendedSecurityUpdate
                rid = [string]$historyRow.RecommendedSecurityUpdateId
                url = [string]$historyRow.RecommendedSecurityUpdateUrl
                ua = ($historyRow.SecurityUpdateAvailable -eq $true)
                dp = @($historyRow.DiskPaths)
                rp = @($historyRow.RegistryPaths)
                bt = [string]$historyRow.CveBatchTitle
                bu = [string]$historyRow.CveBatchUrl
            }
        )

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $originalDictionaryReader = ${function:Read-VulnContentDictionary}
        Set-Item -Path Function:Read-VulnContentDictionary -Value {
            param(
                [Parameter(Mandatory = $true)]
                [string]$Path
            )

            throw "ConvertTo-NormalizedData should stream the content dictionary during content-store normalization instead of calling Read-VulnContentDictionary for '$Path'."
        }

        $probeResult = Invoke-WithContentDictionaryStreamProbe -DeviceProfiles $streamedDeviceProfiles -ContentTemplates $streamedContentTemplates -Action {
            ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -PayloadOutputPath $payloadPath -Machines @{} -AdvancedHuntingData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        }
        $result = $probeResult.Result
        $probeState = $probeResult.State

        Assert-True ($result.VulnCount -eq 2) 'Expected content-store normalization to preserve both current and history rows while bypassing the legacy dictionary reader.'
        Assert-True ([string]$result.PayloadPath -eq $payloadPath) 'Expected content-store normalization to still write the direct payload output.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $result.VulnCount) 'Expected content-store streaming normalization to keep payload row count aligned with processed rows.'
        Assert-True ($probeState.FirstDeviceProfileProcessed -eq $true) 'Expected the streaming probe to observe the first content-store device profile being consumed.'
        Assert-True ($probeState.FirstContentTemplateProcessed -eq $true) 'Expected the streaming probe to observe the first content-store template being consumed.'
        Assert-True ($probeState.DeviceProfilesBuffered -eq $false) 'Expected content-store normalization to consume device profiles as they stream instead of buffering the full dictionary array first.'
        Assert-True ($probeState.ContentTemplatesBuffered -eq $false) 'Expected content-store normalization to consume content templates as they stream instead of buffering the full dictionary array first.'
    }
    finally {
        if ($null -ne $originalDictionaryReader) {
            Set-Item -Path Function:Read-VulnContentDictionary -Value $originalDictionaryReader
        }

        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataSupportsDirectMergeDeviceLookup {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-direct-merge-device-lookup-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $firstRow = Get-TestVulnRow -Id 'direct-merge-001' -CveId 'CVE-2026-0154' -SnapshotDate '2026-03-20' -Version '2.0.2'
        $secondRow = Get-TestVulnRow -Id 'direct-merge-002' -CveId 'CVE-2026-0155' -SnapshotDate '2026-03-20' -Version '2.0.3'
        $firstRow.DeviceId = 'direct-merge-device-001'
        $firstRow.DeviceName = 'direct-merge-device-001.contoso.com'
        $secondRow.DeviceId = 'direct-merge-device-002'
        $secondRow.DeviceName = 'direct-merge-device-002.contoso.com'
        $machineRows = @(
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                computerDnsName = [string]$firstRow.DeviceName
                rbacGroupName = [string]$firstRow.RbacGroupName
                osPlatform = [string]$firstRow.OSPlatform
                osVersion = [string]$firstRow.OSVersion
                machineTags = @($firstRow.MachineTags)
                lastIpAddress = '10.0.0.11'
                lastExternalIpAddress = ''
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'Medium'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-02-01'
            }
            [PSCustomObject]@{
                id = [string]$secondRow.DeviceId
                computerDnsName = [string]$secondRow.DeviceName
                rbacGroupName = [string]$secondRow.RbacGroupName
                osPlatform = [string]$secondRow.OSPlatform
                osVersion = [string]$secondRow.OSVersion
                machineTags = @($secondRow.MachineTags)
                lastIpAddress = '10.0.0.12'
                lastExternalIpAddress = ''
                healthStatus = 'Active'
                riskScore = 'Low'
                exposureLevel = 'Low'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-02-02'
            }
        )
        $deviceProfiles = @(
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                n = [string]$firstRow.DeviceName
                g = [string]$firstRow.RbacGroupName
                o = [string]$firstRow.OSPlatform
                ov = [string]$firstRow.OSVersion
                t = @($firstRow.MachineTags)
                ob = ($firstRow.IsOnboarded -eq $true)
            }
            [PSCustomObject]@{
                id = [string]$secondRow.DeviceId
                n = [string]$secondRow.DeviceName
                g = [string]$secondRow.RbacGroupName
                o = [string]$secondRow.OSPlatform
                ov = [string]$secondRow.OSVersion
                t = @($secondRow.MachineTags)
                ob = ($secondRow.IsOnboarded -eq $true)
            }
        )
        $contentTemplates = @(
            [PSCustomObject]@{
                c = [string]$firstRow.CveId
                sv = [string]$firstRow.SoftwareVendor
                sn = [string]$firstRow.SoftwareName
                ver = [string]$firstRow.SoftwareVersion
                sev = [string]$firstRow.VulnerabilitySeverityLevel
                sc = $firstRow.CvssScore
                ex = [string]$firstRow.ExploitabilityLevel
                rr = [string]$firstRow.RecommendationReference
                ru = [string]$firstRow.RecommendedSecurityUpdate
                rid = [string]$firstRow.RecommendedSecurityUpdateId
                url = [string]$firstRow.RecommendedSecurityUpdateUrl
                ua = ($firstRow.SecurityUpdateAvailable -eq $true)
                dp = @($firstRow.DiskPaths)
                rp = @($firstRow.RegistryPaths)
                bt = [string]$firstRow.CveBatchTitle
                bu = [string]$firstRow.CveBatchUrl
            }
            [PSCustomObject]@{
                c = [string]$secondRow.CveId
                sv = [string]$secondRow.SoftwareVendor
                sn = [string]$secondRow.SoftwareName
                ver = [string]$secondRow.SoftwareVersion
                sev = [string]$secondRow.VulnerabilitySeverityLevel
                sc = $secondRow.CvssScore
                ex = [string]$secondRow.ExploitabilityLevel
                rr = [string]$secondRow.RecommendationReference
                ru = [string]$secondRow.RecommendedSecurityUpdate
                rid = [string]$secondRow.RecommendedSecurityUpdateId
                url = [string]$secondRow.RecommendedSecurityUpdateUrl
                ua = ($secondRow.SecurityUpdateAvailable -eq $true)
                dp = @($secondRow.DiskPaths)
                rp = @($secondRow.RegistryPaths)
                bt = [string]$secondRow.CveBatchTitle
                bu = [string]$secondRow.CveBatchUrl
            }
        )

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($firstRow, $secondRow)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'Machines_Current.json'), ($machineRows | ConvertTo-Json -Compress -Depth 20), [System.Text.UTF8Encoding]::new($false))
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $probeResult = Invoke-WithContentDictionaryStreamProbe -DeviceProfiles $deviceProfiles -ContentTemplates $contentTemplates -Action {
            ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -PayloadOutputPath $payloadPath -Machines @{} -AdvancedHuntingData @{} -AdvancedHuntingDeviceUsers @{} -AdvancedHuntingInventoryData @{} -NvdCveData @{} -SkipObservedWindowMerge -DirectMergeDeviceLookup
        }
        $result = $probeResult.Result
        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100

        Assert-True ($result.VulnCount -eq 2) 'Expected direct-merge device lookup projection to preserve all vulnerability rows.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $result.VulnCount) 'Expected direct-merge device lookup projection to keep payload row count aligned with processed rows.'
        Assert-True ($payload.lookups.devices.Count -eq 2) 'Expected direct-merge device lookup projection to materialize both device lookups from the current-machine stream.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataDirectMergeDeviceLookupRejectsOutOfOrderMachineStream {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-direct-merge-device-order-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $firstRow = Get-TestVulnRow -Id 'direct-merge-order-001' -CveId 'CVE-2026-0156' -SnapshotDate '2026-03-20' -Version '2.0.4'
        $secondRow = Get-TestVulnRow -Id 'direct-merge-order-002' -CveId 'CVE-2026-0157' -SnapshotDate '2026-03-20' -Version '2.0.5'
        $firstRow.DeviceId = 'direct-merge-order-device-001'
        $firstRow.DeviceName = 'direct-merge-order-device-001.contoso.com'
        $secondRow.DeviceId = 'direct-merge-order-device-002'
        $secondRow.DeviceName = 'direct-merge-order-device-002.contoso.com'
        $deviceProfiles = @(
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                n = [string]$firstRow.DeviceName
                g = [string]$firstRow.RbacGroupName
                o = [string]$firstRow.OSPlatform
                ov = [string]$firstRow.OSVersion
                t = @($firstRow.MachineTags)
                ob = ($firstRow.IsOnboarded -eq $true)
            }
            [PSCustomObject]@{
                id = [string]$secondRow.DeviceId
                n = [string]$secondRow.DeviceName
                g = [string]$secondRow.RbacGroupName
                o = [string]$secondRow.OSPlatform
                ov = [string]$secondRow.OSVersion
                t = @($secondRow.MachineTags)
                ob = ($secondRow.IsOnboarded -eq $true)
            }
        )
        $contentTemplates = @(
            [PSCustomObject]@{
                c = [string]$firstRow.CveId
                sv = [string]$firstRow.SoftwareVendor
                sn = [string]$firstRow.SoftwareName
                ver = [string]$firstRow.SoftwareVersion
                sev = [string]$firstRow.VulnerabilitySeverityLevel
                sc = $firstRow.CvssScore
                ex = [string]$firstRow.ExploitabilityLevel
                rr = [string]$firstRow.RecommendationReference
                ru = [string]$firstRow.RecommendedSecurityUpdate
                rid = [string]$firstRow.RecommendedSecurityUpdateId
                url = [string]$firstRow.RecommendedSecurityUpdateUrl
                ua = ($firstRow.SecurityUpdateAvailable -eq $true)
                dp = @($firstRow.DiskPaths)
                rp = @($firstRow.RegistryPaths)
                bt = [string]$firstRow.CveBatchTitle
                bu = [string]$firstRow.CveBatchUrl
            }
            [PSCustomObject]@{
                c = [string]$secondRow.CveId
                sv = [string]$secondRow.SoftwareVendor
                sn = [string]$secondRow.SoftwareName
                ver = [string]$secondRow.SoftwareVersion
                sev = [string]$secondRow.VulnerabilitySeverityLevel
                sc = $secondRow.CvssScore
                ex = [string]$secondRow.ExploitabilityLevel
                rr = [string]$secondRow.RecommendationReference
                ru = [string]$secondRow.RecommendedSecurityUpdate
                rid = [string]$secondRow.RecommendedSecurityUpdateId
                url = [string]$secondRow.RecommendedSecurityUpdateUrl
                ua = ($secondRow.SecurityUpdateAvailable -eq $true)
                dp = @($secondRow.DiskPaths)
                rp = @($secondRow.RegistryPaths)
                bt = [string]$secondRow.CveBatchTitle
                bu = [string]$secondRow.CveBatchUrl
            }
        )
        $machineRows = @(
            [PSCustomObject]@{
                id = [string]$secondRow.DeviceId
                computerDnsName = [string]$secondRow.DeviceName
                rbacGroupName = [string]$secondRow.RbacGroupName
                osPlatform = [string]$secondRow.OSPlatform
                osVersion = [string]$secondRow.OSVersion
                machineTags = @($secondRow.MachineTags)
            }
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                computerDnsName = [string]$firstRow.DeviceName
                rbacGroupName = [string]$firstRow.RbacGroupName
                osPlatform = [string]$firstRow.OSPlatform
                osVersion = [string]$firstRow.OSVersion
                machineTags = @($firstRow.MachineTags)
            }
        )

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($firstRow, $secondRow)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'Machines_Current.json'), ($machineRows | ConvertTo-Json -Compress -Depth 20), [System.Text.UTF8Encoding]::new($false))
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $caught = $null
        try {
            $null = Invoke-WithContentDictionaryStreamProbe -DeviceProfiles $deviceProfiles -ContentTemplates $contentTemplates -Action {
                ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{} -AdvancedHuntingDeviceUsers @{} -AdvancedHuntingInventoryData @{} -NvdCveData @{} -SkipObservedWindowMerge -DirectMergeDeviceLookup
            }
        }
        catch {
            $caught = $_
        }

        Assert-True ($null -ne $caught) 'Expected direct-merge device lookup projection to fail fast when the machine stream order does not match content-store device profiles.'
        Assert-True ($caught.Exception.Message -like '*requires exact current machine order*') 'Expected direct-merge order mismatch to report the exact-order contract.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataDirectMergeDeviceLookupRejectsBlankDeviceId {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-direct-merge-blank-device-id-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $firstRow = Get-TestVulnRow -Id 'direct-merge-blank-001' -CveId 'CVE-2026-0158' -SnapshotDate '2026-03-20' -Version '2.0.6'
        $secondRow = Get-TestVulnRow -Id 'direct-merge-blank-002' -CveId 'CVE-2026-0159' -SnapshotDate '2026-03-20' -Version '2.0.7'
        $firstRow.DeviceId = 'direct-merge-blank-device-001'
        $firstRow.DeviceName = 'direct-merge-blank-device-001.contoso.com'
        $secondRow.DeviceId = ''
        $secondRow.DeviceName = 'direct-merge-blank-device-002.contoso.com'
        $deviceProfiles = @(
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                n = [string]$firstRow.DeviceName
                g = [string]$firstRow.RbacGroupName
                o = [string]$firstRow.OSPlatform
                ov = [string]$firstRow.OSVersion
                t = @($firstRow.MachineTags)
                ob = ($firstRow.IsOnboarded -eq $true)
            }
            [PSCustomObject]@{
                id = [string]$secondRow.DeviceId
                n = [string]$secondRow.DeviceName
                g = [string]$secondRow.RbacGroupName
                o = [string]$secondRow.OSPlatform
                ov = [string]$secondRow.OSVersion
                t = @($secondRow.MachineTags)
                ob = ($secondRow.IsOnboarded -eq $true)
            }
        )
        $contentTemplates = @(
            [PSCustomObject]@{
                c = [string]$firstRow.CveId
                sv = [string]$firstRow.SoftwareVendor
                sn = [string]$firstRow.SoftwareName
                ver = [string]$firstRow.SoftwareVersion
                sev = [string]$firstRow.VulnerabilitySeverityLevel
                sc = $firstRow.CvssScore
                ex = [string]$firstRow.ExploitabilityLevel
                rr = [string]$firstRow.RecommendationReference
                ru = [string]$firstRow.RecommendedSecurityUpdate
                rid = [string]$firstRow.RecommendedSecurityUpdateId
                url = [string]$firstRow.RecommendedSecurityUpdateUrl
                ua = ($firstRow.SecurityUpdateAvailable -eq $true)
                dp = @($firstRow.DiskPaths)
                rp = @($firstRow.RegistryPaths)
                bt = [string]$firstRow.CveBatchTitle
                bu = [string]$firstRow.CveBatchUrl
            }
            [PSCustomObject]@{
                c = [string]$secondRow.CveId
                sv = [string]$secondRow.SoftwareVendor
                sn = [string]$secondRow.SoftwareName
                ver = [string]$secondRow.SoftwareVersion
                sev = [string]$secondRow.VulnerabilitySeverityLevel
                sc = $secondRow.CvssScore
                ex = [string]$secondRow.ExploitabilityLevel
                rr = [string]$secondRow.RecommendationReference
                ru = [string]$secondRow.RecommendedSecurityUpdate
                rid = [string]$secondRow.RecommendedSecurityUpdateId
                url = [string]$secondRow.RecommendedSecurityUpdateUrl
                ua = ($secondRow.SecurityUpdateAvailable -eq $true)
                dp = @($secondRow.DiskPaths)
                rp = @($secondRow.RegistryPaths)
                bt = [string]$secondRow.CveBatchTitle
                bu = [string]$secondRow.CveBatchUrl
            }
        )
        $machineRows = @(
            [PSCustomObject]@{
                id = [string]$firstRow.DeviceId
                computerDnsName = [string]$firstRow.DeviceName
                rbacGroupName = [string]$firstRow.RbacGroupName
                osPlatform = [string]$firstRow.OSPlatform
                osVersion = [string]$firstRow.OSVersion
                machineTags = @($firstRow.MachineTags)
                lastIpAddress = '10.0.0.21'
                lastExternalIpAddress = ''
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'Medium'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-02-01'
            }
            [PSCustomObject]@{
                id = 'direct-merge-blank-device-002'
                computerDnsName = 'direct-merge-blank-device-002.contoso.com'
                rbacGroupName = [string]$secondRow.RbacGroupName
                osPlatform = [string]$secondRow.OSPlatform
                osVersion = [string]$secondRow.OSVersion
                machineTags = @($secondRow.MachineTags)
                lastIpAddress = '10.0.0.22'
                lastExternalIpAddress = ''
                healthStatus = 'Active'
                riskScore = 'Low'
                exposureLevel = 'Low'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-02-02'
            }
        )

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($firstRow, $secondRow)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'Machines_Current.json'), ($machineRows | ConvertTo-Json -Compress -Depth 20), [System.Text.UTF8Encoding]::new($false))
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $caught = $null
        try {
            Invoke-WithContentDictionaryStreamProbe -DeviceProfiles $deviceProfiles -ContentTemplates $contentTemplates -Action {
                ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{} -AdvancedHuntingDeviceUsers @{} -AdvancedHuntingInventoryData @{} -NvdCveData @{} -SkipObservedWindowMerge -DirectMergeDeviceLookup
            } | Out-Null
        }
        catch {
            $caught = $_
        }

        Assert-True ($null -ne $caught) 'Expected direct-merge device lookup to reject blank device IDs.'
        Assert-True ($caught.Exception.Message.Contains('requires non-empty device IDs')) 'Expected direct-merge device lookup blank device ID error to explain the exact-order requirement.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-InvokeContentStoreNormalizationReleasesTransientContextBeforePayloadClose {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-content-store-context-release-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'
    $originalWriteMemoryUsage = if (Test-Path -LiteralPath Function:\Write-MemoryUsage) {
        Get-Item -LiteralPath Function:\Write-MemoryUsage
    }
    else {
        $null
    }

    try {
        Set-Item -LiteralPath Function:\Write-MemoryUsage -Value {
            param(
                [Parameter(Mandatory = $false)]
                [string]$Label = ''
            )

            Write-Output ("mock memory usage: {0}" -f $Label)
        }

        $currentRow = Get-TestVulnRow -Id 'content-store-context-release-001' -CveId 'CVE-2026-0154' -SnapshotDate '2026-03-20' -Version '2.0.0'
        $currentRow.DeviceId = 'device-context-release-001'
        $currentRow.DeviceName = 'device-context-release-001.contoso.com'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $context = Get-NormalizationContext
        $machines = @{
            'device-context-release-001' = [PSCustomObject]@{
                id = 'device-context-release-001'
                computerDnsName = 'device-context-release-001.contoso.com'
                rbacGroupName = 'Prod'
                osPlatform = 'Windows 11'
                osVersion = '10.0.26100'
                machineTags = 'Prod'
                lastIpAddress = '10.0.0.21'
                lastExternalIpAddress = '52.0.0.21'
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'Low'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-03-01'
            }
        }
        $advancedHuntingData = @{
            'CVE-2026-0154' = @{
                PublishedDate = '2026-03-20'
                VulnerabilityDescription = 'Context release regression.'
                EpssScore = 0.18
                AffectedSoftware = @('contoso:legacy_agent')
            }
        }
        $advancedHuntingDeviceUsers = @{
            'device-context-release-001' = @('alice@contoso.com')
        }
        $advancedHuntingInventoryData = @{
            (Get-AdvancedHuntingInventoryMatchKey -DeviceId 'device-context-release-001' -SoftwareVendor 'Contoso' -SoftwareName 'Legacy Agent' -SoftwareVersion '2.0.0') = [PSCustomObject]@{
                ProductCodeCpe = 'cpe:/a:contoso:legacy_agent:2.0.0'
                EndOfSupportStatus = 'supported'
                EndOfSupportDate = '2027-12-31'
            }
        }
        $nvdCveData = @{
            'CVE-2026-0154' = [PSCustomObject]@{
                PublishedDate = '2026-03-19'
                LastModifiedDate = '2026-03-21'
                VulnerabilityDescription = 'NVD fallback metadata.'
                BaseScore = 7.1
                BaseSeverity = 'High'
                Vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'
                CisaExploitAdd = $null
                CisaActionDue = $null
                CisaRequiredAction = $null
                Weaknesses = @('CWE-416')
            }
        }

        $result = @(Invoke-ContentStoreNormalization `
            -DataPath $tempRoot `
            -VulnOutputPath $outputPath `
            -Context $context `
            -Machines $machines `
            -AdvancedHuntingData $advancedHuntingData `
            -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers `
            -AdvancedHuntingInventoryData $advancedHuntingInventoryData `
            -NvdCveData $nvdCveData `
            -PayloadOutputPath $payloadPath `
            -ConsumeLookupsOnPayloadClose)

        Assert-True ($result.Count -eq 1) 'Expected content-store normalization to suppress hosted memory diagnostics from the return pipeline.'

        $normalizationResult = $result[0]
        Assert-True ($normalizationResult.ProcessedCount -eq 1) 'Expected content-store context-release regression fixture to normalize one row.'
        Assert-True ([string]$normalizationResult.PayloadPath -eq $payloadPath) 'Expected content-store context-release regression fixture to write the direct payload output.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $normalizationResult.ProcessedCount) 'Expected content-store context-release regression payload row count to match the processed count.'
        Assert-True ($context.Machines.Count -eq 0) 'Expected content-store normalization to release machine lookups before payload close.'
        Assert-True ($context.AdvancedHuntingData.Count -eq 0) 'Expected content-store normalization to release Advanced Hunting CVE data before payload close.'
        Assert-True ($context.AdvancedHuntingDeviceUsers.Count -eq 0) 'Expected content-store normalization to release Advanced Hunting device-user data before payload close.'
        Assert-True ($context.NvdCveData.Count -eq 0) 'Expected content-store normalization to release NVD CVE data before payload close.'
        Assert-True ($context.AdvancedHuntingInventoryData.Count -eq 0) 'Expected content-store normalization to release inventory enrichment before payload close once ref streaming completes.'
    }
    finally {
        if ($null -ne $originalWriteMemoryUsage) {
            Set-Item -LiteralPath Function:\Write-MemoryUsage -Value $originalWriteMemoryUsage.ScriptBlock
        }
        elseif (Test-Path -LiteralPath Function:\Write-MemoryUsage) {
            Remove-Item -LiteralPath Function:\Write-MemoryUsage -Force -ErrorAction SilentlyContinue
        }

        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-GetNormalizedContentLookupCacheEntryOmitsInventoryIdentityWhenUnused {
    [CmdletBinding()]
    param()

    $contentLookup = [PSCustomObject]@{
        sw = 1
        cve = 2
        ver = 3
        upd = 4
        ua = 1
        dp = ,([int[]]@(5))
        rp = ,([int[]]@(6))
    }

    $withoutInventoryIdentity = @(Get-NormalizedContentLookupCacheEntry -ContentLookup $contentLookup)
    $withInventoryIdentity = @(Get-NormalizedContentLookupCacheEntry -IncludeInventoryIdentity -SoftwareInventoryIdentityKey 'Contoso|Legacy Agent|2.0.0' -ContentLookup $contentLookup)

    Assert-True ($withoutInventoryIdentity.Count -eq 7) 'Expected content lookup cache entries without inventory data to omit the extra software identity fields.'
    Assert-True ($withInventoryIdentity.Count -eq 8) 'Expected content lookup cache entries with inventory data to retain only the compact software identity key.'
    Assert-True ([string]$withInventoryIdentity[7] -eq 'Contoso|Legacy Agent|2.0.0') 'Expected inventory-aware cache entries to preserve the compact software identity key.'
}

function Test-ConvertToNormalizedDataDeduplicatesRepeatedCveLookup {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-repeat-cve-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $firstRow = Get-TestVulnRow -Id 'repeat-cve-001' -CveId 'CVE-2026-0155' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $secondRow = Get-TestVulnRow -Id 'repeat-cve-002' -CveId 'CVE-2026-0155' -SnapshotDate '2026-03-21' -Version '1.0.1'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($firstRow, $secondRow)

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -PayloadOutputPath $payloadPath -Machines @{} -AdvancedHuntingData @{}
        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100

        Assert-True ($result.VulnCount -eq 2) 'Expected repeated-CVE regression test to preserve both vulnerability rows.'
        Assert-True ($result.CveCount -eq 1) 'Expected repeated rows sharing the same CVE definition to reuse a single CVE lookup.'
        Assert-True ($payload.lookups.cves.Count -eq 1) 'Expected the payload to materialize only one CVE lookup for repeated CVE rows.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataReportsZeroOnboardedContentStoreDiagnostic {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-zero-onboarded-content-store-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $currentRow = Get-TestVulnRow -Id 'zero-onboarded-001' -CveId 'CVE-2026-0156' -SnapshotDate '2026-03-20' -Version '4.0.0'
        $currentRow.IsOnboarded = $false

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $errorMessage = $null
        try {
            $null = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines @{} -AdvancedHuntingData @{} -SkipObservedWindowMerge
            throw 'Expected zero-onboarded content-store normalization to fail with a diagnostic message.'
        }
        catch {
            $errorMessage = [string]$_.Exception.Message
        }

        Assert-True ($errorMessage -like "*No onboarded vulnerabilities were produced while normalizing content-store refs*") 'Expected zero-onboarded content-store failures to identify the content-store path.'
        Assert-True ($errorMessage -like '*device profiles 1 total/0 onboarded*') 'Expected zero-onboarded content-store failures to report device profile counts.'
        Assert-True ($errorMessage -like '*content templates 1*') 'Expected zero-onboarded content-store failures to report content template counts.'
        Assert-True ($errorMessage -like '*ob missing or false*') 'Expected zero-onboarded content-store failures to hint at compact onboarding flags.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ConvertToNormalizedDataIncludesAdvancedHuntingDeviceUserMap {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-device-users-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'

    try {
        $currentRow = Get-TestVulnRow -Id 'device-users-001' -CveId 'CVE-2026-0121' -SnapshotDate '2026-03-20' -Version '1.0.0'
        $currentRow.DeviceId = 'device-users-001'
        $currentRow.DeviceName = 'device-users-001.contoso.com'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                CveId = 'CVE-2026-0121'
                PublishedDate = '2026-03-20'
                VulnerabilityDescription = 'Device-user tooltip regression.'
                EpssScore = 0.15
                AffectedSoftware = @('contoso:legacy_agent')
            }
            [PSCustomObject]@{
                DeviceId = 'device-users-001'
                LoggedOnUsers = '[{"AccountName":"alice","DomainName":"CONTOSO"},{"UserPrincipalName":"bob@contoso.com"},{"AccountName":"alice","DomainName":"CONTOSO"}]'
                LastModifiedTime = '2026-03-20T08:30:00Z'
            }
        )

        $machines = @{
            'device-users-001' = [PSCustomObject]@{
                id = 'device-users-001'
                computerDnsName = 'device-users-001.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows 11'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = '10.0.0.21'
                lastExternalIpAddress = '52.0.0.21'
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'Medium'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-02-01'
            }
        }

        $advancedHuntingData = Read-AdvancedHuntingData -Path $tempRoot
        $advancedHuntingDeviceUsers = Read-AdvancedHuntingDeviceUserMap -Path $tempRoot
        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -Machines $machines -AdvancedHuntingData $advancedHuntingData -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers

        $device = @($result.Lookups.devices | Where-Object { $_.id -eq 'device-users-001' })[0]
        $users = @($device.m.u)

        Assert-True ($advancedHuntingDeviceUsers.Count -eq 1) 'Expected one device-user entry to be loaded from Advanced Hunting.'
        Assert-True ($users.Count -eq 2) 'Expected normalized machine info to include two unique logged-on users.'
        Assert-True ('CONTOSO\alice' -in $users) 'Expected normalized device users to include the domain-qualified account name.'
        Assert-True ('bob@contoso.com' -in $users) 'Expected normalized device users to include the user principal name.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizedPayloadPreservesSingletonLookupArray {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('singleton-lookup-arrays-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory)
    try {
        foreach ($values in @(@(), @(0), @(0, 1))) {
            foreach ($record in @(@{ t = $values }, [PSCustomObject]@{ t = $values })) {
                $actual = Get-NormalizedLookupPropertyValue -Value $record -Name 't'
                Assert-True ($actual -is [array]) 'Lookup property access must retain empty, singleton and multiple index arrays.'
                Assert-True (($actual | ConvertTo-Json -AsArray -Compress) -ceq ($values | ConvertTo-Json -AsArray -Compress)) 'Lookup property access must preserve index contents.'
            }
        }

        Copy-Item -Path (Join-Path $PSScriptRoot 'fixtures/legacy-migration/*') -Destination $tempRoot -Recurse
        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        $dashboardScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Generate-VulnerabilityDashboard.ps1'
        & $dashboardScript -DirectoryPath $tempRoot -ExportMachineData:$false -NormalizeOnly -NormalizedPayloadOutputPath $payloadPath | Out-Null
        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100 -AsHashtable
        $device = $payload.lookups.devices[0]
        Assert-True ($device.t -is [array] -and $device.t.Count -eq 1) 'Serialized singleton device tag indices must remain an array.'
        Assert-True ($payload.lookups.tags[$device.t[0]] -ceq 'Prod') 'Serialized device tag must retain its source content.'
        foreach ($cve in $payload.lookups.cves) {
            Assert-True ($cve.as -is [array] -and $cve.as.Count -eq 1) 'Serialized singleton affected-software indices must remain an array.'
            Assert-True ($payload.lookups.affSoftware[$cve.as[0]] -ceq 'Contoso: Legacy Agent') 'Serialized affected software must retain its source content.'
        }
        Assert-True ((Get-DashboardPayloadCacheVersion) -eq 'dashboard-payload-cache-v10') 'Invalidate normalized payloads after compiled normalization semantic fixes.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
    }
}

function Test-WriteCombinedPayloadGzipPreservesColumnPayload {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('combined-payload-columns-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $columnPath = Join-Path $tempRoot 'columns'
    $payloadPath = Join-Path $tempRoot 'payload.json.gz'

    try {
        $currentRow = Get-TestVulnRow -Id 'combined-columns-001' -CveId 'CVE-2026-0211' -SnapshotDate '2026-03-21' -Version '2.0.0'
        $historyRow = Get-TestVulnRow -Id 'combined-columns-002' -CveId 'CVE-2026-0212' -SnapshotDate '2026-03-19' -Version '2.1.0'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)

        $result = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $outputPath -VulnColumnDirectoryPath $columnPath -Machines @{} -AdvancedHuntingData @{}
        Write-CombinedPayloadGzip -Lookups $result.Lookups -VulnColumnPaths $result.VulnColumnPaths -OutputPath $payloadPath

        $payload = Read-GzipTextFile -Path $payloadPath | ConvertFrom-Json -Depth 100

        Assert-True ([string]::IsNullOrWhiteSpace([string]$result.VulnsPath)) 'Expected explicit column normalization not to materialize a vuln rows file.'
        Assert-True ($null -ne $result.VulnColumnPaths) 'Expected explicit column normalization to return vuln column paths.'
        Assert-True ($payload.vulnsFormat -eq 'columns-v1') 'Expected combined payload writer to preserve the columns-v1 payload format.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $payloadPath) -eq $result.VulnCount) 'Expected combined payload row count to match the processed vulnerability count.'
        Assert-True (@($payload.vulns.d).Count -eq $result.VulnCount) 'Expected device column count to match the processed vulnerability count.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizedVulnColumnCacheRebuildsPayloadWithFreshLookups {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Regression test name is intentionally plural because it validates payload rebuild behavior across cached lookup inputs.')]
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-column-cache-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $columnPath = Join-Path $tempRoot 'columns'
    $originalPayloadPath = Join-Path $tempRoot 'original-payload.json.gz'
    $reusedPayloadPath = Join-Path $tempRoot 'reused-payload.json.gz'

    try {
        $currentRow = Get-TestVulnRow -Id 'column-cache-001' -CveId 'CVE-2026-0511' -SnapshotDate '2026-03-21' -Version '6.0.0'
        $historyRow = Get-TestVulnRow -Id 'column-cache-002' -CveId 'CVE-2026-0512' -SnapshotDate '2026-03-19' -Version '6.1.0'
        $historyRow.DeviceId = 'device-002'
        $historyRow.DeviceName = 'device02.contoso.com'
        $historyRow.MachineTags = @('Pilot', 'Prod')

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)
        Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                CveId = 'CVE-2026-0511'
                PublishedDate = '2026-03-20'
                VulnerabilityDescription = 'Column cache rebuild regression.'
                EpssScore = 0.31
                AffectedSoftware = @('contoso:legacy_agent')
            }
            [PSCustomObject]@{
                CveId = 'CVE-2026-0512'
                PublishedDate = '2026-03-18'
                VulnerabilityDescription = 'Column cache rebuild regression history row.'
                EpssScore = 0.22
                AffectedSoftware = @('contoso:legacy_agent')
            }
        )

        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $advancedHuntingData = Read-AdvancedHuntingData -Path $tempRoot
        $advancedHuntingDeviceUsers = Read-AdvancedHuntingDeviceUserMap -Path $tempRoot
        $advancedHuntingInventoryData = Read-AdvancedHuntingInventoryData -Path $tempRoot
        $normalizedResult = ConvertTo-NormalizedData `
            -DataPath $tempRoot `
            -VulnOutputPath $outputPath `
            -VulnColumnDirectoryPath $columnPath `
            -Machines @{} `
            -AdvancedHuntingData $advancedHuntingData `
            -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers `
            -AdvancedHuntingInventoryData $advancedHuntingInventoryData `
            -SkipObservedWindowMerge
        Write-CombinedPayloadGzip -Lookups $normalizedResult.Lookups -VulnColumnPaths $normalizedResult.VulnColumnPaths -OutputPath $originalPayloadPath

        $cacheEntry = Publish-NormalizedVulnColumnCache `
            -BasePath $tempRoot `
            -VulnColumnPaths $normalizedResult.VulnColumnPaths `
            -VulnCount $normalizedResult.VulnCount `
            -Dates @($normalizedResult.Lookups.dates) `
            -Quality $normalizedResult.Quality `
            -SkipObservedWindowMerge `
            -InventoryTupleCount $advancedHuntingInventoryData.Count
        $restoredCacheEntry = Get-NormalizedVulnColumnCacheEntry -BasePath $tempRoot -SkipObservedWindowMerge
        $restoredLookups = Restore-ContentStoreNormalizedLookupsFromColumnCache `
            -DataPath $tempRoot `
            -Machines @{} `
            -AdvancedHuntingData $advancedHuntingData `
            -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers `
            -AdvancedHuntingInventoryData $advancedHuntingInventoryData `
            -CachedDates @($restoredCacheEntry.Manifest.Dates)
        Write-CombinedPayloadGzip -Lookups $restoredLookups.Lookups -VulnColumnPaths $restoredCacheEntry.ColumnPaths -OutputPath $reusedPayloadPath

        $originalPayloadJson = Read-GzipTextFile -Path $originalPayloadPath
        $reusedPayloadJson = Read-GzipTextFile -Path $reusedPayloadPath

        Assert-True ($null -ne $cacheEntry) 'Expected normalized vuln column cache publish to succeed.'
        Assert-True ($null -ne $restoredCacheEntry) 'Expected normalized vuln column cache retrieval to succeed.'
        Assert-True ($advancedHuntingInventoryData.Count -eq 0) 'Expected test fixture to avoid Advanced Hunting inventory tuples so column cache reuse stays valid.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $originalPayloadPath) -eq (Get-CompressedPayloadVulnCount -Path $reusedPayloadPath)) 'Expected cached column payload rebuild to preserve vulnerability row count.'
        Assert-True ($originalPayloadJson -eq $reusedPayloadJson) 'Expected cached normalized vuln columns plus rebuilt lookups to reproduce the same payload JSON.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizedVulnColumnCacheRefreshesInventoryColumn {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalized-column-cache-inventory-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $outputPath = Join-Path $tempRoot 'normalized-vulns.json'
    $columnPath = Join-Path $tempRoot 'columns'
    $refreshedColumnPath = Join-Path $tempRoot 'refreshed-columns'
    $originalPayloadPath = Join-Path $tempRoot 'original-payload.json.gz'
    $reusedPayloadPath = Join-Path $tempRoot 'reused-payload.json.gz'

    try {
        $currentRow = Get-TestVulnRow -Id 'column-cache-inventory-001' -CveId 'CVE-2026-0611' -SnapshotDate '2026-03-21' -Version '6.0.0'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)

        Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                CveId = 'CVE-2026-0611'
                PublishedDate = '2026-03-20'
                VulnerabilityDescription = 'Column cache inventory regression.'
                EpssScore = 0.31
                AffectedSoftware = @('contoso:legacy_agent')
            }
            [PSCustomObject]@{
                DeviceId = 'device-001'
                SoftwareVendor = 'contoso'
                SoftwareName = 'legacy_agent'
                SoftwareVersion = '6.0.0'
                ProductCodeCpe = 'cpe:/a:contoso:legacy_agent:6.0.0'
                EndOfSupportStatus = 'supported'
                EndOfSupportDate = '2027-10-01'
            }
        )

        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $advancedHuntingData = Read-AdvancedHuntingData -Path $tempRoot
        $advancedHuntingDeviceUsers = Read-AdvancedHuntingDeviceUserMap -Path $tempRoot
        $advancedHuntingInventoryData = Read-AdvancedHuntingInventoryData -Path $tempRoot
        $normalizedResult = ConvertTo-NormalizedData `
            -DataPath $tempRoot `
            -VulnOutputPath $outputPath `
            -VulnColumnDirectoryPath $columnPath `
            -Machines @{} `
            -AdvancedHuntingData $advancedHuntingData `
            -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers `
            -AdvancedHuntingInventoryData $advancedHuntingInventoryData `
            -SkipObservedWindowMerge
        Write-CombinedPayloadGzip -Lookups $normalizedResult.Lookups -VulnColumnPaths $normalizedResult.VulnColumnPaths -OutputPath $originalPayloadPath

        $cacheEntry = Publish-NormalizedVulnColumnCache `
            -BasePath $tempRoot `
            -VulnColumnPaths $normalizedResult.VulnColumnPaths `
            -VulnCount $normalizedResult.VulnCount `
            -Dates @($normalizedResult.Lookups.dates) `
            -Quality $normalizedResult.Quality `
            -SkipObservedWindowMerge `
            -InventoryTupleCount $advancedHuntingInventoryData.Count
        $restoredCacheEntry = Get-NormalizedVulnColumnCacheEntry -BasePath $tempRoot -SkipObservedWindowMerge
        $restoredLookups = Restore-ContentStoreNormalizedLookupsFromColumnCache `
            -DataPath $tempRoot `
            -Machines @{} `
            -AdvancedHuntingData $advancedHuntingData `
            -AdvancedHuntingDeviceUsers $advancedHuntingDeviceUsers `
            -AdvancedHuntingInventoryData $advancedHuntingInventoryData `
            -CachedDates @($restoredCacheEntry.Manifest.Dates)
        $restoredColumnPaths = Restore-NormalizedVulnColumnPathsFromCache `
            -CachedColumnPaths $restoredCacheEntry.ColumnPaths `
            -RestoredLookupsResult $restoredLookups `
            -OutputDirectoryPath $refreshedColumnPath `
            -CachedInventoryTupleCount ([int]$restoredCacheEntry.Manifest.InventoryTupleCount)
        Write-CombinedPayloadGzip -Lookups $restoredLookups.Lookups -VulnColumnPaths $restoredColumnPaths.ColumnPaths -OutputPath $reusedPayloadPath

        $originalPayloadJson = Read-GzipTextFile -Path $originalPayloadPath
        $reusedPayloadJson = Read-GzipTextFile -Path $reusedPayloadPath

        Assert-True ($null -ne $cacheEntry) 'Expected normalized vuln column cache publish to succeed for an inventory-backed fixture.'
        Assert-True ($null -ne $restoredCacheEntry) 'Expected normalized vuln column cache retrieval to succeed for an inventory-backed fixture.'
        Assert-True ($advancedHuntingInventoryData.Count -eq 1) 'Expected the inventory-backed fixture to produce one Advanced Hunting inventory tuple.'
        Assert-True ($restoredColumnPaths.RefreshedInventoryColumn -eq $true) 'Expected cached inventory column regeneration to run for an inventory-backed fixture.'
        Assert-True ($restoredLookups.Lookups.inventory.Count -eq $normalizedResult.Lookups.inventory.Count) 'Expected refreshed inventory lookups to preserve the same lookup cardinality as the original normalization.'
        Assert-True ((Get-CompressedPayloadVulnCount -Path $originalPayloadPath) -eq (Get-CompressedPayloadVulnCount -Path $reusedPayloadPath)) 'Expected refreshed inventory-column payload rebuild to preserve vulnerability row count.'
        Assert-True ($originalPayloadJson -eq $reusedPayloadJson) 'Expected cached normalized vuln columns plus refreshed inventory column to reproduce the same payload JSON.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ReadNormalizationMachineLookupMatchesCompressedMachineLookup {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('machine-tuple-reader-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)

    try {
        Write-NdjsonRecordsFile -Path (Get-MachineCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                id = 'device-live'
                computerDnsName = 'device-live.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = '10.0.0.1'
                lastExternalIpAddress = '203.0.113.10'
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'High'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-03-10'
            }
            [PSCustomObject]@{
                id = 'device-sparse'
                computerDnsName = 'device-sparse.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = $null
                lastExternalIpAddress = $null
                healthStatus = $null
                riskScore = $null
                exposureLevel = $null
                deviceValue = $null
                managedBy = $null
                isAadJoined = $null
                lastSeen = $null
                firstSeen = $null
            }
            [PSCustomObject]@{
                id = 'device-removed'
                removed = $true
                observedOn = '2026-03-20'
                stateHash = 'removed'
            }
        )

        $standardMachines = Read-MachineData -Path $tempRoot
        $compressedMachines = @{}
        foreach ($deviceId in @($standardMachines.Keys)) {
            $compressedMachines[$deviceId] = $standardMachines[$deviceId]
        }
        Compress-NormalizationMachineLookup -Machines $compressedMachines | Out-Null

        $tupleMachines = Read-NormalizationMachineLookup -Path $tempRoot

        Assert-True ($tupleMachines.Count -eq $compressedMachines.Count) 'Expected tuple-mode machine loading to preserve the same machine count as the compressed machine lookup path.'
        Assert-True ($tupleMachines.ContainsKey('device-live')) 'Expected tuple-mode machine loading to preserve populated machines.'
        Assert-True ($tupleMachines.ContainsKey('device-sparse')) 'Expected tuple-mode machine loading to retain sparse machines when extended normalization metadata is present.'
        Assert-True (-not $tupleMachines.ContainsKey('device-removed')) 'Expected tuple-mode machine loading to drop removed machines from the current lookup.'

        $expectedTuple = [object[]]$compressedMachines['device-live']
        $actualTuple = [object[]]$tupleMachines['device-live']
        Assert-True ($actualTuple -is [System.Array]) 'Expected tuple-mode machine loading to materialize array-backed normalization tuples.'
        Assert-True ($actualTuple.Length -eq $expectedTuple.Length) 'Expected tuple-mode machine loading to preserve the normalization tuple shape.'

        $expectedSparseTuple = [object[]]$compressedMachines['device-sparse']
        $actualSparseTuple = [object[]]$tupleMachines['device-sparse']
        Assert-True ($actualSparseTuple -is [System.Array]) 'Expected tuple-mode machine loading to materialize sparse machines as array-backed normalization tuples.'
        Assert-True ($actualSparseTuple.Length -eq $expectedSparseTuple.Length) 'Expected tuple-mode machine loading to preserve the sparse normalization tuple shape.'

        for ($tupleIndex = 0; $tupleIndex -lt $expectedTuple.Length; $tupleIndex++) {
            $expectedTupleValue = ConvertTo-Json -InputObject $expectedTuple[$tupleIndex] -Compress -Depth 20
            $actualTupleValue = ConvertTo-Json -InputObject $actualTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualTupleValue -eq $expectedTupleValue) "Expected tuple-mode machine loading to preserve tuple slot $tupleIndex."
        }

        for ($tupleIndex = 0; $tupleIndex -lt $expectedSparseTuple.Length; $tupleIndex++) {
            $expectedSparseTupleValue = ConvertTo-Json -InputObject $expectedSparseTuple[$tupleIndex] -Compress -Depth 20
            $actualSparseTupleValue = ConvertTo-Json -InputObject $actualSparseTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualSparseTupleValue -eq $expectedSparseTupleValue) "Expected tuple-mode machine loading to preserve sparse tuple slot $tupleIndex."
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ReadFileBackedNormalizationMachineLookupMatchesCompressedMachineLookup {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('machine-file-backed-reader-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $fileBackedMachines = $null

    try {
        Write-NdjsonRecordsFile -Path (Get-MachineCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                id = 'device-live'
                computerDnsName = 'device-live.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = '10.0.0.1'
                lastExternalIpAddress = '203.0.113.10'
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'High'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-03-10'
            }
            [PSCustomObject]@{
                id = 'device-sparse'
                computerDnsName = 'device-sparse.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = $null
                lastExternalIpAddress = $null
                healthStatus = $null
                riskScore = $null
                exposureLevel = $null
                deviceValue = $null
                managedBy = $null
                isAadJoined = $null
                lastSeen = $null
                firstSeen = $null
            }
            [PSCustomObject]@{
                id = 'device-removed'
                removed = $true
                observedOn = '2026-03-20'
                stateHash = 'removed'
            }
        )

        $standardMachines = Read-MachineData -Path $tempRoot
        $compressedMachines = @{}
        foreach ($deviceId in @($standardMachines.Keys)) {
            $compressedMachines[$deviceId] = $standardMachines[$deviceId]
        }
        Compress-NormalizationMachineLookup -Machines $compressedMachines | Out-Null

        $fileBackedMachines = Read-NormalizationMachineLookup -Path $tempRoot -FileBacked

        Assert-True (Test-FileBackedNormalizationMachineLookup -Machines $fileBackedMachines) 'Expected file-backed tuple-mode machine loading to return a file-backed lookup.'
        Assert-True ((Get-NormalizationMachineLookupCount -Machines $fileBackedMachines) -eq $compressedMachines.Count) 'Expected file-backed tuple-mode machine loading to preserve the same machine count as the compressed machine lookup path.'

        $expectedTuple = [object[]]$compressedMachines['device-live']
        $actualTuple = Read-FileBackedNormalizationMachineTuple -Machines $fileBackedMachines -DeviceId 'device-live'
        Assert-True ($actualTuple -is [System.Array]) 'Expected file-backed tuple-mode machine loading to materialize array-backed normalization tuples.'
        Assert-True ($actualTuple.Length -eq $expectedTuple.Length) 'Expected file-backed tuple-mode machine loading to preserve the normalization tuple shape.'

        $expectedSparseTuple = [object[]]$compressedMachines['device-sparse']
        $actualSparseTuple = Read-FileBackedNormalizationMachineTuple -Machines $fileBackedMachines -DeviceId 'device-sparse'
        Assert-True ($actualSparseTuple -is [System.Array]) 'Expected file-backed tuple-mode machine loading to materialize sparse machines as array-backed normalization tuples.'
        Assert-True ($actualSparseTuple.Length -eq $expectedSparseTuple.Length) 'Expected file-backed tuple-mode machine loading to preserve the sparse normalization tuple shape.'

        Assert-True ($null -eq (Read-FileBackedNormalizationMachineTuple -Machines $fileBackedMachines -DeviceId 'device-removed')) 'Expected file-backed tuple-mode machine loading to drop removed machines from the current lookup.'

        for ($tupleIndex = 0; $tupleIndex -lt $expectedTuple.Length; $tupleIndex++) {
            $expectedTupleValue = ConvertTo-Json -InputObject $expectedTuple[$tupleIndex] -Compress -Depth 20
            $actualTupleValue = ConvertTo-Json -InputObject $actualTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualTupleValue -eq $expectedTupleValue) "Expected file-backed tuple-mode machine loading to preserve tuple slot $tupleIndex."
        }

        for ($tupleIndex = 0; $tupleIndex -lt $expectedSparseTuple.Length; $tupleIndex++) {
            $expectedSparseTupleValue = ConvertTo-Json -InputObject $expectedSparseTuple[$tupleIndex] -Compress -Depth 20
            $actualSparseTupleValue = ConvertTo-Json -InputObject $actualSparseTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualSparseTupleValue -eq $expectedSparseTupleValue) "Expected file-backed tuple-mode machine loading to preserve sparse tuple slot $tupleIndex."
        }
    }
    finally {
        if ($null -ne $fileBackedMachines) {
            Remove-FileBackedNormalizationMachineLookup -Machines $fileBackedMachines
        }

        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-ReadBucketedFileBackedNormalizationMachineLookupMatchesCompressedMachineLookup {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('machine-bucketed-reader-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $bucketedMachines = $null

    try {
        Write-NdjsonRecordsFile -Path (Get-MachineCurrentPath -BasePath $tempRoot) -Records @(
            [PSCustomObject]@{
                id = 'device-live'
                computerDnsName = 'device-live.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = '10.0.0.1'
                lastExternalIpAddress = '203.0.113.10'
                healthStatus = 'Active'
                riskScore = 'Medium'
                exposureLevel = 'High'
                deviceValue = 'Normal'
                managedBy = 'Intune'
                isAadJoined = $true
                lastSeen = '2026-03-20'
                firstSeen = '2026-03-10'
            }
            [PSCustomObject]@{
                id = 'device-sparse'
                computerDnsName = 'device-sparse.contoso.com'
                rbacGroupName = 'Servers'
                osPlatform = 'Windows'
                osVersion = '10.0.22631'
                machineTags = @('Prod')
                lastIpAddress = $null
                lastExternalIpAddress = $null
                healthStatus = $null
                riskScore = $null
                exposureLevel = $null
                deviceValue = $null
                managedBy = $null
                isAadJoined = $null
                lastSeen = $null
                firstSeen = $null
            }
            [PSCustomObject]@{
                id = 'device-removed'
                removed = $true
                observedOn = '2026-03-20'
                stateHash = 'removed'
            }
        )

        $standardMachines = Read-MachineData -Path $tempRoot
        $compressedMachines = @{}
        foreach ($deviceId in @($standardMachines.Keys)) {
            $compressedMachines[$deviceId] = $standardMachines[$deviceId]
        }
        Compress-NormalizationMachineLookup -Machines $compressedMachines | Out-Null

        $bucketedMachines = Read-NormalizationMachineLookup -Path $tempRoot -FileBacked -Bucketed

        Assert-True (Test-FileBackedNormalizationMachineLookup -Machines $bucketedMachines) 'Expected bucketed file-backed tuple-mode machine loading to return a file-backed lookup.'
        Assert-True ((Get-NormalizationMachineLookupCount -Machines $bucketedMachines) -eq $compressedMachines.Count) 'Expected bucketed file-backed tuple-mode machine loading to preserve the same machine count as the compressed machine lookup path.'

        $expectedTuple = [object[]]$compressedMachines['device-live']
        $actualTuple = Read-FileBackedNormalizationMachineTuple -Machines $bucketedMachines -DeviceId 'device-live'
        Assert-True ($actualTuple -is [System.Array]) 'Expected bucketed file-backed tuple-mode machine loading to materialize array-backed normalization tuples.'
        Assert-True ($actualTuple.Length -eq $expectedTuple.Length) 'Expected bucketed file-backed tuple-mode machine loading to preserve the normalization tuple shape.'

        $expectedSparseTuple = [object[]]$compressedMachines['device-sparse']
        $actualSparseTuple = Read-FileBackedNormalizationMachineTuple -Machines $bucketedMachines -DeviceId 'device-sparse'
        Assert-True ($actualSparseTuple -is [System.Array]) 'Expected bucketed file-backed tuple-mode machine loading to materialize sparse machines as array-backed normalization tuples.'
        Assert-True ($actualSparseTuple.Length -eq $expectedSparseTuple.Length) 'Expected bucketed file-backed tuple-mode machine loading to preserve the sparse normalization tuple shape.'

        Assert-True ($null -eq (Read-FileBackedNormalizationMachineTuple -Machines $bucketedMachines -DeviceId 'device-removed')) 'Expected bucketed file-backed tuple-mode machine loading to drop removed machines from the current lookup.'

        for ($tupleIndex = 0; $tupleIndex -lt $expectedTuple.Length; $tupleIndex++) {
            $expectedTupleValue = ConvertTo-Json -InputObject $expectedTuple[$tupleIndex] -Compress -Depth 20
            $actualTupleValue = ConvertTo-Json -InputObject $actualTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualTupleValue -eq $expectedTupleValue) "Expected bucketed file-backed tuple-mode machine loading to preserve tuple slot $tupleIndex."
        }

        for ($tupleIndex = 0; $tupleIndex -lt $expectedSparseTuple.Length; $tupleIndex++) {
            $expectedSparseTupleValue = ConvertTo-Json -InputObject $expectedSparseTuple[$tupleIndex] -Compress -Depth 20
            $actualSparseTupleValue = ConvertTo-Json -InputObject $actualSparseTuple[$tupleIndex] -Compress -Depth 20
            Assert-True ($actualSparseTupleValue -eq $expectedSparseTupleValue) "Expected bucketed file-backed tuple-mode machine loading to preserve sparse tuple slot $tupleIndex."
        }
    }
    finally {
        if ($null -ne $bucketedMachines) {
            Remove-FileBackedNormalizationMachineLookup -Machines $bucketedMachines
        }

        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizationMachineTupleExtendsLegacyTuple {
    [CmdletBinding()]
    param()

    $legacyTuple = [object[]]@(
        '10.0.0.30',
        '203.0.113.30',
        'Active',
        'Medium',
        'High',
        'Normal',
        'Intune',
        $true,
        '2026-04-22T00:00:00Z',
        '2026-04-01T00:00:00Z'
    )

    $normalizationTuple = ConvertTo-NormalizationMachineTuple -Machine $legacyTuple

    Assert-True ($normalizationTuple -is [object[]]) 'Expected legacy machine tuples to normalize as an object[] array.'
    Assert-True ($normalizationTuple.Count -eq 15) 'Expected legacy machine tuples with 10 elements to be extended to 15 normalization slots.'

    foreach ($index in 0..9) {
        Assert-True ($normalizationTuple[$index] -eq $legacyTuple[$index]) ("Expected normalization tuple slot {0} to preserve the legacy tuple value." -f $index)
    }

    foreach ($index in 10..14) {
        Assert-True ($null -eq $normalizationTuple[$index]) ("Expected normalization tuple slot {0} to be null-padded for legacy tuples without expanded metadata." -f $index)
    }
}

function Test-LegacyMachineTupleFallbackPreservesProjectedRowMetadata {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Regression test name intentionally describes legacy tuple fallback behavior.')]
    [CmdletBinding()]
    param()

    $legacyMachineTuple = [object[]]@(
        '10.0.0.30',
        '203.0.113.30',
        'Active',
        'Medium',
        'High',
        'Normal',
        'Intune',
        $true,
        '2026-04-22T00:00:00Z',
        '2026-04-01T00:00:00Z'
    )

    $projection = Get-MachineProjection -Machine $legacyMachineTuple
    Assert-True ($null -eq $projection.ComputerDnsName) 'Expected legacy tuples without expanded metadata to preserve a null ComputerDnsName projection.'
    Assert-True ($null -eq $projection.OSPlatform) 'Expected legacy tuples without expanded metadata to preserve a null OSPlatform projection.'
    Assert-True ($null -eq $projection.OSVersion) 'Expected legacy tuples without expanded metadata to preserve a null OSVersion projection.'

    $context = Get-NormalizationContext
    $context.Machines['device-legacy'] = $legacyMachineTuple

    $deviceIndex = Add-NormalizedDevice `
        -DeviceId 'device-legacy' `
        -DeviceName 'legacy-device.contoso.com' `
        -GroupName 'Pilot' `
        -OsPlatform 'Windows11' `
        -OsVersion '10.0.26100' `
        -MachineTags @('Pilot') `
        -Context $context

    $deviceLookup = $context.Lookups.devices[$deviceIndex]

    Assert-True ($deviceLookup.n -eq 'legacy-device.contoso.com') 'Expected Add-NormalizedDevice to fall back to the row DeviceName when a legacy tuple has no ComputerDnsName.'
    Assert-True ($context.Lookups.groups[$deviceLookup.g] -eq 'Pilot') 'Expected Add-NormalizedDevice to fall back to the row GroupName when a legacy tuple has no RBAC group.'
    Assert-True ($context.Lookups.platforms[$deviceLookup.o] -eq 'Windows11') 'Expected Add-NormalizedDevice to fall back to the row OSPlatform when a legacy tuple has no platform metadata.'
    Assert-True ($deviceLookup.ov -eq '10.0.26100') 'Expected Add-NormalizedDevice to fall back to the row OSVersion when a legacy tuple has no OSVersion metadata.'
    Assert-True ($context.Lookups.tags[$deviceLookup.t[0]] -eq 'Pilot') 'Expected Add-NormalizedDevice to fall back to row machine tags when a legacy tuple has no tag metadata.'
    Assert-True ($deviceLookup.m.ip -eq '10.0.0.30') 'Expected Add-NormalizedDevice to preserve machine info pulled from the legacy tuple.'
}

function Test-SourceCveEnrichmentReadsExploitAvailabilityFromObjectRecord {
    [CmdletBinding()]
    param()

    $vendorSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    [void]$vendorSet.Add((Get-VendorMatchKey -Vendor 'Contoso'))

    $advancedHunting = @{
        'CVE-2026-7777' = [PSCustomObject]@{
            PublishedDate = '2026-04-14'
            VulnerabilityDescription = 'Example vulnerability description.'
            EpssScore = 0.0042
            AffectedSoftware = @('Contoso:Legacy Agent')
            IsExploitAvailable = $true
        }
    }

    $enrichment = Get-SourceCveEnrichment -CveId 'CVE-2026-7777' -AdvancedHunting $advancedHunting -NvdCveData $null -VendorSet $vendorSet

    Assert-True ($enrichment.IsExploitAvailable -eq $true) 'Expected exploit availability to be preserved for PSCustomObject-based Advanced Hunting records.'
}

function Test-WriteCombinedPayloadGzipCanConsumeColumnLookupData {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-consume-lookups-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $columnsOutputPath = Join-Path $tempRoot 'columns-normalized.json'
    $columnPath = Join-Path $tempRoot 'columns'
    $payloadPath = Join-Path $tempRoot 'columns-payload.json.gz'

    try {
        . (Join-Path $repoRoot 'build\Import-ValidationHelpers.ps1')

        $currentRow = Get-TestVulnRow -Id 'payload-consume-001' -CveId 'CVE-2026-0411' -SnapshotDate '2026-03-20' -Version '4.0.0'
        $historyRow = Get-TestVulnRow -Id 'payload-consume-002' -CveId 'CVE-2026-0412' -SnapshotDate '2026-03-18' -Version '4.1.0'
        $historyRow.DeviceId = 'device-002'
        $historyRow.DeviceName = 'device02.contoso.com'

        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($currentRow)
        [void](New-Item -Path (Get-VulnHistoryPath -BasePath $tempRoot -PeriodKey '2026Q1') -ItemType File -Force)
        Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $tempRoot -PeriodKey '2026Q1') -Records @($historyRow)

        $columnsResult = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath $columnsOutputPath -VulnColumnDirectoryPath $columnPath -Machines @{} -AdvancedHuntingData @{}
        $deviceCountBeforeConsume = @($columnsResult.Lookups.devices).Count
        $cveCountBeforeConsume = @($columnsResult.Lookups.cves).Count

        Write-CombinedPayloadGzip -Lookups $columnsResult.Lookups -VulnColumnPaths $columnsResult.VulnColumnPaths -OutputPath $payloadPath -ConsumeLookups

        $payloadSignatures = @(Read-PayloadCanonicalSignatureStream -PayloadPath $payloadPath | Sort-Object)

        Assert-True ($deviceCountBeforeConsume -gt 0) 'Expected the payload fixture to start with populated device lookups before consuming them.'
        Assert-True ($cveCountBeforeConsume -gt 0) 'Expected the payload fixture to start with populated CVE lookups before consuming them.'
        Assert-True ($payloadSignatures.Count -eq 2) 'Expected the consumed-lookups payload fixture to preserve both vulnerability rows.'
        Assert-True ($null -eq $columnsResult.Lookups.devices) 'Expected payload gzip with -ConsumeLookups to release device lookups after serialization.'
        Assert-True ($null -eq $columnsResult.Lookups.software) 'Expected payload gzip with -ConsumeLookups to release software lookups after serialization.'
        Assert-True ($null -eq $columnsResult.Lookups.cves) 'Expected payload gzip with -ConsumeLookups to release CVE lookups after serialization.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NormalizedPayloadCacheVersionPreservesSourceData {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('payload-cache-version-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)

    try {
        $currentPath = Get-VulnCurrentPath -BasePath $tempRoot
        $currentRow = Get-TestVulnRow -Id 'cache-version-001' -CveId 'CVE-2026-0803' -SnapshotDate '2026-03-20' -Version '8.0.1'
        Write-NdjsonRecordsFile -Path $currentPath -Records @($currentRow)
        $sourceSha256Before = Get-FileSha256Hex -Path $currentPath

        $cacheDirectory = Get-DashboardCacheDirectory -BasePath $tempRoot -ChildPath 'payloads' -Create
        $legacyFingerprint = ('a' * 64)
        $legacyPayloadPath = Join-Path $cacheDirectory ("payload-{0}.json.gz" -f $legacyFingerprint)
        $legacyManifestPath = Join-Path $cacheDirectory ("payload-{0}.json" -f $legacyFingerprint)
        Write-GzipTextFile -Path $legacyPayloadPath -Content '{}'
        Set-Content -LiteralPath $legacyManifestPath -Value '{}' -NoNewline -Encoding utf8

        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        Write-GzipTextFile -Path $payloadPath -Content '{"lookups":{"devices":[],"cves":[]},"vulnsFormat":"rows-v1","vulns":[]}'
        $cacheEntry = Publish-NormalizedPayloadCache -BasePath $tempRoot -PayloadPath $payloadPath -VulnCount 0 -DeviceCount 0 -CveCount 0

        $expectedVersion = Get-DashboardPayloadCacheVersion
        $expectedFingerprint = Get-FileSetFingerprint -Version $expectedVersion -Files @(Get-VulnerabilityPayloadFingerprintSourceFileSet -BasePath $tempRoot) -MetadataLines @('SkipObservedWindowMerge=False')
        Assert-True ($expectedVersion -eq 'dashboard-payload-cache-v10') 'Expected the normalization semantics change to advance the payload cache version.'
        Assert-True ($cacheEntry.Manifest.Version -eq $expectedVersion) 'Expected the payload manifest and cache fingerprint to share one version source.'
        Assert-True ($cacheEntry.Fingerprint -eq $expectedFingerprint) 'Expected the payload cache fingerprint to incorporate the current cache version.'
        Assert-True ((Test-Path -LiteralPath $currentPath -PathType Leaf) -and ((Get-FileSha256Hex -Path $currentPath) -eq $sourceSha256Before)) 'Expected replacing a stale payload cache to preserve source export bytes.'
        Assert-True ((-not (Test-Path -LiteralPath $legacyPayloadPath)) -and (-not (Test-Path -LiteralPath $legacyManifestPath))) 'Expected successful cache publication to remove stale derived payload artifacts.'
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-FunctionExecutionStatusSummaryIncludesNormalizationProgressInfo {
    [CmdletBinding()]
    param()

    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $validationScriptPath = Join-Path $repoRoot 'build\Invoke-AzureDeploymentValidation.ps1'
    Assert-True ((Test-Path -LiteralPath $validationScriptPath -PathType Leaf)) "Expected validation script at '$validationScriptPath'."

    $scriptText = Get-Content -LiteralPath $validationScriptPath -Raw
    $functionMatch = [regex]::Match($scriptText, '(?s)function Get-FunctionExecutionStatusSummaryText \{.*?\r?\n\}\r?\n\r?\nfunction Set-FunctionExecutionControlBlob')
    Assert-True ($functionMatch.Success) 'Expected validation script to contain Get-FunctionExecutionStatusSummaryText.'

    $functionDefinition = $functionMatch.Value -replace '\r?\n\r?\nfunction Set-FunctionExecutionControlBlob\z', ''
    $originalCulture = [System.Globalization.CultureInfo]::CurrentCulture
    $originalUiCulture = [System.Globalization.CultureInfo]::CurrentUICulture
    try {
        $nonEnglishCulture = [System.Globalization.CultureInfo]::GetCultureInfo('de-DE')
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $nonEnglishCulture
        [System.Threading.Thread]::CurrentThread.CurrentUICulture = $nonEnglishCulture

        $summary = & {
            . ([scriptblock]::Create($functionDefinition))

            Get-FunctionExecutionStatusSummaryText -StatusDocument ([PSCustomObject]@{
                    status = 'running'
                    stage = 'NormalizeDashboardData'
                    message = 'Streaming content-store vulnerability references into the normalized payload.'
                    pipelineArchitectureVersion = 'monolithic-v1'
                    normalizedPayloadCacheHit = $false
                    normalizedSubPhase = 'StreamContentStoreRefs'
                    normalizedRowCount = 125000
                })
        }
    }
    finally {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $originalCulture
        [System.Threading.Thread]::CurrentThread.CurrentUICulture = $originalUiCulture
    }

    Assert-True ($summary -like '*arch=monolithic-v1*') 'Expected validation status summary text to retain architecture metadata.'
    Assert-True ($summary -like '*payloadCache=miss*') 'Expected validation status summary text to retain payload-cache metadata.'
    Assert-True ($summary -like '*subphase=StreamContentStoreRefs*') 'Expected validation status summary text to surface normalization subphase metadata.'
    Assert-True ($summary -like '*rows=125,000*') 'Expected validation status summary text to surface formatted normalization row counts.'
    Assert-True ($summary -notlike '*rows=125.000*') 'Expected validation status summary text to avoid host-culture row count formatting.'
}

function Test-NormalizationExecutionPlanUsesCardinalityAndLegacyFallback {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('normalization-plan-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'synthetic-manifest.json'), '{"actualDeviceCount":50000,"contentTemplateCount":5000}', [System.Text.UTF8Encoding]::new($false))
        $safe = Get-NormalizationExecutionPlan -Path $tempRoot -DeliveryMode Dual
        Assert-True ($safe.SafeToExecute -eq $true -and $safe.DeviceLookupMode -eq 'compiled-file-backed') 'Expected the production-representative manifest to select safe compiled file-backed normalization.'
        Assert-True ($safe.EstimatedPrivateMemoryMb -eq 260) 'Expected the estimate to remain calibrated to the measured 50k-device/5k-template Azure run.'
        $safeWithoutDictionary = Get-NormalizationExecutionPlan -Path $tempRoot -CompiledPayloadSupported
        Assert-True ($safeWithoutDictionary.ContentNormalizationMode -eq 'in-process-streaming' -and $safeWithoutDictionary.EstimatedPrivateMemoryMb -eq 260) 'Expected compiled-capable callers to fall back to in-process streaming when no content dictionary exists.'

        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'synthetic-manifest.json'), '{"actualDeviceCount":50000,"contentTemplateCount":187500}', [System.Text.UTF8Encoding]::new($false))
        $bounded = Get-NormalizationExecutionPlan -Path $tempRoot
        Assert-True ($bounded.SafeToExecute -eq $true -and $bounded.ContentNormalizationMode -eq 'compiled-bounded-standard-payload') 'Expected unenriched high content cardinality to select compiled bounded normalization.'
        Assert-True ($bounded.EstimatedPrivateMemoryMb -eq 435 -and $bounded.EstimatedWorkingSetMb -eq 345.6) 'Expected high-cardinality planning estimates to use the measured compiled envelope.'
        Assert-True ($bounded.CompiledPayloadContract -eq 'high-cardinality-compact') 'Expected high-cardinality plans to keep the previously accepted compact compiled payload contract.'
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'Machines_Current.json'), '[]', [System.Text.UTF8Encoding]::new($false))
        $enriched = Get-NormalizationExecutionPlan -Path $tempRoot
        Assert-True ($enriched.SafeToExecute -eq $true -and $enriched.ContentNormalizationMode -eq 'compiled-bounded-standard-payload' -and $enriched.HasMachineInput) 'Expected enriched high content cardinality to select the enrichment-capable bounded normalizer.'

        Remove-Item -LiteralPath (Join-Path $tempRoot 'synthetic-manifest.json') -Force
        Write-GzipTextFile -Path (Get-VulnContentDictionaryPath -BasePath $tempRoot) -Content '{"version":"content-dictionary-v1","deviceProfiles":[{"id":"synthetic-device"}],"contentTemplates":[{"cveId":"CVE-2026-7001"}]}'
        $legacy = Get-NormalizationExecutionPlan -Path $tempRoot
        Assert-True ($legacy.SafeToExecute -eq $true -and $legacy.DeviceProfileCount -eq 1 -and $legacy.ContentTemplateCount -eq 1) 'Expected exact dictionary cardinalities without procedural metadata.'
        Assert-True ($legacy.ContentNormalizationMode -eq 'in-process-streaming' -and $legacy.CompiledPayloadSupported -eq $false) 'Expected callers without direct payload output to keep the in-process streaming fallback.'
        $compiledOptIn = Get-NormalizationExecutionPlan -Path $tempRoot -CompiledPayloadSupported
        Assert-True ($compiledOptIn.SafeToExecute -eq $true -and $compiledOptIn.ContentNormalizationMode -eq 'compiled-bounded-standard-payload' -and $compiledOptIn.CompiledPayloadSupported) 'Expected direct-payload callers to select the compiled bounded normalizer by default below the cardinality ceiling.'
        Assert-True ($compiledOptIn.EstimatedPrivateMemoryMb -eq 160 -and $compiledOptIn.EstimatedWorkingSetMb -eq 260) 'Expected compiled low-cardinality estimates to use the compiled envelope.'
        Assert-True ($compiledOptIn.CompiledPayloadContract -eq 'in-process-compatible' -and $null -eq $legacy.CompiledPayloadContract) 'Expected low-cardinality compiled plans to request the in-process-compatible payload contract and in-process plans to request none.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationRejectsIncompatibleMode {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-mode-guard-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'synthetic-manifest.json'), '{"actualDeviceCount":1,"contentTemplateCount":10001}', [System.Text.UTF8Encoding]::new($false))
        $payloadPath = Join-Path $tempRoot 'payload.json.gz'
        $directMergeError = $null
        try {
            [void](ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'vulns.json') -PayloadOutputPath $payloadPath -Machines @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DirectMergeDeviceLookup)
        }
        catch { $directMergeError = $_.Exception.Message }
        Assert-True ($directMergeError -like 'Experimental direct-merge device lookup requires*preloaded machine lookup*') 'Expected high-cardinality direct merge to fail with the runbook fallback guard instead of dropping machine enrichment.'
        Assert-True (-not (Test-Path -LiteralPath $payloadPath)) 'Expected incompatible direct merge to fail before publishing a payload.'

        $disabledError = $null
        try {
            [void](ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'vulns.json') -PayloadOutputPath $payloadPath -Machines @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization)
        }
        catch { $disabledError = $_.Exception.Message }
        Assert-True ($disabledError -like '*cannot be disabled for high-cardinality content*') 'Expected explicit compiled-path disablement to fail rather than be silently ignored.'
        Assert-True (-not (Test-Path -LiteralPath $payloadPath)) 'Expected incompatible normalization disablement to fail before publishing a payload.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationDeduplicatesDeviceProfile {
    [CmdletBinding()]
    param()
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-device-dedupe-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $newRow = {
            param([string]$Id, [string]$CveId, [string]$DeviceId, [string]$DeviceName, [string]$Group, [string]$OsVersion, [string[]]$Tags, [bool]$Onboarded)
            $row = Get-TestVulnRow -Id $Id -CveId $CveId -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.DeviceId = $DeviceId; $row.DeviceName = $DeviceName; $row.RbacGroupName = $Group; $row.OSVersion = $OsVersion; $row.MachineTags = @($Tags); $row.IsOnboarded = $Onboarded
            return $row
        }
        $rows = @(
            (& $newRow 'dedupe-1' 'CVE-2026-7101' 'device-dup' 'dup-first.contoso.com' 'Group A' '10.0.1' @('Prod') $true)
            (& $newRow 'dedupe-2' 'CVE-2026-7102' 'device-dup' 'dup-second.contoso.com' 'Group B' '10.0.2' @('Lab') $true)
            (& $newRow 'dedupe-3' 'CVE-2026-7103' 'device-dup' 'dup-third.contoso.com' 'Group C' '10.0.3' @('Retired') $false)
            (& $newRow 'dedupe-4' 'CVE-2026-7104' 'device-other' 'other.contoso.com' 'Group D' '10.0.4' @('Prod') $true)
            (& $newRow 'dedupe-5' 'CVE-2026-7105' '' 'no-id.contoso.com' 'Group E' '10.0.5' @('First') $true)
            (& $newRow 'dedupe-6' 'CVE-2026-7106' '' 'no-id.contoso.com' 'Group E' '10.0.5' @('Second') $true)
            (& $newRow 'dedupe-7' 'CVE-2026-7107' '' 'no-id-other.contoso.com' 'Group E' '10.0.5' @('First') $true)
        )
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $profileCount = @(Read-VulnContentDictionaryArrayEntries -Path (Get-VulnContentDictionaryPath -BasePath $tempRoot) -PropertyName 'deviceProfiles').Count
        Assert-True ($profileCount -eq 7) "Expected the synthetic content store to keep distinct device profiles for duplicate device IDs and empty-ID fallbacks, found $profileCount."
        $newMachines = { @{ 'device-dup' = [PSCustomObject]@{ computerDnsName = 'dup-machine.contoso.com'; lastIpAddress = '10.1.2.3'; lastSeen = '2026-07-12'; firstSeen = '2026-01-02' } } }

        $legacyPath = Join-Path $tempRoot 'legacy.json.gz'
        $legacy = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'legacy.json') -PayloadOutputPath $legacyPath -Machines (& $newMachines) -AdvancedHuntingData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        $compiledPath = Join-Path $tempRoot 'compiled.json.gz'
        $compiled = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'compiled.json') -PayloadOutputPath $compiledPath -Machines (& $newMachines) -AdvancedHuntingData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($compiled -is [hashtable] -and $null -ne $compiled.CompiledMemoryTelemetry) 'Expected the default direct-payload run to use the compiled bounded normalizer.'
        Assert-True ($legacy.VulnCount -eq 6 -and $compiled.VulnCount -eq 6) "Expected both paths to keep onboarded rows from duplicate profiles and drop the non-onboarded profile, got legacy=$($legacy.VulnCount) compiled=$($compiled.VulnCount)."
        Assert-True ($legacy.DeviceCount -eq 4 -and $compiled.DeviceCount -eq 4) "Expected both paths to deduplicate device lookups by device ID or empty-ID fallback key, got legacy=$($legacy.DeviceCount) compiled=$($compiled.DeviceCount)."

        & node (Join-Path $repoRoot 'tests\helpers\Assert-ExpandedPayloadParity.js') $legacyPath $compiledPath
        Assert-True ($LASTEXITCODE -eq 0) 'Expected duplicate-profile compiled and in-process payloads to have expanded row parity.'
        $legacyPayload = Read-GzipTextFile -Path $legacyPath | ConvertFrom-Json -Depth 30
        $compiledPayload = Read-GzipTextFile -Path $compiledPath | ConvertFrom-Json -Depth 30
        Assert-True (@($compiledPayload.lookups.devices).Count -eq 4 -and @($legacyPayload.lookups.devices).Count -eq 4) 'Expected four device lookup entries in both payloads.'
        Assert-True ((@($legacyPayload.vulns | ForEach-Object { $_[0] }) -join ',') -eq (@($compiledPayload.vulns | ForEach-Object { $_[0] }) -join ',')) 'Expected compiled rows to reference the same deduplicated device lookup indices as in-process rows.'
        foreach ($property in @('id', 'n', 'ov')) {
            Assert-True ((@($legacyPayload.lookups.devices | ForEach-Object { [string]$_.$property }) -join '|') -eq (@($compiledPayload.lookups.devices | ForEach-Object { [string]$_.$property }) -join '|')) "Expected first-profile-wins device lookup '$property' values to match."
        }
        foreach ($lookup in @('groups', 'platforms', 'tags')) {
            Assert-True ((@($legacyPayload.lookups.$lookup) -join '|') -eq (@($compiledPayload.lookups.$lookup) -join '|')) "Expected duplicate profiles not to intern extra '$lookup' lookup values."
        }
        $dupRows = @($compiledPayload.vulns | Where-Object { [string]$compiledPayload.lookups.devices[[int]$_[0]].id -eq 'device-dup' })
        Assert-True ($dupRows.Count -eq 2 -and @($dupRows | ForEach-Object { $_[0] } | Select-Object -Unique).Count -eq 1) 'Expected both onboarded duplicate-ID profiles to share the first device lookup.'
        Assert-True ($compiledPayload.lookups.devices[[int]$dupRows[0][0]].n -eq 'dup-machine.contoso.com' -and $compiledPayload.lookups.devices[[int]$dupRows[0][0]].m.ip -eq '10.1.2.3') 'Expected the shared duplicate-ID device lookup to keep machine enrichment.'
        $emptyIdLookups = @($compiledPayload.lookups.devices | Where-Object { [string]::IsNullOrEmpty([string]$_.id) })
        Assert-True ($emptyIdLookups.Count -eq 2) 'Expected empty-ID profiles to deduplicate by their name/group/platform/version fallback key.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}
function Invoke-CompiledVersusInProcessNormalization {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DataPath,
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$NewInventory,
        [Parameter(Mandatory = $false)][scriptblock]$NewAdvancedHunting = { @{} },
        [Parameter(Mandatory = $false)][scriptblock]$NewNvd = { @{} }
    )
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $legacyPath = Join-Path $DataPath "$Label-legacy.json.gz"
    $legacy = ConvertTo-NormalizedData -DataPath $DataPath -VulnOutputPath (Join-Path $DataPath "$Label-legacy.json") -PayloadOutputPath $legacyPath -Machines @{} -AdvancedHuntingData (& $NewAdvancedHunting) -NvdCveData (& $NewNvd) -AdvancedHuntingInventoryData (& $NewInventory) -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
    $compiledPath = Join-Path $DataPath "$Label-compiled.json.gz"
    $compiled = ConvertTo-NormalizedData -DataPath $DataPath -VulnOutputPath (Join-Path $DataPath "$Label-compiled.json") -PayloadOutputPath $compiledPath -Machines @{} -AdvancedHuntingData (& $NewAdvancedHunting) -NvdCveData (& $NewNvd) -AdvancedHuntingInventoryData (& $NewInventory) -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
    & node (Join-Path $repoRoot 'tests\helpers\Assert-ExpandedPayloadParity.js') $legacyPath $compiledPath | Out-Host
    Assert-True ($LASTEXITCODE -eq 0) "Expected $Label compiled and in-process payloads to have expanded row parity."
    return [PSCustomObject]@{
        Legacy = $legacy
        Compiled = $compiled
        LegacyPayload = Read-GzipTextFile -Path $legacyPath | ConvertFrom-Json -Depth 30
        CompiledPayload = Read-GzipTextFile -Path $compiledPath | ConvertFrom-Json -Depth 30
    }
}

function Get-NormalizedPayloadRowSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Payload)
    # Resolves each row's CVE id, severity, dates and inventory CPE so lookup ordering differences cannot hide value changes.
    return @($Payload.vulns | ForEach-Object {
            $cve = $Payload.lookups.cves[[int]$_[1]]
            $severityIndex = if ($null -ne $cve.PSObject.Properties['sv'] -and $null -ne $cve.sv) { [int]$cve.sv } else { -1 }
            $first = if ($null -ne $_[4] -and [int]$_[4] -ge 0) { [string]$Payload.lookups.dates[[int]$_[4]] } else { '' }
            $last = if ($null -ne $_[5] -and [int]$_[5] -ge 0) { [string]$Payload.lookups.dates[[int]$_[5]] } else { '' }
            $inventoryIndex = if ($_.Count -gt 10 -and $null -ne $_[10]) { [int]$_[10] } else { -1 }
            $cpe = if ($inventoryIndex -ge 0) { [string]$Payload.lookups.inventory[$inventoryIndex].cpe } else { '' }
            '{0}|{1}|{2}|{3}|{4}' -f [string]$cve.id, $(if ($severityIndex -ge 0) { [string]$Payload.lookups.severities[$severityIndex] } else { '' }), $first, $last, $cpe
        } | Sort-Object)
}

function Test-CompiledBoundedContentNormalizationKeyComparerParity {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'The tests require hashtables with explicit key comparers.')]
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-comparer-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $newRow = {
            param([string]$Id, [string]$CveId, [string]$Severity)
            $row = Get-TestVulnRow -Id $Id -CveId $CveId -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.DeviceId = 'Device-Inv'; $row.VulnerabilitySeverityLevel = $Severity
            return $row
        }
        $rows = @(
            (& $newRow 'sev-1' 'CVE-2026-7201' 'High')
            (& $newRow 'sev-2' 'CVE-2026-7202' 'high')
            (& $newRow 'sev-3' 'CVE-2026-7203' 'HIGH')
            (& $newRow 'sev-4' 'CVE-2026-7204' 'cRiTiCaL')
            (& $newRow 'sev-5' 'CVE-2026-7205' 'none')
            (& $newRow 'sev-6' 'CVE-2026-7206' 'Severe')
        )
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $inventoryRecord = { [PSCustomObject]@{ ProductCodeCpe = 'cpe:/a:contoso:legacy_agent:1.0.0'; EndOfSupportStatus = 'supported'; EndOfSupportDate = '2027-12-31' } }
        $differentCaseKey = Get-AdvancedHuntingInventoryMatchKey -DeviceId 'device-inv' -SoftwareVendor 'CONTOSO' -SoftwareName 'legacy agent' -SoftwareVersion '1.0.0'

        $default = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'default' -NewInventory { @{ $differentCaseKey = (& $inventoryRecord) } }.GetNewClosure()
        Assert-True ($default.Compiled -is [hashtable] -and $null -ne $default.Compiled.CompiledMemoryTelemetry) 'Expected the default-comparer inventory run to use the compiled bounded normalizer.'
        $legacyRows = Get-NormalizedPayloadRowSummary -Payload $default.LegacyPayload
        $compiledRows = Get-NormalizedPayloadRowSummary -Payload $default.CompiledPayload
        Assert-True (($legacyRows -join "`n") -eq ($compiledRows -join "`n")) ("Expected compiled severities and case-insensitive inventory enrichment to match in-process rows.`nlegacy:`n{0}`ncompiled:`n{1}" -f ($legacyRows -join "`n"), ($compiledRows -join "`n"))
        foreach ($expected in @('CVE-2026-7201|High|', 'CVE-2026-7202|High|', 'CVE-2026-7203|High|', 'CVE-2026-7204|Critical|', 'CVE-2026-7205|None|', 'CVE-2026-7206||')) {
            Assert-True (@($compiledRows | Where-Object { $_.StartsWith($expected, [System.StringComparison]::Ordinal) }).Count -eq 1) "Expected compiled severity mapping '$expected' to follow the case-insensitive in-process severity map."
        }
        Assert-True (@($compiledRows | Where-Object { $_.EndsWith('|cpe:/a:contoso:legacy_agent:1.0.0', [System.StringComparison]::Ordinal) }).Count -eq 6) 'Expected a differently capitalized default inventory key to enrich every row in both paths.'

        $ordinal = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'ordinal' -NewInventory { $table = [hashtable]::new([System.StringComparer]::Ordinal); $table[$differentCaseKey] = (& $inventoryRecord); $table }.GetNewClosure()
        Assert-True ($ordinal.Compiled -is [hashtable] -and $null -ne $ordinal.Compiled.CompiledMemoryTelemetry) 'Expected the ordinal-comparer inventory run to use the compiled bounded normalizer.'
        $legacyOrdinalRows = Get-NormalizedPayloadRowSummary -Payload $ordinal.LegacyPayload
        $compiledOrdinalRows = Get-NormalizedPayloadRowSummary -Payload $ordinal.CompiledPayload
        Assert-True (($legacyOrdinalRows -join "`n") -eq ($compiledOrdinalRows -join "`n")) 'Expected an ordinal inventory hashtable comparer to be preserved by the compiled path.'
        Assert-True (@($compiledOrdinalRows | Where-Object { $_.EndsWith('|cpe:/a:contoso:legacy_agent:1.0.0', [System.StringComparison]::Ordinal) }).Count -eq 0) 'Expected an ordinal inventory hashtable to keep case-sensitive lookups in both paths.'

        $unsupportedComparer = [System.Collections.Generic.EqualityComparer[object]]::Default
        $unsupportedInventory = [hashtable]::new([System.Collections.IEqualityComparer]$unsupportedComparer)
        Assert-True (-not (Test-CompiledNormalizationKeyComparerSupport -AdvancedHuntingInventoryData $unsupportedInventory)) 'Expected an unrecognized inventory key comparer to be reported as unsupported.'
        $unsupportedError = $null
        try { [void](Get-NormalizationKeyComparerDescriptor -Table $unsupportedInventory -Name 'inventory') } catch { $unsupportedError = $_.Exception }
        Assert-True ($unsupportedError -is [System.NotSupportedException]) 'Expected an unrecognized inventory key comparer to fail explicitly instead of assuming default semantics.'
        $fallbackPath = Join-Path $tempRoot 'fallback.json.gz'
        $fallback = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'fallback.json') -PayloadOutputPath $fallbackPath -Machines @{} -AdvancedHuntingData @{} -AdvancedHuntingInventoryData $unsupportedInventory -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -InformationAction SilentlyContinue
        $fallbackTelemetry = if ($fallback -is [hashtable]) { $fallback['CompiledMemoryTelemetry'] } else { $fallback.PSObject.Properties['CompiledMemoryTelemetry']?.Value }
        Assert-True ($null -eq $fallbackTelemetry -and $fallback.VulnCount -eq 6) ("Expected an unsupported inventory comparer to fall back to the in-process normalizer, got {0} with VulnCount={1}." -f $fallback.GetType().FullName, $fallback.VulnCount)
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'synthetic-manifest.json'), '{"actualDeviceCount":1,"contentTemplateCount":10001}', [System.Text.UTF8Encoding]::new($false))
        $highCardinalityError = $null
        $highCardinalityPath = Join-Path $tempRoot 'unsupported-high-cardinality.json.gz'
        try {
            [void](ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'unsupported-high-cardinality.json') -PayloadOutputPath $highCardinalityPath -Machines @{} -AdvancedHuntingData @{} -AdvancedHuntingInventoryData $unsupportedInventory -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose)
        }
        catch { $highCardinalityError = $_.Exception }
        Assert-True ($highCardinalityError -is [System.NotSupportedException] -and $highCardinalityError.Message -like '*requires compiled normalization*inventory key comparer*') 'Expected high-cardinality normalization to report the unsupported comparer instead of claiming an in-process fallback.'
        Assert-True (-not (Test-Path -LiteralPath $highCardinalityPath)) 'Expected the unsupported high-cardinality comparer to fail before publishing a payload.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Get-NormalizedPayloadCveSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Payload)
    return @($Payload.lookups.cves | ForEach-Object {
            $cve = $_
            $fields = foreach ($name in @('id', 'pd', 'desc', 'ep', 'ea', 'nlm', 'nbs', 'nsv', 'nvec', 'nact')) { $property = $cve.PSObject.Properties[$name]; if ($null -ne $property -and $null -ne $property.Value) { [string]$property.Value } else { '<null>' } }
            $fields -join '|'
        } | Sort-Object)
}

function Test-CompiledBoundedContentNormalizationCveEnrichmentComparerParity {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'The tests require hashtables with explicit key comparers.')]
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-cve-comparer-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $rows = @(
            (Get-TestVulnRow -Id 'cve-upper' -CveId 'CVE-2026-8001' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-lower' -CveId 'cve-2026-8001' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-whitespace' -CveId 'CVE-2026-8002' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-nvd-only' -CveId 'CVE-2026-8003' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-ordinal-miss' -CveId 'cve-2026-8004' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-ah-blank' -CveId 'CVE-2026-8005' -SnapshotDate '2026-07-10' -Version '1.0.0')
            (Get-TestVulnRow -Id 'cve-nvd-blank' -CveId 'CVE-2026-8006' -SnapshotDate '2026-07-10' -Version '1.0.0')
        )
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $newAh = { param([string]$PublishedDate, [string]$Description) @{ PublishedDate = $PublishedDate; VulnerabilityDescription = $Description; EpssScore = 0.25; AffectedSoftware = @(); IsExploitAvailable = $true } }
        $newNvd = { param([string]$PublishedDate, [string]$Description) @{ PublishedDate = $PublishedDate; VulnerabilityDescription = $Description; LastModifiedDate = '2026-04-04'; BaseScore = 7.5; BaseSeverity = 'HIGH'; Vector = 'CVSS:3.1/AV:N'; CisaExploitAdd = $null; CisaActionDue = $null; CisaRequiredAction = $null; Weaknesses = @('CWE-79') } }

        $ordinalAh = {
            $table = [hashtable]::new([System.StringComparer]::Ordinal)
            $table['CVE-2026-8001'] = (& $newAh '2026-01-01' 'upper-ah'); $table['cve-2026-8001'] = (& $newAh '2026-01-02' 'lower-ah')
            $table['CVE-2026-8002'] = (& $newAh '   ' ' '); $table['CVE-2026-8004'] = (& $newAh '2026-01-04' 'must-not-match'); $table['CVE-2026-8005'] = (& $newAh '' '  ')
            $table
        }.GetNewClosure()
        $defaultNvd = { @{ 'CVE-2026-8002' = (& $newNvd '2026-03-03' 'nvd-fallback'); 'cve-2026-8003' = (& $newNvd '2026-03-04' 'nvd-only'); 'CVE-2026-8006' = @{ PublishedDate = ' '; VulnerabilityDescription = ''; LastModifiedDate = ' '; BaseScore = 7.5; BaseSeverity = ''; Vector = '  '; CisaExploitAdd = $null; CisaActionDue = $null; CisaRequiredAction = ' '; Weaknesses = @() } } }.GetNewClosure()
        $ordinal = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'cve-ordinal' -NewInventory { @{} } -NewAdvancedHunting $ordinalAh -NewNvd $defaultNvd
        Assert-True ($null -ne $ordinal.Compiled.CompiledMemoryTelemetry) 'Expected the ordinal CVE enrichment run to use the compiled bounded normalizer.'
        $legacyCves = Get-NormalizedPayloadCveSummary -Payload $ordinal.LegacyPayload
        $compiledCves = Get-NormalizedPayloadCveSummary -Payload $ordinal.CompiledPayload
        Assert-True (($legacyCves -join "`n") -eq ($compiledCves -join "`n")) ("Expected compiled CVE enrichment to honor each caller comparer like the in-process path.`nlegacy:`n{0}`ncompiled:`n{1}" -f ($legacyCves -join "`n"), ($compiledCves -join "`n"))
        Assert-True ($compiledCves.Count -eq 7) 'Expected differently cased CVE IDs to remain distinct CVE lookups.'
        foreach ($expected in @('CVE-2026-8001|2026-01-01|upper-ah|', 'cve-2026-8001|2026-01-02|lower-ah|', 'CVE-2026-8002|2026-03-03|nvd-fallback|', 'CVE-2026-8003|2026-03-04|nvd-only|', 'cve-2026-8004|<null>|<null>|<null>|<null>|<null>', 'CVE-2026-8005||  |0.25|True|<null>|<null>|<null>|<null>|<null>', 'CVE-2026-8006| ||<null>|<null>| |7.5||  | ')) {
            Assert-True (@($compiledCves | Where-Object { $_.StartsWith($expected, [System.StringComparison]::Ordinal) }).Count -eq 1) ("Expected compiled CVE enrichment '{0}'; got:`n{1}" -f $expected, (($compiledCves | ForEach-Object { '[' + $_ + ']' }) -join "`n"))
        }

        $defaultAh = { @{ 'CVE-2026-8004' = (& $newAh '2026-01-05' 'default-ah') } }.GetNewClosure()
        $ordinalNvd = { $table = [hashtable]::new([System.StringComparer]::Ordinal); $table['cve-2026-8001'] = (& $newNvd '2026-03-05' 'lower-nvd'); $table['cve-2026-8003'] = (& $newNvd '2026-03-06' 'must-not-match'); $table }.GetNewClosure()
        $mixed = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'cve-mixed' -NewInventory { @{} } -NewAdvancedHunting $defaultAh -NewNvd $ordinalNvd
        $legacyMixed = Get-NormalizedPayloadCveSummary -Payload $mixed.LegacyPayload
        $compiledMixed = Get-NormalizedPayloadCveSummary -Payload $mixed.CompiledPayload
        Assert-True (($legacyMixed -join "`n") -eq ($compiledMixed -join "`n")) ("Expected mixed AH/NVD comparers to be preserved independently.`nlegacy:`n{0}`ncompiled:`n{1}" -f ($legacyMixed -join "`n"), ($compiledMixed -join "`n"))
        foreach ($expected in @('cve-2026-8004|2026-01-05|default-ah|', 'cve-2026-8001|2026-03-05|lower-nvd|', 'CVE-2026-8001|<null>|<null>|', 'CVE-2026-8003|<null>|<null>|')) {
            Assert-True (@($compiledMixed | Where-Object { $_.StartsWith($expected, [System.StringComparison]::Ordinal) }).Count -eq 1) ("Expected mixed-comparer CVE enrichment '{0}'; got:`n{1}" -f $expected, ($compiledMixed -join "`n"))
        }
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationPipeDelimitedKeyParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-pipe-key-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $first = Get-TestVulnRow -Id 'pipe-1' -CveId 'CVE-2026-8101' -SnapshotDate '2026-07-10' -Version '1.0.0'
        $first.SoftwareVendor = 'A|B'; $first.SoftwareName = 'C'
        $first.CveBatchUrl = 'https://example.invalid/u|x'; $first.CveBatchTitle = 'y'
        $first.RecommendedSecurityUpdate = 'KB|1'; $first.RecommendedSecurityUpdateId = '2'
        $second = Get-TestVulnRow -Id 'pipe-2' -CveId 'CVE-2026-8101' -SnapshotDate '2026-07-10' -Version '1.0.0'
        $second.DeviceId = 'device-002'; $second.SoftwareVendor = 'A'; $second.SoftwareName = 'B|C'
        $second.CveBatchUrl = 'https://example.invalid/u'; $second.CveBatchTitle = 'x|y'
        $second.RecommendedSecurityUpdate = 'KB'; $second.RecommendedSecurityUpdateId = '1|2'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($first, $second)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $result = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'pipe' -NewInventory { @{} }
        Assert-True ($null -ne $result.Compiled.CompiledMemoryTelemetry) 'Expected the pipe-key run to use the compiled bounded normalizer.'
        foreach ($payload in $result.LegacyPayload,$result.CompiledPayload) {
            Assert-True ($payload.lookups.software.Count -eq 2 -and $payload.lookups.cves.Count -eq 2) 'Different field tuples must not share software or CVE indexes.'
            foreach ($row in $payload.vulns) {
                $expected = if ($payload.lookups.devices[$row[0]].id -eq 'device-001') { $first } else { $second }
                $software = $payload.lookups.software[$row[2]]
                $cve = $payload.lookups.cves[$row[1]]
                Assert-True ($payload.lookups.vendors[$software.v] -ceq $expected.SoftwareVendor -and $software.n -ceq $expected.SoftwareName) 'Vendor or product changed across a pipe boundary.'
                Assert-True ($cve.u -ceq $expected.CveBatchUrl -and $payload.lookups.batchTitles[$cve.bt] -ceq $expected.CveBatchTitle) 'CVE URL or title changed across a pipe boundary.'
            }
        }
        # The in-process update index never deduplicates across templates, so expanded parity requires exact per-field update keys.
        Assert-True (@($result.CompiledPayload.lookups.updates).Count -eq 2) 'Expected pipe-containing update fields to keep their exact per-row values.'
        $legacyRows = @($result.LegacyPayload.vulns | ForEach-Object { '{0}|{1}|{2}' -f $_[0], $_[1], $_[2] })
        $compiledRows = @($result.CompiledPayload.vulns | ForEach-Object { '{0}|{1}|{2}' -f $_[0], $_[1], $_[2] })
        Assert-True ((($legacyRows | Sort-Object) -join ';') -eq (($compiledRows | Sort-Object) -join ';')) 'Expected pipe-key rows to reference the same lookup indexes in both paths.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationRequiresStagedFragment {
    [CmdletBinding()]
    param()
    Initialize-CompiledVulnContentProjector
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-required-fragments-' + [guid]::NewGuid().ToString('N'))
    try {
        $stagingParent = Join-Path $tempRoot 'staging'
        [void](New-Item -Path $stagingParent -ItemType Directory -Force)
        $invoke = {
            param([string]$StagePath)
            $telemetry = [DefenderReporting.Store.MemoryTelemetrySession]::new(0)
            try { [void][DefenderReporting.Store.BoundedContentNormalizer]::Project($StagePath, [string[]]@((Join-Path $StagePath 'refs.json.gz')), (Join-Path $StagePath 'out.json.gz'), $telemetry, $stagingParent); return $null }
            catch { $exception = $_.Exception; while ($exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $exception.InnerException) { $exception = $exception.InnerException }; return $exception }
            finally { $telemetry.Dispose() }
        }
        $newStage = {
            param([string]$Name)
            $stage = Join-Path $tempRoot $Name
            [void](New-Item -Path $stage -ItemType Directory -Force)
            foreach ($fragment in @('deviceProfiles.ndjson', 'contentTemplates.ndjson', 'machines.ndjson', 'cveEnrichment.ndjson', 'inventory.ndjson')) { [System.IO.File]::WriteAllText((Join-Path $stage $fragment), '') }
            Write-BoundedNormalizationConfiguration -StagePath $stage -AdvancedHuntingInventoryData @{} -PayloadContract 'in-process-compatible'
            return $stage
        }

        foreach ($fragment in @('machines.ndjson', 'cveEnrichment.ndjson', 'normalizationOptions.json', 'inventory.ndjson')) {
            $stage = & $newStage ('missing-' + $fragment)
            Remove-Item -LiteralPath (Join-Path $stage $fragment) -Force
            $failure = & $invoke $stage
            Assert-True ($failure -is [System.IO.InvalidDataException] -and $failure.Message.Contains("'$fragment'") -and $failure.InnerException -is [System.IO.FileNotFoundException]) ("Expected a missing staged '{0}' to fail explicitly instead of yielding empty enrichment, got: {1}" -f $fragment, $(if ($failure) { "$($failure.GetType().FullName): $($failure.Message)" } else { 'no error' }))
        }

        $lockedStage = & $newStage 'locked-machines'
        $lock = [System.IO.File]::Open((Join-Path $lockedStage 'machines.ndjson'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try { $lockedFailure = & $invoke $lockedStage }
        finally { $lock.Dispose() }
        Assert-True ($lockedFailure -is [System.IO.IOException] -and $lockedFailure -isnot [System.IO.FileNotFoundException]) ("Expected an unreadable staged machines fragment to surface its read failure, got: {0}" -f $(if ($lockedFailure) { $lockedFailure.GetType().FullName } else { 'no error' }))
        Assert-True (@(Get-ChildItem -LiteralPath $stagingParent -Force).Count -eq 0) 'Expected failed projections to remove their bounded-normalizer staging directories.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Initialize-CompiledRawPayloadParityStore {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DataPath)
    # Distinct templates share the default update and disk/registry paths; the first templates add escaping and path edge cases.
    $rows = @()
    foreach ($index in 1..3) { $row = Get-TestVulnRow -Id "raw-$index" -CveId "CVE-2026-930$index" -SnapshotDate '2026-07-10' -Version '1.0.0'; $row.DeviceId = "raw-device-$index"; $rows += $row }
    $whitespaceUpdate = Get-TestVulnRow -Id 'raw-ws-update' -CveId 'CVE-2026-9310' -SnapshotDate '2026-07-10' -Version '1.0.0'
    $whitespaceUpdate.RecommendedSecurityUpdate = '   '
    $rows += $whitespaceUpdate
    $rows[0].SoftwareName = "Ag$([char]0xEB)nt <b>&'`"\x"; $rows[0].SoftwareVendor = "Contoso$([char]0x2122)"
    $rows[0].DiskPaths = @('C:\A', 'c:\a', 'C:\A', '  ', '', "C:\$([char]0x1F)tab`t"); $rows[0].RegistryPaths = @("HK$([char]0x2028)LM", 'HK')
    $rows[1].CvssScore = 9.0; $rows[1].SoftwareName = "Emoji $([char]::ConvertFromUtf32(0x1F600))"; $rows[1].RecommendedSecurityUpdate = 'KB<1>&'
    $rows[2].CvssScore = 7.25; $rows[2].DeviceName = "d$([char]0xE9)v"; $rows[2].MachineTags = @('P<r>od', "T$([char]0x7F)")
    Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $DataPath) -Records $rows
    Publish-VulnContentStoreUnlocked -BasePath $DataPath
}

function Get-CompiledRawPayloadParityAdvancedHunting {
    [CmdletBinding()]
    param()
    return @{ 'CVE-2026-9301' = @{ PublishedDate = '2026-01-01'; VulnerabilityDescription = "d <x> & $([char]0x1F) $([char]0x2028) $([char]::ConvertFromUtf32(0x1F600)) \u `t"; EpssScore = 0.1; AffectedSoftware = @('Contoso Legacy Agent', '  ', ''); IsExploitAvailable = $false } }
}

function Get-CompiledRawPayloadParityNvd {
    [CmdletBinding()]
    param()
    return @{ 'CVE-2026-9302' = @{ PublishedDate = '2026-01-02'; VulnerabilityDescription = 'n'; LastModifiedDate = '2026-02-02'; BaseScore = 5; BaseSeverity = 'MEDIUM'; Vector = 'v'; CisaExploitAdd = $null; CisaActionDue = $null; CisaRequiredAction = $null; Weaknesses = @('CWE-1', ' ', '') } }
}

function Read-GzipBytesFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    $file = [System.IO.File]::OpenRead($Path)
    try {
        $gzip = [System.IO.Compression.GZipStream]::new($file, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $buffer = [System.IO.MemoryStream]::new()
            try {
                $gzip.CopyTo($buffer)
                return ,$buffer.ToArray()
            }
            finally { $buffer.Dispose() }
        }
        finally { $gzip.Dispose() }
    }
    finally { $file.Dispose() }
}

function Test-CompiledBoundedContentNormalizationBoundsJsonWriterBuffer {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-writer-buffer-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        Initialize-CompiledVulnContentProjector
        $path = Join-Path $tempRoot 'rows.ndjson'
        $row = '["' + ('x' * 100) + '",1,null]'
        $largeRow = '["' + ('y' * 70000) + '",2,null]'
        $rows = [string[]]@(([string[]]@($row) * 1200) + $largeRow)
        [System.IO.File]::WriteAllLines($path, $rows, [System.Text.UTF8Encoding]::new($false))
        $stream = [System.IO.MemoryStream]::new()
        try {
            $writer = [System.Text.Json.Utf8JsonWriter]::new($stream)
            try {
                $writer.WriteStartObject(); $writer.WritePropertyName('rows')
                $method = [DefenderReporting.Store.BoundedContentNormalizer].GetMethod('CopyJsonLines', [System.Reflection.BindingFlags]'NonPublic,Static')
                $arguments = [object[]]::new(2)
                $arguments[0] = $writer.PSObject.BaseObject
                $arguments[1] = $path.PSObject.BaseObject
                [void]$method.Invoke($null, $arguments)
                Assert-True ($writer.BytesPending -le 65536) 'Expected the JSON writer to flush buffered rows before the complete array is retained.'
                $writer.WriteEndObject(); $writer.Flush()
                $payload = [System.Text.Encoding]::UTF8.GetString($stream.ToArray()) | ConvertFrom-Json
                Assert-True (@($payload.rows).Count -eq 1201 -and $payload.rows[0][0] -ceq ('x' * 100) -and $payload.rows[1200][0] -ceq ('y' * 70000) -and $payload.rows[1200][1] -eq 2 -and $null -eq $payload.rows[1200][2]) 'Expected flushing to preserve every row and value, including an oversized row.'
            }
            finally { $writer.Dispose() }
        }
        finally { $stream.Dispose() }
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationRawPayloadParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-raw-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        Initialize-CompiledRawPayloadParityStore -DataPath $tempRoot
        $legacyPath = Join-Path $tempRoot 'legacy.json.gz'
        $null = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'legacy.json') -PayloadOutputPath $legacyPath -Machines @{} -AdvancedHuntingData (Get-CompiledRawPayloadParityAdvancedHunting) -NvdCveData (Get-CompiledRawPayloadParityNvd) -AdvancedHuntingInventoryData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        $compiledPath = Join-Path $tempRoot 'compiled.json.gz'
        $compiled = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'compiled.json') -PayloadOutputPath $compiledPath -Machines @{} -AdvancedHuntingData (Get-CompiledRawPayloadParityAdvancedHunting) -NvdCveData (Get-CompiledRawPayloadParityNvd) -AdvancedHuntingInventoryData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($compiled -is [hashtable] -and $null -ne $compiled.CompiledMemoryTelemetry) 'Expected the small direct-payload run to use the compiled bounded normalizer.'
        $legacyText = Read-GzipTextFile -Path $legacyPath
        $compiledText = Read-GzipTextFile -Path $compiledPath
        $legacyPayload = $legacyText | ConvertFrom-Json -Depth 30
        $compiledPayload = $compiledText | ConvertFrom-Json -Depth 30

        Assert-True ((@($legacyPayload.PSObject.Properties.Name) -join ',') -eq (@($compiledPayload.PSObject.Properties.Name) -join ',')) 'Expected compiled payload top-level property order to match the in-process payload.'
        foreach ($lookup in @($legacyPayload.lookups.PSObject.Properties.Name)) {
            $legacyLookup = ConvertTo-Json -InputObject $legacyPayload.lookups.$lookup -Depth 30 -Compress
            $compiledLookup = ConvertTo-Json -InputObject $compiledPayload.lookups.$lookup -Depth 30 -Compress
            Assert-True ($legacyLookup -ceq $compiledLookup) ("Expected compiled '{0}' lookup to match in-process order and values.`nlegacy:   {1}`ncompiled: {2}" -f $lookup, $legacyLookup, $compiledLookup)
        }
        Assert-True ((@($legacyPayload.lookups.PSObject.Properties.Name) -join ',') -eq (@($compiledPayload.lookups.PSObject.Properties.Name) -join ',')) 'Expected compiled lookup collection order to match the in-process payload.'
        for ($index = 0; $index -lt @($legacyPayload.vulns).Count; $index++) {
            $legacyRow = ConvertTo-Json -InputObject $legacyPayload.vulns[$index] -Depth 10 -Compress
            $compiledRow = ConvertTo-Json -InputObject $compiledPayload.vulns[$index] -Depth 10 -Compress
            Assert-True ($legacyRow -ceq $compiledRow) ("Expected unsorted compiled row {0} to match in-process indexes.`nlegacy:   {1}`ncompiled: {2}" -f $index, $legacyRow, $compiledRow)
        }
        Assert-True (@($compiledPayload.lookups.updates).Count -eq 4 -and @($compiledPayload.vulns | ForEach-Object { [int]$_[7] } | Select-Object -Unique).Count -eq 4) 'Expected each template, including a whitespace-only update name, to keep its own update entry like the in-process path.'
        Assert-True (@($compiledPayload.lookups.diskPaths).Count -eq 6 -and (ConvertTo-Json -InputObject $compiledPayload.vulns[0][8] -Compress) -eq '[0,1,0,2]') 'Expected disk paths to dedupe only within a template and drop whitespace entries like Get-StringArray.'
        Assert-True (@($compiledPayload.lookups.affSoftware).Count -eq 2 -and @($compiledPayload.lookups.affSoftware) -contains '  ') 'Expected whitespace AH affected-software entries to be retained like the in-process path.'
        $nvdCve = @($compiledPayload.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-9302' })[0]
        Assert-True ((@($nvdCve.nw) -join '|') -ceq 'CWE-1| |') 'Expected NVD weakness entries, including whitespace and empty strings, to be retained like the in-process path.'
        [byte[]]$legacyBytes = Read-GzipBytesFile -Path $legacyPath
        [byte[]]$compiledBytes = Read-GzipBytesFile -Path $compiledPath
        $legacyHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($legacyBytes))
        $compiledHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($compiledBytes))
        Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($legacyBytes, $compiledBytes)) ("Expected decompressed compiled payload bytes to equal the in-process payload on this small fixture (legacy SHA-256 {0}, compiled {1})." -f $legacyHash, $compiledHash)
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationNonStringPathParity {
    [CmdletBinding()]
    param()

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-path-values-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        Initialize-CompiledRawPayloadParityStore -DataPath $tempRoot
        $dictionaryPath = Get-VulnContentDictionaryPath -BasePath $tempRoot
        $dictionary = [Newtonsoft.Json.Linq.JObject]::Parse((Read-GzipTextFile -Path $dictionaryPath))
        $templates = $dictionary['contentTemplates']
        $templates[0]['dp'] = [Newtonsoft.Json.Linq.JArray]::Parse('[true,false,9.0,1e2,0,{"key":"value"},["nested"],null,"C:\\\\path","path-high-surrogate"]')
        $templates[0]['rp'] = [Newtonsoft.Json.Linq.JArray]::Parse('[false,2.5,null,"HKLM","path-low-surrogate"]')
        $templates[1]['dp'] = [Newtonsoft.Json.Linq.JValue]::new($true)
        $templates[1]['rp'] = [Newtonsoft.Json.Linq.JValue]::new(2.5)
        $templates[2]['dp'] = [Newtonsoft.Json.Linq.JObject]::Parse('{"first":"one","second":2}')
        $templates[2]['rp'] = [Newtonsoft.Json.Linq.JArray]::Parse('["2026-07-10T12:34:56Z","HKLM"]')
        $templates[3]['dp'] = [Newtonsoft.Json.Linq.JArray]::Parse('[null,"","  ","path-standalone-surrogate"]')
        $templates[3]['rp'] = [Newtonsoft.Json.Linq.JValue]::CreateNull()
        $dictionaryJson = $dictionary.ToString([Newtonsoft.Json.Formatting]::None).Replace('"path-high-surrogate"', '"\ud800"').Replace('"path-low-surrogate"', '"\udc00"').Replace('"path-standalone-surrogate"', '"\ud800"')
        # This case intentionally authors a content-only dictionary. Raw-backed
        # readers would correctly repair the modified dictionary before use.
        Remove-Item -LiteralPath (Get-VulnCurrentPath $tempRoot), (Join-Path $tempRoot $Script:VulnContentProvenanceFileName)
        Write-GzipTextFile -Path $dictionaryPath -Content $dictionaryJson

        $legacyPath = Join-Path $tempRoot 'legacy.json.gz'
        $compiledPath = Join-Path $tempRoot 'compiled.json.gz'
        $null = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'legacy.json') -PayloadOutputPath $legacyPath -Machines @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        $compiled = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'compiled.json') -PayloadOutputPath $compiledPath -Machines @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($null -ne $compiled.CompiledMemoryTelemetry) 'Expected the default compiled path to process non-string path entries.'
        $legacyPayload = (Read-GzipTextFile -Path $legacyPath) | ConvertFrom-Json -Depth 30
        $compiledPayload = (Read-GzipTextFile -Path $compiledPath) | ConvertFrom-Json -Depth 30
        $legacyPaths = ConvertTo-Json -InputObject $legacyPayload.lookups.diskPaths -Depth 20 -Compress
        $compiledPaths = ConvertTo-Json -InputObject $compiledPayload.lookups.diskPaths -Depth 20 -Compress
        Assert-True ($legacyPaths -ceq $compiledPaths) ("Expected non-string disk paths to use PowerShell conversion.`nlegacy: {0}`ncompiled: {1}" -f $legacyPaths, $compiledPaths)
        Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals((Read-GzipBytesFile -Path $legacyPath), (Read-GzipBytesFile -Path $compiledPath))) 'Expected non-string path inputs to preserve exact in-process payload bytes.'
        $compactPath = Join-Path $tempRoot 'compact.json.gz'
        $null = Invoke-BoundedContentStorePayloadProjection -DataPath $tempRoot -PayloadOutputPath $compactPath -Machines @{} -PayloadContract 'high-cardinality-compact'
        $compact = (Read-GzipTextFile -Path $compactPath) | ConvertFrom-Json -Depth 30
        Assert-True (@($compact.lookups.diskPaths) -ccontains 'true' -and @($compact.lookups.diskPaths) -ccontains '9.0' -and @($compact.lookups.diskPaths) -cnotcontains 'True') 'Expected high-cardinality path values to retain the compact contract.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationScoreParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-score-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $cases = @(
            @{ Name = 'float'; Cve = 'CVE-2026-9701'; Score = [double]9.0 }
            @{ Name = 'integer'; Cve = 'CVE-2026-9701'; Score = [long]9 }
            @{ Name = 'numeric-string'; Cve = 'CVE-2026-9701'; Score = '9.0' }
            @{ Name = 'text'; Cve = 'CVE-2026-9702'; Score = 'unscored' }
            @{ Name = 'null'; Cve = 'CVE-2026-9703'; Score = $null }
            @{ Name = 'exponent'; Cve = 'CVE-2026-9704'; Score = [double]0.0000001 }
            @{ Name = 'boolean'; Cve = 'CVE-2026-9705'; Score = $true }
            @{ Name = 'large-integer'; Cve = 'CVE-2026-9706'; Score = [bigint]::Parse('123456789012345678901234567890') }
        )
        $rows = foreach ($case in $cases) {
            $row = Get-TestVulnRow -Id ("score-" + $case.Name) -CveId $case.Cve -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.DeviceId = "device-$($case.Name)"
            $row.SoftwareName = "software-$($case.Name)"
            $row.CvssScore = $case.Score
            $row
        }
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $result = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'scores' -NewInventory { @{} }
        Assert-True ($null -ne $result.Compiled.CompiledMemoryTelemetry) 'Expected score parity to exercise the compiled bounded normalizer.'
        Assert-True (@($result.CompiledPayload.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-9701' }).Count -eq 2) 'Expected numeric 9.0 and 9 to share a CVE lookup while the string "9.0" remains distinct.'
        [byte[]]$legacyBytes = Read-GzipBytesFile -Path (Join-Path $tempRoot 'scores-legacy.json.gz')
        [byte[]]$compiledBytes = Read-GzipBytesFile -Path (Join-Path $tempRoot 'scores-compiled.json.gz')
        Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($legacyBytes, $compiledBytes)) 'Expected numeric, string, null, Boolean, and large-integer scores to preserve exact in-process payload bytes.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationMachineInfoParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-machine-info-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $rows = foreach ($deviceId in @('machine-with-users', 'machine-without-users', 'users-without-machine', 'machine-tuple', 'no-enrichment')) {
            $row = Get-TestVulnRow -Id ("row-" + $deviceId) -CveId 'CVE-2026-9801' -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.DeviceId = $deviceId
            if ($deviceId -eq 'no-enrichment') { $row.MachineTags = @('Prod', ' ', '', 'Other') }
            $row
        }
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $newMachines = {
            $withUsers = Get-TestMachineRecord -Id 'machine-with-users'
            $withUsers.machineTags = @('Zeta', 'Alpha', 'Zeta', ' ')
            $tuple = [object[]]::new(15)
            $tuple[0] = '10.0.0.42'
            $tuple[14] = @('Tuple Z', ' ', 'Tuple A', 'Tuple Z')
            @{ 'machine-with-users' = $withUsers; 'machine-without-users' = (Get-TestMachineRecord -Id 'machine-without-users'); 'machine-tuple' = $tuple }
        }
        $newUsers = { @{ 'machine-with-users' = @('alice@example.test', 42); 'users-without-machine' = @('bob@example.test') } }
        $newInventory = {
            $key = Get-AdvancedHuntingInventoryMatchKey -DeviceId 'machine-with-users' -SoftwareVendor 'Contoso' -SoftwareName 'Legacy Agent' -SoftwareVersion '1.0.0'
            @{ $key = @{ ProductCodeCpe = 'cpe:/a:contoso:legacy_agent'; EndOfSupportStatus = 'Active'; EndOfSupportDate = '2027-01-01' } }
        }
        $legacyPath = Join-Path $tempRoot 'legacy.json.gz'
        $compiledPath = Join-Path $tempRoot 'compiled.json.gz'
        $legacyMachines = & $newMachines; $legacyInventory = & $newInventory
        $compiledMachines = & $newMachines; $compiledInventory = & $newInventory
        $null = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'legacy.json') -PayloadOutputPath $legacyPath -Machines $legacyMachines -AdvancedHuntingData @{} -AdvancedHuntingDeviceUsers (& $newUsers) -AdvancedHuntingInventoryData $legacyInventory -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        $compiled = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'compiled.json') -PayloadOutputPath $compiledPath -Machines $compiledMachines -AdvancedHuntingData @{} -AdvancedHuntingDeviceUsers (& $newUsers) -AdvancedHuntingInventoryData $compiledInventory -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($null -ne $compiled.CompiledMemoryTelemetry) 'Expected machine-info parity to exercise the compiled bounded normalizer.'
        Assert-True ($compiledMachines.Count -eq $legacyMachines.Count -and $compiledMachines.Count -eq 3 -and $compiledInventory.Count -eq $legacyInventory.Count -and $compiledInventory.Count -eq 1) 'Expected the in-process-compatible path to preserve caller-owned machine and inventory tables.'
        $payload = Read-GzipTextFile -Path $compiledPath | ConvertFrom-Json -Depth 30
        foreach ($device in @($payload.lookups.devices | Where-Object { $_.id -ne 'no-enrichment' })) {
            Assert-True ((@($device.m.PSObject.Properties.Name) -join ',') -eq 'ip,eip,u,hs,rs,el,dv,mb,aad,ls,fs') "Expected complete, ordered machine information for '$($device.id)'."
        }
        $userOnly = @($payload.lookups.devices | Where-Object { $_.id -eq 'users-without-machine' })[0]
        Assert-True ($null -eq $userOnly.m.ip -and $userOnly.m.u -eq 'bob@example.test') 'Expected users without a machine record to retain the full null-filled machine-info shape.'
        [byte[]]$legacyBytes = Read-GzipBytesFile -Path $legacyPath
        [byte[]]$compiledBytes = Read-GzipBytesFile -Path $compiledPath
        Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($legacyBytes, $compiledBytes)) ("Expected machine and device-user enrichment to preserve exact in-process payload bytes.`nlegacy: {0}`ncompiled: {1}" -f (Read-GzipTextFile -Path $legacyPath), (Read-GzipTextFile -Path $compiledPath))
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationHighCardinalityContract {
    [CmdletBinding()]
    param()
    Initialize-CompiledVulnContentProjector
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-hc-contract-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        Initialize-CompiledRawPayloadParityStore -DataPath $tempRoot
        $compactPath = Join-Path $tempRoot 'compact.json.gz'
        $null = Invoke-BoundedContentStorePayloadProjection -DataPath $tempRoot -PayloadOutputPath $compactPath -Machines @{} -AdvancedHuntingData (Get-CompiledRawPayloadParityAdvancedHunting) -NvdCveData (Get-CompiledRawPayloadParityNvd) -AdvancedHuntingInventoryData @{} -PayloadContract 'high-cardinality-compact'
        $compactText = Read-GzipTextFile -Path $compactPath
        $compact = $compactText | ConvertFrom-Json -Depth 30
        Assert-True ((@($compact.PSObject.Properties.Name) -join ',') -eq 'vulnsFormat,lookups,vulns') 'Expected the high-cardinality contract to keep lookups before vulns.'
        Assert-True (@($compact.lookups.updates).Count -eq 2 -and (@($compact.vulns | ForEach-Object { [int]$_[7] }) -join ',') -eq '0,1,0,-1') 'Expected the high-cardinality contract to keep global update interning and skip whitespace-only update names.'
        Assert-True (@($compact.lookups.diskPaths).Count -eq 5 -and @($compact.lookups.regPaths).Count -eq 3 -and (@($compact.vulns | Select-Object -Skip 1 | ForEach-Object { ConvertTo-Json -InputObject $_[8] -Compress } | Select-Object -Unique)).Count -eq 1) 'Expected the high-cardinality contract to keep global disk/registry path interning.'
        Assert-True (@($compact.lookups.affSoftware).Count -eq 1) 'Expected the high-cardinality contract to keep filtering whitespace affected-software entries.'
        $compactCve = @($compact.lookups.cves | Where-Object { $_.id -eq 'CVE-2026-9301' })[0]
        Assert-True ((ConvertTo-Json -InputObject $compactCve.as -Compress) -eq '[0]') 'Expected the high-cardinality contract to preserve unfiltered affected-software references.'
        Assert-True ($compactText.Contains('Ag\u00EBnt \u003Cb\u003E\u0026') -and $compactText.Contains('\uD83D\uDE00')) 'Expected the high-cardinality contract to keep default System.Text.Json escaping.'

        $stagingParent = Join-Path $tempRoot 'staging'
        [void](New-Item -Path $stagingParent -ItemType Directory -Force)
        foreach ($case in @(@{ Name = 'missing'; Value = $null }, @{ Name = 'unknown'; Value = 'compact' })) {
            $stage = Join-Path $tempRoot ('contract-' + $case.Name)
            [void](New-Item -Path $stage -ItemType Directory -Force)
            foreach ($fragment in @('deviceProfiles.ndjson', 'contentTemplates.ndjson', 'machines.ndjson', 'cveEnrichment.ndjson', 'inventory.ndjson')) { [System.IO.File]::WriteAllText((Join-Path $stage $fragment), '') }
            Write-BoundedNormalizationConfiguration -StagePath $stage -AdvancedHuntingInventoryData @{} -PayloadContract 'in-process-compatible'
            $optionsPath = Join-Path $stage 'normalizationOptions.json'
            $options = [System.IO.File]::ReadAllText($optionsPath) | ConvertFrom-Json -AsHashtable -Depth 10
            if ($null -eq $case.Value) { $options.Remove('payloadContract') } else { $options['payloadContract'] = $case.Value }
            [System.IO.File]::WriteAllText($optionsPath, (ConvertTo-Json -InputObject $options -Depth 10 -Compress))
            $telemetry = [DefenderReporting.Store.MemoryTelemetrySession]::new(0)
            $failure = $null
            try { [void][DefenderReporting.Store.BoundedContentNormalizer]::Project($stage, [string[]]@((Join-Path $stage 'refs.json.gz')), (Join-Path $stage 'out.json.gz'), $telemetry, $stagingParent) }
            catch { $failure = $_.Exception; while ($failure -is [System.Management.Automation.MethodInvocationException] -and $null -ne $failure.InnerException) { $failure = $failure.InnerException } }
            finally { $telemetry.Dispose() }
            Assert-True ($failure -is [System.IO.InvalidDataException] -and $failure.Message.Contains('payloadContract')) ("Expected a {0} payload contract to fail explicitly instead of choosing a payload shape, got: {1}" -f $case.Name, $(if ($failure) { "$($failure.GetType().FullName): $($failure.Message)" } else { 'no error' }))
        }
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}
function Test-CompiledBoundedContentNormalizationDateParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-date-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $newRow = {
            param([string]$Id, [string]$CveId, $FirstSeen, $LastSeen)
            $row = Get-TestVulnRow -Id $Id -CveId $CveId -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.FirstSeenTimestamp = $FirstSeen; $row.LastSeenTimestamp = $LastSeen
            return $row
        }
        $cases = @(
            @{ Id = 'date-valid'; First = '2026-07-01T10:00:00Z'; Last = '2026-07-05T08:00:00Z'; ExpectedFirst = '2026-07-01'; ExpectedLast = '2026-07-05' }
            @{ Id = 'date-valid-swapped'; First = '2026-07-09T10:00:00Z'; Last = '2026-07-02'; ExpectedFirst = '2026-07-02'; ExpectedLast = '2026-07-09' }
            @{ Id = 'date-invalid'; First = 'not-a-date'; Last = '2026-07-05'; ExpectedFirst = ''; ExpectedLast = '2026-07-05' }
            @{ Id = 'date-invalid-month-day'; First = '13/40/2026'; Last = 'Garbage'; ExpectedFirst = ''; ExpectedLast = '' }
            @{ Id = 'date-whitespace'; First = '   '; Last = '  2026-07-03  '; ExpectedFirst = ''; ExpectedLast = '2026-07-03' }
            @{ Id = 'date-mdy-prefix'; First = '7/4/2026abc'; Last = ' 7/6/2026 10:00 PM'; ExpectedFirst = '2026-07-04'; ExpectedLast = '2026-07-06' }
            @{ Id = 'date-mdy-swapped'; First = '7/20/2026 10:00 AM'; Last = '7/4/2026'; ExpectedFirst = '2026-07-04'; ExpectedLast = '2026-07-20' }
            @{ Id = 'date-mdy-permissive'; First = '2/30/2026'; Last = $null; ExpectedFirst = '2026-02-30'; ExpectedLast = '' }
            @{ Id = 'date-parsed'; First = 'July 8, 2026'; Last = '2026/07/09'; ExpectedFirst = '2026-07-08'; ExpectedLast = '2026-07-09' }
        )
        $index = 0
        $rows = @($cases | ForEach-Object { $index++; & $newRow $_.Id ('CVE-2026-73{0:D2}' -f $index) $_.First $_.Last })
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records $rows
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot

        $result = Invoke-CompiledVersusInProcessNormalization -DataPath $tempRoot -Label 'dates' -NewInventory { @{} }
        Assert-True ($result.Compiled -is [hashtable] -and $null -ne $result.Compiled.CompiledMemoryTelemetry) 'Expected the date parity run to use the compiled bounded normalizer.'
        $legacyRows = Get-NormalizedPayloadRowSummary -Payload $result.LegacyPayload
        $compiledRows = Get-NormalizedPayloadRowSummary -Payload $result.CompiledPayload
        Assert-True (($legacyRows -join "`n") -eq ($compiledRows -join "`n")) ("Expected compiled date normalization to match in-process rows.`nlegacy:`n{0}`ncompiled:`n{1}" -f ($legacyRows -join "`n"), ($compiledRows -join "`n"))
        $index = 0
        foreach ($case in $cases) {
            $index++
            $expected = 'CVE-2026-73{0:D2}|High|{1}|{2}|' -f $index, $case.ExpectedFirst, $case.ExpectedLast
            Assert-True ($compiledRows -contains $expected) "Expected compiled date case '$($case.Id)' to normalize to '$expected'."
        }
        Assert-True (@($result.CompiledPayload.lookups.dates | Where-Object { [string]$_ -notmatch '^\d{4}-\d{2}-\d{2}$' }).Count -eq 0) 'Expected the compiled date lookup to contain only normalized dates, never raw unparseable text.'
        $legacySwapped = [int]$result.Legacy.Quality.FirstLastSwappedCount
        $compiledSwapped = [int]$result.Compiled.Quality.FirstLastSwappedCount
        Assert-True ($legacySwapped -eq 2 -and $compiledSwapped -eq 2) "Expected only parseable reversed date pairs to be swapped in both paths, got legacy=$legacySwapped compiled=$compiledSwapped."
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationInvalidCalendarDateParity {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-calendar-date-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $newStore = {
            param([string]$Name, [string]$FirstSeen, [string]$LastSeen)
            $storePath = Join-Path $tempRoot $Name
            [void](New-Item -Path $storePath -ItemType Directory -Force)
            $row = Get-TestVulnRow -Id "$Name-1" -CveId 'CVE-2026-7401' -SnapshotDate '2026-07-10' -Version '1.0.0'
            $row.FirstSeenTimestamp = $FirstSeen; $row.LastSeenTimestamp = $LastSeen
            Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $storePath) -Records @($row)
            Publish-VulnContentStoreUnlocked -BasePath $storePath
            return $storePath
        }
        $getErrorText = {
            param([string]$StorePath, [string]$Label, [switch]$InProcess)
            $failure = $null
            try {
                [void](ConvertTo-NormalizedData -DataPath $StorePath -VulnOutputPath (Join-Path $StorePath "$Label.json") -PayloadOutputPath (Join-Path $StorePath "$Label.json.gz") -Machines @{} -AdvancedHuntingData @{} -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization:$InProcess)
            }
            catch { $failure = $_.Exception }
            Assert-True ($null -ne $failure) "Expected the $Label normalization of an invalid calendar seen date to fail instead of accepting it."
            $messages = [System.Collections.Generic.List[string]]::new()
            $pending = [System.Collections.Generic.Queue[System.Exception]]::new(); $pending.Enqueue($failure)
            while ($pending.Count -gt 0) {
                $current = $pending.Dequeue(); $messages.Add($current.Message)
                if ($current -is [System.AggregateException]) { foreach ($inner in $current.InnerExceptions) { $pending.Enqueue($inner) } }
                elseif ($null -ne $current.InnerException) { $pending.Enqueue($current.InnerException) }
            }
            return ($messages -join ' | ')
        }

        foreach ($case in @(
                @{ Name = 'invalid-first'; First = '2/30/2026'; Last = '2026-07-05'; Invalid = '2026-02-30' }
                @{ Name = 'invalid-last'; First = '2026-07-01'; Last = '2/31/2026 10:00 PM'; Invalid = '2026-02-31' }
                @{ Name = 'invalid-iso-first'; First = '2026-13-01T00:00:00Z'; Last = '2026-07-05'; Invalid = '2026-13-01' }
                @{ Name = 'invalid-iso-last'; First = '2026-07-01'; Last = '2026-02-30T08:00:00Z'; Invalid = '2026-02-30' }
                @{ Name = 'malformed-iso-first'; First = 'abcd-ef-ghTjunk'; Last = '2026-07-05'; Invalid = 'abcd-ef-gh' }
            )) {
            $storePath = & $newStore $case.Name $case.First $case.Last
            $legacyError = & $getErrorText $storePath 'legacy' -InProcess
            $compiledError = & $getErrorText $storePath 'compiled'
            $expected = 'Cannot convert value "{0}" to type "System.DateTime"' -f $case.Invalid
            Assert-True ($legacyError.Contains($expected)) "Expected the in-process $($case.Name) failure to name '$($case.Invalid)', got: $legacyError"
            Assert-True ($compiledError.Contains($expected)) "Expected the compiled $($case.Name) failure to match the in-process conversion failure for '$($case.Invalid)', got: $compiledError"
            Assert-True (-not (Test-Path -LiteralPath (Join-Path $storePath 'compiled.json.gz'))) "Expected the compiled $($case.Name) failure not to publish a payload."
        }

        $validPath = & $newStore 'valid' '2/28/2026 10:00 AM' '2026-02-01'
        $result = Invoke-CompiledVersusInProcessNormalization -DataPath $validPath -Label 'valid-calendar' -NewInventory { @{} }
        Assert-True ($result.Compiled -is [hashtable] -and $null -ne $result.Compiled.CompiledMemoryTelemetry) 'Expected the valid calendar date run to use the compiled bounded normalizer.'
        $legacyRows = Get-NormalizedPayloadRowSummary -Payload $result.LegacyPayload
        $compiledRows = Get-NormalizedPayloadRowSummary -Payload $result.CompiledPayload
        Assert-True (($legacyRows -join "`n") -eq ($compiledRows -join "`n") -and $compiledRows -contains 'CVE-2026-7401|High|2026-02-01|2026-02-28|') ("Expected valid M/D/YYYY seen dates to normalize and swap identically, got legacy={0} compiled={1}" -f ($legacyRows -join ';'), ($compiledRows -join ';'))
        Assert-True ([int]$result.Legacy.Quality.FirstLastSwappedCount -eq 1 -and [int]$result.Compiled.Quality.FirstLastSwappedCount -eq 1) 'Expected one swapped valid calendar date pair in both paths.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-CompiledBoundedContentNormalizationCleansStagingOnFailure {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-staging-cleanup-' + [guid]::NewGuid().ToString('N'))
    $lockedStream = $null
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $dataRoot = Join-Path $tempRoot 'data'
        $stagingParent = Join-Path $tempRoot 'staging'
        [void](New-Item -Path $dataRoot -ItemType Directory -Force)
        [void](New-Item -Path $stagingParent -ItemType Directory -Force)
        $row = Get-TestVulnRow -Id 'staging-cleanup-1' -CveId 'CVE-2026-7201' -SnapshotDate '2026-07-10' -Version '1.0.0'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $dataRoot) -Records @($row)
        Publish-VulnContentStoreUnlocked -BasePath $dataRoot
        $invalidRefPath = Join-Path $tempRoot 'invalid-refs.ndjson'
        [System.IO.File]::WriteAllText($invalidRefPath, "{not-json`n", [System.Text.UTF8Encoding]::new($false))

        $projectionError = $null
        try {
            $null = Invoke-BoundedContentStorePayloadProjection -DataPath $dataRoot -PayloadOutputPath (Join-Path $tempRoot 'payload.json.gz') -Machines @{ ([string]$row.DeviceId) = [PSCustomObject]@{ computerDnsName = 'staged-secret.contoso.com' } } -AdvancedHuntingDeviceUsers @{ ([string]$row.DeviceId) = @('staged-user@example.test') } -RefPaths @($invalidRefPath) -StagingParent $stagingParent -PayloadContract 'in-process-compatible'
        }
        catch { $projectionError = $_.Exception }
        Assert-True ($null -ne $projectionError) 'Expected an invalid ref stream to fail the compiled bounded projection.'
        $errorMessages = @(); $hasJsonError = $false; $current = $projectionError; while ($null -ne $current) { $errorMessages += $current.Message; if ($current -is [System.Text.Json.JsonException]) { $hasJsonError = $true }; $current = $current.InnerException }
        Assert-True $hasJsonError ("Expected the original projection error to propagate, got: {0}" -f ($errorMessages -join ' | '))
        Assert-True (@($errorMessages | Where-Object { $_ -like '*staging directory*' }).Count -eq 0) 'Expected successful failure-path cleanup not to replace the original error.'
        $leftovers = @(Get-ChildItem -LiteralPath $stagingParent -Force)
        Assert-True ($leftovers.Count -eq 0) ("Expected failed projection to remove plaintext staging directories, found: {0}" -f (@($leftovers | ForEach-Object Name) -join ', '))

        $successStage = Join-Path $stagingParent 'success-stage'
        [void](New-Item -Path $successStage -ItemType Directory -Force)
        $successResult = [DefenderReporting.Store.BoundedContentNormalizer]::RunWithStagingCleanup($successStage, [Func[object]]{ 'ok' })
        Assert-True ($successResult -eq 'ok' -and -not (Test-Path -LiteralPath $successStage)) 'Expected successful projection to return its result and remove the staging directory.'

        $lockedStage = Join-Path $stagingParent 'locked-stage'
        [void](New-Item -Path $lockedStage -ItemType Directory -Force)
        $lockedFile = Join-Path $lockedStage 'fragment.ndjson'
        [System.IO.File]::WriteAllText($lockedFile, '{"secret":true}')
        if ($IsWindows) {
            $lockedStream = [System.IO.FileStream]::new($lockedFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
        }
        else {
            [System.IO.File]::SetUnixFileMode($lockedStage, [System.IO.UnixFileMode]'UserRead, UserExecute')
        }
        $cleanupProbe = [DefenderReporting.Store.BoundedContentNormalizer]::TryDeleteStagingDirectory($lockedStage)
        if ($null -eq $cleanupProbe -and (Test-Path -LiteralPath $lockedStage)) { throw 'Expected a lingering staging directory to report a cleanup error.' }
        if ($null -ne $cleanupProbe) {
            $combinedError = $null
            try { $null = [DefenderReporting.Store.BoundedContentNormalizer]::RunWithStagingCleanup($lockedStage, [Func[object]]{ throw [System.InvalidOperationException]::new('original projection failure') }) }
            catch { $combinedError = $_.Exception }
            while ($null -ne $combinedError -and $combinedError -isnot [System.AggregateException]) { $combinedError = $combinedError.InnerException }
            Assert-True ($null -ne $combinedError -and $combinedError.InnerExceptions.Count -eq 2) 'Expected failure-path cleanup errors to be surfaced together with the projection error.'
            $originalMessages = @(); $current = $combinedError.InnerExceptions[0]; while ($null -ne $current) { $originalMessages += $current.Message; $current = $current.InnerException }
            Assert-True (@($originalMessages | Where-Object { $_ -like '*original projection failure*' }).Count -gt 0 -and $combinedError.Message -like '*could not be removed*') 'Expected the original projection error to remain the first inner exception with a visible cleanup failure.'

            $successCleanupError = $null
            try { $null = [DefenderReporting.Store.BoundedContentNormalizer]::RunWithStagingCleanup($lockedStage, [Func[object]]{ 'done' }) }
            catch { $successCleanupError = $_.Exception }
            while ($null -ne $successCleanupError -and $successCleanupError -isnot [System.IO.IOException]) { $successCleanupError = $successCleanupError.InnerException }
            Assert-True ($null -ne $successCleanupError -and $successCleanupError.Message -like '*could not be removed*') 'Expected success-path staging cleanup failures to be surfaced instead of ignored.'
        }
        else {
            Write-Information '  Staging cleanup-failure simulation skipped because this platform/user can delete the protected stage.' -InformationAction Continue
        }
    }
    finally {
        if ($null -ne $lockedStream) { $lockedStream.Dispose() }
        $lockedStage = Join-Path $tempRoot 'staging\locked-stage'
        if (-not $IsWindows -and (Test-Path -LiteralPath $lockedStage)) { [System.IO.File]::SetUnixFileMode($lockedStage, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute') }
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
function Test-CompiledBoundedStagingCleanupSurfacesDisposalAndProbeFailure {
    [CmdletBinding()]
    param()
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-staging-hardening-' + [guid]::NewGuid().ToString('N'))
    $originalComplete = ${function:Complete-BoundedProjectionStaging}
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $normalizer = [DefenderReporting.Store.BoundedContentNormalizer]
        Assert-True ($null -eq $normalizer::TryDeleteStagingDirectory((Join-Path $tempRoot 'never-created'))) 'Expected a genuinely absent staging directory to count as cleaned up.'
        $fileAtStagePath = Join-Path $tempRoot 'stage-is-a-file'
        [System.IO.File]::WriteAllText($fileAtStagePath, '{"secret":true}')
        $fileError = $normalizer::TryDeleteStagingDirectory($fileAtStagePath)
        Assert-True ($null -ne $fileError -and (Test-Path -LiteralPath $fileAtStagePath)) 'Expected a non-directory entry that Directory.Exists reports as absent to surface a cleanup error instead of a success.'
        $invalidError = $normalizer::TryDeleteStagingDirectory((Join-Path $tempRoot ("invalid" + [char]0 + "stage")))
        Assert-True ($null -ne $invalidError) 'Expected a path that Directory.Exists silently rejects to surface a cleanup error.'

        $throwingTelemetry = [PSCustomObject]@{}
        $throwingTelemetry | Add-Member -MemberType ScriptMethod -Name Dispose -Value { throw 'telemetry dispose boom' }
        $helperStage = Join-Path $tempRoot 'helper-stage'
        [void](New-Item -Path $helperStage -ItemType Directory -Force)
        [System.IO.File]::WriteAllText((Join-Path $helperStage 'machines.ndjson'), '{"secret":true}')
        $helperErrors = @(Complete-BoundedProjectionStaging -StagePath $helperStage -Telemetry $throwingTelemetry)
        Assert-True (-not (Test-Path -LiteralPath $helperStage)) 'Expected staging cleanup to run even when telemetry disposal fails.'
        Assert-True ($helperErrors.Count -eq 1 -and $helperErrors[0] -is [System.InvalidOperationException] -and $helperErrors[0].Message -like '*telemetry disposal failed*telemetry dispose boom*') 'Expected telemetry disposal failures to be returned explicitly.'
        $fileErrors = @(Complete-BoundedProjectionStaging -StagePath $fileAtStagePath)
        Assert-True ($fileErrors.Count -eq 1 -and $fileErrors[0] -is [System.IO.IOException] -and $fileErrors[0].Message -like '*could not be removed*') 'Expected staging cleanup failures to be returned explicitly.'

        $dataRoot = Join-Path $tempRoot 'data'
        $stagingParent = Join-Path $tempRoot 'staging'
        [void](New-Item -Path $dataRoot -ItemType Directory -Force)
        [void](New-Item -Path $stagingParent -ItemType Directory -Force)
        $row = Get-TestVulnRow -Id 'staging-hardening-1' -CveId 'CVE-2026-7301' -SnapshotDate '2026-07-10' -Version '1.0.0'
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $dataRoot) -Records @($row)
        Publish-VulnContentStoreUnlocked -BasePath $dataRoot
        $invalidRefPath = Join-Path $tempRoot 'invalid-refs.ndjson'
        [System.IO.File]::WriteAllText($invalidRefPath, "{not-json`n", [System.Text.UTF8Encoding]::new($false))
        Set-Item -Path Function:Complete-BoundedProjectionStaging -Value {
            param([string]$StagePath, $Telemetry)
            if ($null -ne $Telemetry) { $Telemetry.Dispose() }
            $proxy = [PSCustomObject]@{}
            $proxy | Add-Member -MemberType ScriptMethod -Name Dispose -Value { throw 'telemetry dispose boom' }
            & $originalComplete -StagePath $StagePath -Telemetry $proxy
        }

        $failureError = $null
        try { $null = Invoke-BoundedContentStorePayloadProjection -DataPath $dataRoot -PayloadOutputPath (Join-Path $tempRoot 'failed.json.gz') -RefPaths @($invalidRefPath) -StagingParent $stagingParent -PayloadContract 'in-process-compatible' }
        catch { $failureError = $_.Exception }
        Assert-True ($failureError -is [System.AggregateException] -and $failureError.InnerExceptions.Count -eq 2) 'Expected a projection failure plus disposal failure to surface both errors.'
        $hasJsonError = $false; $current = $failureError.InnerExceptions[0]; while ($null -ne $current) { if ($current -is [System.Text.Json.JsonException]) { $hasJsonError = $true }; $current = $current.InnerException }
        Assert-True ($hasJsonError -and $failureError.InnerExceptions[1].Message -like '*telemetry disposal failed*') 'Expected the original projection error to stay first, followed by the disposal failure.'
        Assert-True (@(Get-ChildItem -LiteralPath $stagingParent -Force).Count -eq 0) 'Expected failure-path disposal errors not to skip plaintext staging cleanup.'

        $successPayloadPath = Join-Path $tempRoot 'success.json.gz'
        $successError = $null
        try { $null = Invoke-BoundedContentStorePayloadProjection -DataPath $dataRoot -PayloadOutputPath $successPayloadPath -StagingParent $stagingParent -PayloadContract 'in-process-compatible' }
        catch { $successError = $_.Exception }
        Assert-True ($successError -is [System.AggregateException] -and $successError.Message -like '*completed but post-projection cleanup failed*telemetry dispose boom*') 'Expected success-path disposal failures to be surfaced explicitly.'
        Assert-True ((Test-Path -LiteralPath $successPayloadPath) -and @(Get-ChildItem -LiteralPath $stagingParent -Force).Count -eq 0) 'Expected success-path disposal failures not to skip plaintext staging cleanup.'
    }
    finally {
        Set-Item -Path Function:Complete-BoundedProjectionStaging -Value $originalComplete
        if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
function Test-CompiledBoundedContentNormalizationExpandedParity {
    [CmdletBinding()]
    param()
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('compiled-content-parity-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -Path $tempRoot -ItemType Directory -Force)
        $first = Get-TestVulnRow -Id 'compiled-parity-1' -CveId 'CVE-2026-7001' -SnapshotDate '2026-07-10' -Version '1.0.0'
        $second = Get-TestVulnRow -Id 'compiled-parity-2' -CveId 'CVE-2026-7002' -SnapshotDate '2026-07-11' -Version '2.0.0'
        $unicodeRegistrySuffix = ([string][char]0x6D4B) + ([string][char]0x8BD5)
        $second.DiskPaths = @(); $second.RegistryPaths = @('HKLM:\Software\Unicode-' + $unicodeRegistrySuffix)
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath -BasePath $tempRoot) -Records @($first, $second)
        Publish-VulnContentStoreUnlocked -BasePath $tempRoot
        $newEnrichmentInputs = {
            $deviceId = [string]$first.DeviceId
            $inventoryKey = Get-AdvancedHuntingInventoryMatchKey -DeviceId $deviceId -SoftwareVendor ([string]$first.SoftwareVendor) -SoftwareName ([string]$first.SoftwareName) -SoftwareVersion ([string]$first.SoftwareVersion)
            return [PSCustomObject]@{
                Machines = @{ $deviceId = [PSCustomObject]@{ computerDnsName = 'compiled-enriched-device'; rbacGroupName = 'Compiled Group'; osPlatform = 'Windows11'; osVersion = '10.0.99999'; machineTags = @('compiled-tag'); lastIpAddress = '10.20.30.40'; lastExternalIpAddress = '203.0.113.40'; healthStatus = 'Active'; riskScore = 'High'; exposureLevel = 'Medium'; deviceValue = 'High'; managedBy = 'Intune'; isAadJoined = $true; lastSeen = '2026-07-12'; firstSeen = '2026-01-02' } }
                AdvancedHuntingData = @{ 'CVE-2026-7001' = @{ PublishedDate = '2026-02-03'; VulnerabilityDescription = 'Compiled enrichment parity'; EpssScore = 0.42; AffectedSoftware = @('Vendor:Product', 'contoso:legacy_agent', ' Contoso :other'); IsExploitAvailable = $true } }
                DeviceUsers = @{ $deviceId = @('user@example.test') }
                InventoryData = @{ $inventoryKey = @{ ProductCodeCpe = 'cpe:/a:vendor:product'; EndOfSupportStatus = 'Active'; EndOfSupportDate = '2027-01-01' } }
                NvdCveData = @{ 'CVE-2026-7001' = @{ PublishedDate = '2026-02-04'; VulnerabilityDescription = 'NVD fallback'; LastModifiedDate = '2026-07-01'; BaseScore = 8.8; BaseSeverity = 'HIGH'; Vector = 'CVSS:3.1/AV:N'; CisaExploitAdd = '2026-06-01'; CisaActionDue = '2026-06-20'; CisaRequiredAction = 'Apply updates'; Weaknesses = @('CWE-79') } }
            }
        }
        $baselineInputs = & $newEnrichmentInputs
        $baselinePath = Join-Path $tempRoot 'baseline.json.gz'
        $baseline = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'baseline.json') -PayloadOutputPath $baselinePath -Machines $baselineInputs.Machines -AdvancedHuntingData $baselineInputs.AdvancedHuntingData -AdvancedHuntingDeviceUsers $baselineInputs.DeviceUsers -AdvancedHuntingInventoryData $baselineInputs.InventoryData -NvdCveData $baselineInputs.NvdCveData -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        Assert-True (-not ($baseline -is [hashtable] -and $baseline.ContainsKey('CompiledMemoryTelemetry')) -and -not $baseline.PSObject.Properties['CompiledMemoryTelemetry']) 'Expected the compatibility opt-out to keep the in-process streaming normalizer.'
        $defaultInputs = & $newEnrichmentInputs
        $defaultPath = Join-Path $tempRoot 'default.json.gz'
        $default = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'default.json') -PayloadOutputPath $defaultPath -Machines $defaultInputs.Machines -AdvancedHuntingData $defaultInputs.AdvancedHuntingData -AdvancedHuntingDeviceUsers $defaultInputs.DeviceUsers -AdvancedHuntingInventoryData $defaultInputs.InventoryData -NvdCveData $defaultInputs.NvdCveData -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($default.ContainsKey('CompiledMemoryTelemetry') -and $null -ne $default.CompiledMemoryTelemetry -and $default.VulnCount -eq 2) 'Expected low-cardinality direct payload output to select the compiled normalizer by default.'
        & node (Join-Path $repoRoot 'tests\helpers\Assert-ExpandedPayloadParity.js') $baselinePath $defaultPath
        Assert-True ($LASTEXITCODE -eq 0) 'Expected default compiled and opted-out in-process payloads to have expanded enrichment parity.'
        Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals((Read-GzipBytesFile -Path $baselinePath), (Read-GzipBytesFile -Path $defaultPath))) 'Expected combined machine, device-user, inventory, AH, and NVD enrichment to preserve exact in-process payload bytes.'
        $matchingBaselineInputs = & $newEnrichmentInputs
        $matchingBaselineInputs.AdvancedHuntingData['CVE-2026-7001'].AffectedSoftware = @('contoso:legacy_agent', ' Contoso :other')
        $matchingBaselinePath = Join-Path $tempRoot 'matching-baseline.json.gz'
        $null = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'matching-baseline.json') -PayloadOutputPath $matchingBaselinePath -Machines $matchingBaselineInputs.Machines -AdvancedHuntingData $matchingBaselineInputs.AdvancedHuntingData -AdvancedHuntingDeviceUsers $matchingBaselineInputs.DeviceUsers -AdvancedHuntingInventoryData $matchingBaselineInputs.InventoryData -NvdCveData $matchingBaselineInputs.NvdCveData -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose -DisableCompiledContentNormalization
        [System.IO.File]::WriteAllText((Join-Path $tempRoot 'synthetic-manifest.json'), '{"actualDeviceCount":1,"contentTemplateCount":10001}', [System.Text.UTF8Encoding]::new($false))
        $compiledInputs = & $newEnrichmentInputs
        $compiledInputs.AdvancedHuntingData['CVE-2026-7001'].AffectedSoftware = @('contoso:legacy_agent', ' Contoso :other')
        $compiledPath = Join-Path $tempRoot 'compiled.json.gz'
        $compiled = ConvertTo-NormalizedData -DataPath $tempRoot -VulnOutputPath (Join-Path $tempRoot 'compiled.json') -PayloadOutputPath $compiledPath -Machines $compiledInputs.Machines -AdvancedHuntingData $compiledInputs.AdvancedHuntingData -AdvancedHuntingDeviceUsers $compiledInputs.DeviceUsers -AdvancedHuntingInventoryData $compiledInputs.InventoryData -NvdCveData $compiledInputs.NvdCveData -SkipObservedWindowMerge -ConsumeLookupsOnPayloadClose
        Assert-True ($compiled.VulnCount -eq 2 -and $compiled.LookupsConsumed) 'Expected the compiled bounded path to publish both rows directly to the standard payload.'
        Assert-True ($null -ne $compiled.CompiledMemoryTelemetry) 'Expected the compiled path to report bounded transient-memory telemetry.'
        Assert-True ($compiled.CompiledMemoryTelemetry.peakWorkingSetMb -gt 0 -and $compiled.CompiledMemoryTelemetry.peakPrivateMemoryMb -gt 0 -and $compiled.CompiledMemoryTelemetry.peakGcHeapMb -gt 0) 'Expected compiled telemetry to capture positive pre-trim peaks.'
        Assert-True ($compiled.CompiledMemoryTelemetry.postTrimWorkingSetMb -le $compiled.CompiledMemoryTelemetry.preTrimWorkingSetMb) 'Expected post-trim working set not to exceed the pre-trim reading.'
        Assert-True ($compiled.CompiledMemoryTelemetry.sampleIntervalMilliseconds -eq 0) 'Expected compiled telemetry to record phase-checkpoint sampling without a contending background timer.'
        & node (Join-Path $repoRoot 'tests\helpers\Assert-ExpandedPayloadParity.js') $matchingBaselinePath $compiledPath
        Assert-True ($LASTEXITCODE -eq 0) 'Expected compact and in-process payloads to have expanded semantic parity when affected software already matches the dataset vendors.'
        $compiledPayload = Read-GzipTextFile -Path $compiledPath | ConvertFrom-Json -Depth 30
        Assert-True ($compiledPayload.lookups.devices[0].m.ip -eq '10.20.30.40' -and $compiledPayload.lookups.devices[0].m.u[0] -eq 'user@example.test') 'Expected compiled normalization to preserve machine and device-user enrichment.'
        Assert-True ($compiledPayload.lookups.cves[0].pd -eq '2026-02-03' -and $compiledPayload.lookups.cves[0].nlm -eq '2026-07-01' -and $compiledPayload.lookups.cves[0].nw[0] -eq 'CWE-79') 'Expected compiled normalization to preserve Advanced Hunting and NVD enrichment.'
        $expandedAffectedSoftware = @($compiledPayload.lookups.cves[0].as | ForEach-Object { $compiledPayload.lookups.affSoftware[[int]$_] })
        Assert-True (($expandedAffectedSoftware -join '|') -eq 'contoso:legacy_agent| Contoso :other') 'Expected compact normalization to retain the supplied matching affected software.'
        $baselinePayload = Read-GzipTextFile -Path $baselinePath | ConvertFrom-Json -Depth 30
        Assert-True ((@($baselinePayload.lookups.cves[0].as | ForEach-Object { $baselinePayload.lookups.affSoftware[[int]$_] }) -join '|') -eq ($expandedAffectedSoftware -join '|')) 'Expected compiled and in-process affected-software filters to agree.'
        Assert-True (@($compiledPayload.lookups.inventory).Count -eq 1 -and $compiledPayload.vulns[0][10] -eq 0) 'Expected compiled normalization to preserve inventory enrichment and row references.'

        $baselineManifest = [PSCustomObject]@{ GeneratedOnUtc = '2026-07-12T00:00:00Z'; PayloadSha256 = (Get-FileSha256Hex -Path $baselinePath); VulnCount = 2; DeviceCount = 1; CveCount = 2 }
        $compiledManifest = [PSCustomObject]@{ GeneratedOnUtc = '2026-07-12T00:00:00Z'; PayloadSha256 = (Get-FileSha256Hex -Path $compiledPath); VulnCount = 2; DeviceCount = 1; CveCount = 2 }
        $baselineSummary = Get-DashboardPayloadSummaryJson -PayloadPath $baselinePath -PayloadManifest $baselineManifest | ConvertFrom-Json -Depth 30
        $compiledSummary = Get-DashboardPayloadSummaryJson -PayloadPath $compiledPath -PayloadManifest $compiledManifest | ConvertFrom-Json -Depth 30
        Assert-True ((@($baselineSummary.filterCatalog.groups) -join '|') -eq (@($compiledSummary.filterCatalog.groups) -join '|')) 'Expected legacy vuln-first and compiled lookup-first summaries to preserve group catalogs.'
        Assert-True ((@($baselineSummary.filterCatalog.devices | ConvertTo-Json -Compress -Depth 10) -join '') -eq (@($compiledSummary.filterCatalog.devices | ConvertTo-Json -Compress -Depth 10) -join '')) 'Expected both payload property orders to preserve summary device catalogs.'

        $cacheEntry = Publish-NormalizedPayloadCache -BasePath $tempRoot -PayloadPath $compiledPath -VulnCount 2 -DeviceCount 1 -CveCount 2 -SkipObservedWindowMerge
        $cacheHit = Get-NormalizedPayloadCacheEntry -BasePath $tempRoot -SkipObservedWindowMerge
        Assert-True ($null -ne $cacheEntry -and $null -ne $cacheHit) 'Expected a second compiled payload access to resolve through the normalized payload cache.'
        Assert-True ((Get-FileSha256Hex -Path $cacheHit.PayloadPath) -eq (Get-FileSha256Hex -Path $compiledPath)) 'Expected the cache-hit payload to preserve the compiled payload hash.'
        $cacheSummary = Get-DashboardPayloadSummaryJson -PayloadPath $cacheHit.PayloadPath -PayloadManifest $cacheHit.Manifest | ConvertFrom-Json -Depth 30
        Assert-True ($cacheSummary.meta.vulnCount -eq 2 -and @($cacheSummary.filterCatalog.devices).Count -eq 1) 'Expected cache-hit summary generation to preserve row and device counts.'

        $invalidTailPath = Join-Path $tempRoot 'lookup-first-invalid-tail.json.gz'
        Write-GzipTextFile -Path $invalidTailPath -Content '{"lookups":{"groups":["group"],"tags":[],"devices":[{"id":"device","n":"name","g":0,"t":[]}]},"vulns":[INVALID]}'
        $invalidTailSummary = Get-DashboardPayloadSummaryJson -PayloadPath $invalidTailPath | ConvertFrom-Json -Depth 20
        Assert-True (@($invalidTailSummary.filterCatalog.devices).Count -eq 1) 'Expected lookup-first summary generation to stop before tokenizing vulnerability rows.'
    }
    finally { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-NormalizationRejectsInvalidContentReference {
    [CmdletBinding()]
    param()
    $root = [IO.Directory]::CreateTempSubdirectory().FullName
    try {
        $included = Get-TestVulnRow -Id 'valid' -CveId 'CVE-2026-1234' -SnapshotDate '2026-05-01' -Version '1'
        $excluded = Get-TestVulnRow -Id 'excluded' -CveId 'CVE-2026-1234' -SnapshotDate '2026-05-01' -Version '1'
        $excluded.DeviceId = 'device-002'
        $excluded.IsOnboarded = $false
        Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath $root) -Records @($included,$excluded)
        Publish-VulnContentStoreUnlocked -BasePath $root
        # Isolate content-only input so raw-backed repair cannot replace the injected reference.
        Remove-Item -LiteralPath (Get-VulnCurrentPath $root) -Force
        $refs = Get-VulnCurrentRefsPath $root
        $validLines = (Read-GzipTextFile $refs).Trim()
        Write-GzipTextFile $refs $validLines
        $parity = Invoke-CompiledVersusInProcessNormalization -DataPath $root -Label valid -NewInventory { @{} }
        Assert-True ($parity.Compiled.VulnCount -eq 1 -and $parity.Legacy.VulnCount -eq 1) 'Expected only the onboarded reference.'
        $payload = "$root/invalid.json.gz"
        $settings = @{
            DataPath = $root
            VulnOutputPath = "$root/rows.json"
            PayloadOutputPath = $payload
            Machines = @{}
            AdvancedHuntingData = @{}
            ConsumeLookupsOnPayloadClose = $true
            SkipObservedWindowMerge = $true
        }
        $cases = @(
            '{}', '["bad",0,0,null]', '["bad",0,0,null,null,1]', '[null,0,0,null,null]',
            '["bad",-1,0,null,null]', '["bad",2,0,null,null]', '["bad",0,-1,null,null]',
            '["bad",1,1,null,null]', '["bad",0,"0",null,null]', '["bad",1,0,{},null]',
            '["valid",0,1,"2026-05-01","2026-05-01"]'
        )
        $i = 0
        foreach ($bad in $cases) {
            $ending = if ($i++ % 2) { "`r`n" } else { '' }
            Write-GzipTextFile $refs "$validLines`n$bad$ending"
            foreach ($disable in $true,$false) {
                $failure = $null
                try { $null = ConvertTo-NormalizedData @settings -DisableCompiledContentNormalization:$disable }
                catch { $failure = $_.Exception }
                Assert-True ($null -ne $failure -and !(Test-Path $payload)) "Invalid reference $i published a payload or passed (disable compiled = $disable)."
            }
        }
        # The last malformed reference could otherwise disappear into the first interval.
        $generator = Join-Path (Split-Path $PSScriptRoot -Parent) 'Generate-VulnerabilityDashboard.ps1'
        foreach ($skip in $true,$false) {
            [array]$options = if ($skip) { '-SkipObservedWindowMerge' }
            $log = & pwsh -NoProfile -File $generator '-ExportMachineData:$false' -DirectoryPath $root -NormalizeOnly -NormalizedPayloadOutputPath $payload @options 2>&1 | Out-String
            Assert-True ($LASTEXITCODE -ne 0 -and $log -match 'outside dictionary bounds' -and !(Test-Path $payload)) "Expected public rejection. $log"
            foreach ($name in 'payloads','vuln-columns','observed-windows') {
                $path = Get-DashboardCacheDirectory -BasePath $root -ChildPath $name -Create
                Assert-True (@(Get-ChildItem $path -File -Recurse -Force).Count -eq 0) "Invalid reference published $name."
            }
        }
    }
    finally { Remove-Item $root -Recurse -Force }
}

function Test-NormalizationNewestWindowEvidence {
    [CmdletBinding()]
    param()
    $rows = foreach ($case in @(
        @('01','10','NEW'), @('03','06','OLD'),
        @('14','19','EARLY'), @('17','21','LATER'), @('18','21','TIE-A'), @('18','21','TIE-B'),
        @('26','27','FINAL-A'), @('26','27','FINAL-B')
    )) {
        $row = Get-TestVulnRow -Id 'merged' -CveId 'CVE-2026-1234' -SnapshotDate "2026-05-$($case[0])" -Version '1'
        $row.LastSeenTimestamp = "2026-05-$($case[1])"
        $row.RecommendedSecurityUpdate = $case[2]
        $row.RecommendedSecurityUpdateId = if ($case[2] -like 'FINAL*') { 'same' } else { $case[2] }
        $row
    }
    $expected = $null
    foreach ($order in @(0..7),@(7..0),@(2,6,0,3,7,1,5,4)) {
        $orderedRows = $rows[$order]
        $merged = @(Merge-VulnObservedWindowRows -Rows $orderedRows)
        $summary = ($merged | ForEach-Object { "$($_.FirstSeenTimestamp)/$($_.LastSeenTimestamp)/$($_.RecommendedSecurityUpdate)" }) -join ','
        Assert-True ($summary -cmatch '^2026-05-01/2026-05-10/NEW,2026-05-14/2026-05-21/TIE-B,2026-05-26/2026-05-27/FINAL-[AB]$') "Wrong window evidence. $summary"
        if (!$expected) { $expected = $summary }
        Assert-True ($summary -ceq $expected) 'Row metadata changed with source order.'

        $root = [IO.Directory]::CreateTempSubdirectory().FullName
        try {
            Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath $root) -Records @($orderedRows[0])
            Write-NdjsonRecordsFile -Path (Get-VulnHistoryRowsPath -BasePath $root -PeriodKey '2026Q2') -Records $orderedRows[1..7]
            Publish-VulnContentStoreUnlocked -BasePath $root
            foreach ($disable in $false,$true) {
                $path = "$root/payload-$disable.json.gz"
                $result = ConvertTo-NormalizedData -DataPath $root -VulnOutputPath "$root/rows.json" -PayloadOutputPath $path -ConsumeLookupsOnPayloadClose -Machines @{} -AdvancedHuntingData @{} -DisableCompiledContentNormalization:$disable
                Assert-True ($result.VulnCount -eq 3) 'Expected three disjoint intervals.'
                if (!$disable) { Assert-True ($null -ne $result.CompiledMemoryTelemetry) 'Expected compiled projection.' }
                $payload = Read-GzipTextFile $path | ConvertFrom-Json -DateKind String
                $actual = ($payload.vulns | ForEach-Object {
                    "$($payload.lookups.dates[$_[4]])/$($payload.lookups.dates[$_[5]])/$($payload.lookups.updates[$_[7]].n)"
                } | Sort-Object) -join ','
                Assert-True ($actual -ceq $expected) "Unexpected payload evidence. Expected $expected, got $actual"
            }
        }
        finally { Remove-Item $root -Recurse -Force }
    }
}
