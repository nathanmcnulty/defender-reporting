#Requires -Version 7.6
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'The extracted publisher stage consumes these variables in script scope.')]
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'build/Import-SharedHelpers.ps1')

# Execute Stage C from each built entry point with real query and cache code,
# substituting only the credentials, MDE, Graph and storage boundaries.
function Invoke-MdeBulkVulnerabilitySnapshotDownload {
    if ($case -eq 'mde') { throw (Get-HttpFailure 403) }
    @{ ExportFileCount = 0; DownloadedFiles = @() }
}
function Publish-VulnStoreFromBulkSnapshot { @{ LatestSnapshotDate = '2026-01-01'; CurrentRows = 1; HistoryYears = 0 } }
function Invoke-MdeMachineStoreRefresh { @{ MigratedLegacy = $false; OutputFiles = @('machines') } }
function Test-VulnStoreExistence { $true }
function Invoke-FullGarbageCollection {}
function Write-MemoryUsage {}
function New-AzResourceTokenContext {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns only an in-memory test double.')]
    param()
    if ($case -eq 'token') { throw (Get-HttpFailure 401) }
    @{}
}
function Get-MdeHeaderCollection { @{} }
function Resolve-MdeHeaderCollection {
    if ($case -eq 'header') { throw (Get-HttpFailure 401) }
    @{}
}
function Get-HttpFailure {
    param([int]$Code)
    $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$Code)
    $response.RequestMessage = [Net.Http.HttpRequestMessage]::new('POST', $Script:AdvancedHuntingUrl)
    [Microsoft.PowerShell.Commands.HttpResponseException]::new('synthetic response', $response)
}
function Invoke-RestMethodWithRetry {
    param($Uri, $Method)
    if ($Uri -cne $Script:AdvancedHuntingUrl -or $Method -ne 'POST') { throw 'Unexpected request.' }
    $calls.Query++
    if ($case -eq 'text') { throw 'synthetic 403' }
    if ($case -eq 'complete') {
        $row = switch ($calls.Query) {
            1 { $cached }
            2 { [pscustomobject]@{ DeviceId = 'device'; LoggedOnUsers = '[]' } }
            3 { [pscustomobject]@{ DeviceId = 'device'; SoftwareName = 'app'; SoftwareVersion = '1'; SoftwareVendor = 'vendor' } }
        }
        return @{ Results = @($row) }
    }
    if (($case -eq 'partial' -and $calls.Query -gt 1) -or $case -in 'empty','empty-no-cache') { return @{ Results = @() } }
    if ($calls.Query -eq $denyAt) { throw (Get-HttpFailure $httpCode) }
    @{ Results = @([pscustomobject]@{ CveId = 'CVE-2026-0002' }) }
}
function Get-BlobContent {
    param($BlobName, $DestinationPath)
    if ($case -eq 'storage') { throw (Get-HttpFailure 403) }
    if ($BlobName -notin $existingBlobs -or $BlobName.Contains('/')) { throw 'Invalid fallback.' }
    $calls.Blob++
    if ($case -eq 'empty-plain-dated' -and $BlobName -eq 'AdvancedHunting_Current.json') {
        [IO.File]::WriteAllText($DestinationPath, '[]')
        return
    }
    if ($case -eq 'dated-merge' -and $BlobName -like '*2025-12-01.json.gz') {
        Write-NdjsonRecordsFile -Path $DestinationPath -Records @(
            [pscustomobject]@{ CveId = $cached.CveId; VulnerabilityDescription = 'Outdated' }
            [pscustomobject]@{ CveId = 'CVE-2025-0003'; VulnerabilityDescription = 'Older only' }
        )
        return
    }
    Write-NdjsonRecordsFile -Path $DestinationPath -Records @($cached)
}
# Capture Stage E's receipt inputs and the actual serialized terminal status.
function Export-ToBlobStorage {
    param($PublicationSourceHealth, $PublicationRunId)
    $calls.Health = $PublicationSourceHealth
    $calls.RunId = $PublicationRunId
    $Script:DashboardPublicationOutcome = 'DashboardPublished'
}
function Get-PipelineStatusSnapshot { @{ ETag = $null } }
function Set-BlobContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory capture only.')]
    param($SourcePath)
    $calls.Status = Get-Content -LiteralPath $SourcePath -Raw | ConvertFrom-Json
}
$Script:AdvancedHuntingUrl = 'https://graph.microsoft.com/v1.0/security/runHuntingQuery'
$Script:MdeBulkExportUrl = $Script:MdeApiUrl = 'https://example.invalid/'
$StorageAccountName = $storageToken = 'synthetic'
$mdeHeaders = @{}
$generatedOnUtc = '2026-01-01T00:00:00Z'
$normalizedQuality = $null
$cached = [pscustomobject]@{ CveId = 'CVE-2026-0001'; VulnerabilityDescription = 'Synthetic cache' }
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('hunting-' + [guid]::NewGuid().ToString('N'))
try {
    $Export = 'BlobStorage'
    $DashboardDeliveryMode = 'SelfContained'
    $dashboardStatusBlobName = 'dashboard.html'
    $useDualDashboard = $false
    $useGzip = $UseBoundedPublicationMetadataReader = $true
    $legacyMachineBlobs = $legacyAdvancedHuntingBlobs = $legacyVulnerabilityBlobs = @()
    $vulnCount = $deviceCount = $cveCount = $finalSize = 1
    $tempDashboards = Join-Path $tempRoot dashboards
    [void][IO.Directory]::CreateDirectory($tempDashboards)
    $dashboardStatusOutputPath = Join-Path $tempDashboards $dashboardStatusBlobName
    [IO.File]::WriteAllText($dashboardStatusOutputPath, 'synthetic')
    foreach ($publisher in 'azure/Invoke-DashboardPipeline.ps1', 'azure/function-app/ExportAndGenerate/run.ps1') {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root $publisher), [ref]$null, [ref]$null)
        foreach ($name in 'Invoke-MdeAdvancedHuntingStoreRefresh','Restore-PipelineHuntingCache','Assert-ExportGenerationManifest',
            'Resolve-PipelineExecutionHostDescriptor','Set-PipelineExecutionStage','Write-PipelineExecutionStatus',
            'Get-PipelineMemorySnapshot','Add-PipelineMemorySample','Get-PipelineMemorySummary') {
            $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        $start = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$vulnerabilitySnapshotDate' }, $true)
        $end = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$Script:PipelineHuntingHealth.advancedHuntingRefresh' }, $true)
        $meta = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$dataQualityMeta' }, $true)
        $stage = [scriptblock]::Create($ast.Extent.Text.Substring($start.Extent.StartOffset, $end.Extent.EndOffset - $start.Extent.StartOffset) + "`n" + $meta.Extent.Text)
        $init = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$Script:BlobContainers' }, $true)
        $ready = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$Script:PipelineCompiledMemoryTelemetry' }, $true)
        $initialize = [scriptblock]::Create($ast.Extent.Text.Substring($init.Extent.StartOffset, $ready.Extent.EndOffset - $init.Extent.StartOffset))
        $first = $ast.Find({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Export-ToBlobStorage' }, $true)
        $last = $ast.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$finalStatusUploaded' }, $true)
        $publish = [scriptblock]::Create($ast.Extent.Text.Substring($first.Extent.StartOffset, $last.Extent.EndOffset - $first.Extent.StartOffset))
        foreach ($case in 'current-cache','generation-cache','plain','dated','dated-gzip','dated-merge','absent','generation','empty','empty-no-cache','partial','complete','disabled','saved',
            'empty-gzip','empty-plain-dated','empty-gzip-dated','empty-committed','unusable','negative-evidence',
            'bad-request','throttled','server','text','mde','token','header','storage','local') {
            $tempExports = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($tempExports)
            $IncludeAdvancedHunting = $case -ne 'disabled'
            $UseExistingExportsOnly = $case -eq 'saved'
            . $initialize
            $calls = @{ Query = 0; Blob = 0 }
            $current = Get-AdvancedHuntingCurrentPath -BasePath $tempExports
            $exportSnapshot = @{ Manifest = if ($case -eq 'generation') { @{ Files = @() } } }
            $existingBlobs = @('../AdvancedHunting_Current.json')
            if ($case -in 'current-cache','generation-cache','empty','saved','empty-gzip','empty-committed','empty-gzip-dated','unusable','negative-evidence') {
                if ($case -in 'empty-gzip','empty-committed','empty-gzip-dated') { Write-GzipTextFile -Path $current -Content '[]' }
                elseif ($case -eq 'unusable') { Write-GzipTextFile -Path $current -Content '[{"DeviceId":"device","LoggedOnUsers":"[]"},{"CveId":"CVE-2026-0001"}]' }
                elseif ($case -eq 'negative-evidence') { Write-GzipTextFile -Path $current -Content '{"CveId":"CVE-2026-0001","IsExploitAvailable":false}' }
                else { Write-NdjsonRecordsFile -Path $current -Records @($cached) }
                $prior = (Get-FileHash $current).Hash
                if ($case -in 'generation-cache','empty-committed') {
                    $generation = 'a' * 32
                    $member = [pscustomobject]@{
                        Name = $Script:AdvancedHuntingCurrentFileName
                        BlobName = "_generations/$generation/$Script:AdvancedHuntingCurrentFileName"
                        Length = (Get-Item $current).Length
                        Sha256 = $prior.ToLowerInvariant()
                    }
                    $exportSnapshot.Manifest = [pscustomobject]@{ Version = 1; Generation = $generation; Files = @($member) }
                    Assert-ExportGenerationManifest -Manifest $exportSnapshot.Manifest
                    $existingBlobs = @($member.Name)
                }
                if ($UseExistingExportsOnly) { [IO.File]::WriteAllText((Get-MachineCurrentPath $tempExports), '') }
            }
            if ($case -in 'plain','storage','generation') { $existingBlobs += 'AdvancedHunting_Current.json' }
            if ($case -in 'empty-plain-dated','empty-committed') { $existingBlobs += 'AdvancedHunting_Current.json' }
            if ($case -in 'empty-plain-dated','empty-gzip-dated','empty-committed') { $existingBlobs += 'AdvancedHunting_1_2026-01-01.json.gz' }
            if ($case -eq 'dated') { $existingBlobs += 'AdvancedHunting_1_2026-01-01.json' }
            if ($case -eq 'dated-gzip') { $existingBlobs += 'AdvancedHunting_2_2026-01-01.json.gz' }
            if ($case -eq 'dated-merge') { $existingBlobs += 'AdvancedHunting_2_2025-12-01.json.gz','AdvancedHunting_1_2026-01-01.json' }
            $denyAt = if ($case -eq 'current-cache') { 3 } elseif ($case -eq 'partial') { 0 } else { 1 }
            $httpCode = switch ($case) {
                'bad-request' { 400 }
                'throttled' { 429 }
                'server' { 503 }
                'plain' { 401 }
                default { 403 }
            }
            $failure = $null
            try {
                if ($case -eq 'local') {
                    $null = Invoke-MdeAdvancedHuntingStoreRefresh -Headers @{} -OutputPath $tempExports -QueryUrl $Script:AdvancedHuntingUrl
                }
                else { $output = (. $stage *>&1) -join "`n" }
            }
            catch { $failure = $_ }
            if ($case -in 'bad-request','throttled','server','text','mde','token','header','storage','local') {
                if (-not $failure -or $failure.Exception.Message -notlike 'synthetic*') { throw "Expected original error for $case. $failure" }
                continue
            }
            if ($failure) { throw $failure }
            $expected = switch ($case) {
                { $_ -in 'absent','generation','empty-gzip','empty-committed','unusable' } { 'degraded-unavailable' }
                { $_ -in 'saved','empty' } { 'retained' }
                'empty-no-cache' { 'unavailable' }
                'partial' { 'partial' }
                'complete' { 'current' }
                'disabled' { 'disabled' }
                default { 'degraded-retained' }
            }
            if ($dataQualityMeta.advancedHuntingRefresh -ne $expected) { throw "Incorrect health for $case." }
            if ($case -in 'disabled','saved' -and $calls.Query) { throw 'Unexpected Graph request.' }
            if ($UseExistingExportsOnly) {
                . $publish
                if (-not $finalStatusUploaded -or $calls.Status.collection -ne 'saved-exports' -or $calls.Health.collection -ne 'saved-exports' -or
                    $null -ne $calls.Status.vulnerabilitySnapshotDate -or $null -ne $calls.Health.vulnerabilitySnapshotDate) {
                    throw 'Saved legacy replay claimed fresh coverage.'
                }
            }
            if ($case -in 'current-cache','generation-cache','empty','saved','negative-evidence' -and ($calls.Blob -or (Get-FileHash $current).Hash -cne $prior)) { throw 'Cache changed or re-downloaded.' }
            if ($expected -like 'degraded-*') {
                if ($dataQualityMeta.collection -ne 'fresh-mde' -or $dataQualityMeta.advancedHuntingHttpStatus -ne $httpCode -or
                    $calls.Query -ne $denyAt -or $output -notmatch 'ThreatHunting.Read.All' -or $output -match 'returned no results|synthetic response') {
                    throw "Wrong degraded path for $case."
                }
                $guidance = if ($httpCode -eq 401) { 'managed identity and token audience' } else { 'Privileged Role Administrator' }
                if ($output -notmatch $guidance) { throw "Missing guidance for $httpCode." }
                . $publish
                if (-not $finalStatusUploaded -or $calls.Status.status -ne 'succeeded' -or $calls.Status.stage -ne 'Completed' -or
                    -not $calls.RunId -or $calls.RunId -cne $calls.Status.runId -or $calls.Health.collection -ne 'fresh-mde' -or
                    $calls.Status.collection -ne 'fresh-mde' -or $calls.Health.vulnerabilitySnapshotDate -cne '2026-01-01' -or
                    $calls.Status.vulnerabilitySnapshotDate -cne $calls.Health.vulnerabilitySnapshotDate -or
                    $calls.Health.advancedHuntingRefresh -ne $expected -or $calls.Health.advancedHuntingHttpStatus -ne $httpCode -or
                    $calls.Status.advancedHuntingRefresh -ne $expected -or $calls.Status.advancedHuntingHttpStatus -ne $httpCode) {
                    throw "Stage E lost degraded health for $case."
                }
                if ($expected -eq 'degraded-retained') {
                    if (($case -eq 'empty-plain-dated' -and $calls.Blob -ne 2) -or ($case -eq 'empty-gzip-dated' -and $calls.Blob -ne 1)) {
                        throw 'Empty pre-generation current did not fall through to dated cache.'
                    }
                    $bundle = Read-AdvancedHuntingBundle -Path $tempExports
                    if (-not $bundle.AdvancedHuntingData.ContainsKey($cached.CveId) -or
                        $Script:AdvancedHuntingCurrentFileName -notin (Get-ExportTransferArtifactNames $tempExports)) { throw 'Cache was lost.' }
                    if ($case -eq 'dated-merge' -and ($calls.Blob -ne 2 -or (Get-ChildItem $tempRoot -File -Filter 'AdvancedHunting_*') -or
                        -not $bundle.AdvancedHuntingData.ContainsKey('CVE-2025-0003') -or
                        $bundle.AdvancedHuntingData[$cached.CveId].VulnerabilityDescription -ne $cached.VulnerabilityDescription)) {
                        throw 'Dated cache merge, download count or cleanup failed.'
                    }
                }
                elseif ($case -in 'empty-gzip','empty-committed','unusable') {
                    if ($calls.Blob -or (Get-FileHash $current).Hash -cne $prior) { throw 'Changed empty cache or crossed generation boundary.' }
                }
                elseif ($calls.Blob -or (Test-Path $current)) { throw 'Invented cache or crossed generation boundary.' }
            }
            elseif ($output -match 'ThreatHunting.Read.All') { throw 'False authorization warning.' }
        }
        Write-Output "$publisher passed 29 hunting cases."
    }
}
finally { if (Test-Path $tempRoot) { Remove-Item $tempRoot -Recurse -Force } }
