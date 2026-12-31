#Requires -Version 7.6
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot 'build/Import-SharedHelpers.ps1')
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'build/azure/runbook-source.ps1'), [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in @('Assert-ExportGenerationManifest', 'Get-ExportPublicationSnapshot', 'Receive-ExportGeneration', 'Publish-ExportGeneration', 'Compress-GzipFile', 'Expand-GzipFile')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if (-not $definition) { throw "Missing production function $name" }
    . ([scriptblock]::Create($definition.Extent.Text))
}
$fixtureAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'SharedHelperRegression.Support.ps1'), [ref]$null, [ref]$null)
$fixtureDefinition = $fixtureAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-TestVulnRow' }, $true)
. ([scriptblock]::Create($fixtureDefinition.Extent.Text))

$Script:BlobContainers = @{ Exports = 'exports' }
$Script:BlobAccessTiers = @{ Exports = 'Hot' }
$script:Blobs = @{}
$script:Version = 0
$script:UploadCount = 0
$script:FailAt = 0
$script:CommitThenFail = $false
$script:FailRead = $false
$script:HideReadbackOnFailure = $false
$script:CorruptUploadAt = 0
$script:ObserveUploads = $false
$script:ExpectedId = 'old'
$script:PointerName = '_publication/exports.current.json'

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Assert-Failure([scriptblock]$Action, [string]$Message) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Assert-True $failed $Message
}
function Invoke-HttpFailure([int]$Code) {
    $exception = [System.Exception]::new("Synthetic HTTP $Code")
    $exception.Data['StatusCode'] = $Code
    throw $exception
}
function Get-BlobErrorStatusCode {
    param($ErrorRecord)
    return $ErrorRecord.Exception.Data['StatusCode']
}
function Get-BlobHeader {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'In-memory storage mock preserves production signature.')]
    param($StorageToken)
    return @{}
}
function Invoke-WebRequestWithRetry {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'In-memory storage mock preserves production signature.')]
    param($Uri, $Method, $Headers)
    if ($script:FailRead) { throw 'Synthetic unavailable pointer readback' }
    Assert-True ($Uri -like "*/exports/$script:PointerName") 'Unexpected snapshot request.'
    if (-not $script:Blobs.ContainsKey($script:PointerName)) { Invoke-HttpFailure 404 }
    return [pscustomobject]@{
        Headers = @{ ETag = @('"version-' + $script:Version + '"') }
        Content = [System.Text.Encoding]::UTF8.GetString($script:Blobs[$script:PointerName])
    }
}
function Get-BlobContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'In-memory storage mock preserves production signature.')]
    param($AccountName, $Container, $BlobName, $DestinationPath, $StorageToken)
    if ($script:FailRead) { throw 'Synthetic unavailable readback' }
    if (-not $script:Blobs.ContainsKey($BlobName)) { Invoke-HttpFailure 404 }
    [void](New-Item -Path (Split-Path $DestinationPath -Parent) -ItemType Directory -Force)
    [System.IO.File]::WriteAllBytes($DestinationPath, $script:Blobs[$BlobName])
}
function Set-BlobContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory storage mock.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'In-memory storage mock preserves production signature.')]
    param($AccountName, $Container, $BlobName, $SourcePath, $StorageToken, $ContentType, $AccessTier, $Conditions)
    $script:UploadCount++
    if ($Conditions.ContainsKey('If-None-Match') -and $script:Blobs.ContainsKey($BlobName)) { Invoke-HttpFailure 412 }
    if ($Conditions.ContainsKey('If-Match') -and $Conditions['If-Match'] -cne ('"version-' + $script:Version + '"')) { Invoke-HttpFailure 412 }
    if ($script:UploadCount -eq $script:FailAt -and -not $script:CommitThenFail) { throw 'Synthetic upload interruption' }
    $script:Blobs[$BlobName] = [System.IO.File]::ReadAllBytes($SourcePath)
    if ($script:UploadCount -eq $script:CorruptUploadAt) { $script:Blobs[$BlobName] = [byte[]]@(0, 1, 2) }
    if ($BlobName -eq $script:PointerName) { $script:Version++ }
    if ($script:ObserveUploads) {
        $expected = if ($BlobName -eq $script:PointerName) { 'new' } else { $script:ExpectedId }
        Assert-VisibleStore -ExpectedId $expected
    }
    if ($script:UploadCount -eq $script:FailAt -and $script:CommitThenFail) {
        if ($script:HideReadbackOnFailure) { $script:FailRead = $true }
        throw 'Synthetic committed response loss'
    }
}
function Publish-Store([string]$Path, $Snapshot) {
    $null = Publish-ExportGeneration -AccountName fixture -StorageToken synthetic -ExportsPath $Path -Snapshot $Snapshot
}
function Get-Snapshot { Get-ExportPublicationSnapshot -AccountName fixture -StorageToken synthetic }
function Assert-VisibleStore([string]$ExpectedId, $Snapshot = (Get-Snapshot)) {
    $readPath = Join-Path $script:Root ([guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $readPath -ItemType Directory)
    Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $Snapshot -DestinationPath $readPath
    $rows = @(Read-VulnContentStoreRow -BasePath $readPath)
    $current = @($rows | Where-Object { $_.Id -eq $ExpectedId })
    Assert-True ($current.Count -eq 1) 'Expected intact dictionary/ref identity.'
    Assert-True ($current[0].DeviceId -eq "device-$ExpectedId") 'Dictionary/ref device mismatch.'
    Assert-True ($current[0].SoftwareVersion -eq $(if ($ExpectedId -eq 'old') { '1.0' } else { '2.0' })) 'Dictionary/ref version mismatch.'
    Assert-True (Test-VulnContentStoreExistence -BasePath $readPath) 'Expected complete content store.'
    foreach ($file in $Snapshot.Manifest.Files) {
        Assert-True ((Get-FileSha256Hex -Path (Join-Path $readPath $file.Name)) -ceq $file.Sha256) 'Raw/current/history file parity failed.'
    }
}

function Test-SequentialExportRefresh {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'The generated pipeline stages consume these variables.')]
    param()
    $script:Blobs = @{}
    $script:Version = 0
    $StorageAccountName = $storageToken = 'synthetic'
    $Script:MdeApiUrl = $Script:MdeBulkExportUrl = 'https://example.invalid/bulk'
    $IncludeAdvancedHunting = $false
    $Script:PipelineHuntingHealth = @{}
    $snapshotDate = '2026-01-01'
    $secondGroup = '2'
    $replacementIds = @()
    $payloadVersion = '1'
    function Get-BlobList { $script:Blobs.Keys }
    function Write-MemoryUsage {}
    function Invoke-FullGarbageCollection {}
    function Invoke-MdeMachineStoreRefresh {
        $path = Get-MachineCurrentPath $tempExports
        Write-GzipTextFile -Path $path -Content '{"id":"device-001"}'
        @{ MigratedLegacy = $false; OutputFiles = @($path) }
    }
    function Invoke-RestMethodWithRetry {
        if ($UseExistingExportsOnly) { throw 'Saved replay requested fresh data.' }
        if ($replacementIds.Count) {
            return @{ exportFiles = @(foreach ($part in 1..$replacementIds.Count) {
                "https://example.invalid/flat-va/$snapshotDate/set/json/_RbacGroupId=$secondGroup/$part"
            }) }
        }
        @{ exportFiles = @(
            "https://example.invalid/flat-va/$snapshotDate/set/json/_RbacGroupId=1/1"
            "https://example.invalid/flat-va/$snapshotDate/set/json/_RbacGroupId=1/2"
            "https://example.invalid/flat-va/$snapshotDate/set/json/_RbacGroupId=$secondGroup/3"
        ) }
    }
    $pointerRequest = ${function:Invoke-WebRequestWithRetry}
    function Invoke-WebRequestWithRetry {
        param($Uri, $OutFile)
        if (-not $OutFile) { return & $pointerRequest -Uri $Uri }
        $part = ([uri]$Uri).Segments[-1]
        $id = if ($replacementIds.Count) { $replacementIds[[int]$part-1] } else { "$snapshotDate-$part" }
        $row = Get-TestVulnRow -Id $id -CveId "CVE-2026-000$part" -SnapshotDate $snapshotDate -Version $payloadVersion
        # Later replacements report only today's window for a continuing ID.
        if ($payloadVersion -eq '1' -and $id -match '^(\d{4}-\d{2}-\d{2})-') { $row.FirstSeenTimestamp = $Matches[1] }
        Write-GzipTextFile -Path $OutFile -Content ($row | ConvertTo-Json -Compress)
    }

    # Execute the generated restore and collection stages in clean job directories.
    $automation = 'azure/Invoke-DashboardPipeline.ps1'
    $flex = 'azure/function-app/ExportAndGenerate/run.ps1'
    $stages = @{}
    foreach ($publisher in $automation,$flex) {
        $source = Get-Content (Join-Path $repoRoot $publisher) -Raw
        $restore = $source.IndexOf('$exportSnapshot = Get-ExportPublicationSnapshot')
        $templates = $source.IndexOf('# Download templates', $restore)
        $collect = $source.IndexOf('$vulnerabilitySnapshotDate = $null', $templates)
        $finish = $source.IndexOf('$Script:PipelineHuntingHealth.advancedHuntingRefresh =', $collect)
        $stages[$publisher] = [scriptblock]::Create($source.Substring($restore, $templates - $restore) + "`n" + $source.Substring($collect, $finish - $collect))
    }
    function Invoke-MultipartRefresh {
        param([string]$Publisher, [string[]]$ExpectedIds, [switch]$UseExistingExportsOnly)
        $mdeHeaders = @{}
        $tempRoot = Join-Path $script:Root ([guid]::NewGuid().ToString('N'))
        $tempExports = Join-Path $tempRoot exports
        [void][IO.Directory]::CreateDirectory($tempExports)
        $null = . $stages[$Publisher]
        Publish-Store $tempExports $exportSnapshot

        $snapshot = Get-Snapshot
        $readback = Join-Path $tempRoot readback
        Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $snapshot -DestinationPath $readback
        $raw = @(Get-VulnLegacySnapshotFile -BasePath $readback)
        if (-not $UseExistingExportsOnly) {
            Assert-True ($raw.Count -eq 0) 'A fresh generation published raw inputs.'
        }
        $ids = @(Read-VulnContentStoreRow -BasePath $readback | ForEach-Object Id | Sort-Object)
        Assert-True (($ids -join ',') -ceq ($ExpectedIds -join ',')) "Unexpected current/history identities: $ids"
        $current = @(Read-VulnNdjsonRecordsFromPath -Path (Get-VulnCurrentPath $readback) | ForEach-Object Id | Sort-Object)
        $expectedCurrent = if ($replacementIds.Count) { ($replacementIds | Sort-Object) -join ',' } else { "$snapshotDate-1,$snapshotDate-2,$snapshotDate-3" }
        Assert-True (($current -join ',') -ceq $expectedCurrent) 'Current rows lost a part or mixed in stale data.'
        Write-Host "Verified $Publisher saved=$UseExistingExportsOnly date=$snapshotDate rows=$($ids.Count) raw=$($raw.Count)"
        return $readback
    }

    $firstIds = @('2026-01-01-1','2026-01-01-2','2026-01-01-3')
    foreach ($publisher in $automation,$flex,$automation) {
        $published = Invoke-MultipartRefresh $publisher $firstIds
    }
    Assert-True ($script:Version -eq 1) 'Identical same-day refreshes should reuse the verified generation.'
    $dayOne = Get-Snapshot

    # Recreate a generation written by an older publisher with unconsumed
    # multipart files. Replay it as saved data, then recover on a fresh run.
    foreach ($name in '1_2026-01-01_part_0','1_2026-01-01_part_1','2_2026-01-01_part_0') {
        $row = Get-TestVulnRow -Id "old-$name" -CveId 'CVE-2026-0010' -SnapshotDate $snapshotDate -Version '1'
        Write-GzipTextFile -Path (Join-Path $published "VulnExport_$name.json.gz") -Content ($row | ConvertTo-Json -Compress)
    }
    Publish-Store $published (Get-Snapshot)
    $prior = Get-Snapshot
    Assert-True ($prior.Manifest.Files.Count -eq 8) 'Expected five canonical files plus three raw members.'
    $saved = Invoke-MultipartRefresh $automation $firstIds -UseExistingExportsOnly
    Assert-True (@(Get-VulnLegacySnapshotFile $saved).Count -eq 3) 'Saved replay discarded unconsumed raw parts.'
    $null = Invoke-MultipartRefresh $flex $firstIds
    Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $prior -DestinationPath (Join-Path $script:Root prior)
    $snapshotDate = '2026-01-02'
    $bothDays = $firstIds + @('2026-01-02-1','2026-01-02-2','2026-01-02-3')
    $second = Invoke-MultipartRefresh $automation $bothDays
    $dayTwo = Get-Snapshot

    # A verified Jan 2 generation can still contain already-covered Jan 1
    # parts. Ignore those copies only, never an actual incoming backfill.
    foreach ($raw in Get-VulnLegacySnapshotFile $saved) { Copy-Item -LiteralPath $raw.FullName -Destination $second }
    Publish-Store $second $dayTwo
    $withLeftovers = Get-Snapshot
    $snapshotDate = '2026-01-03'
    $threeDays = $bothDays + @('2026-01-03-1','2026-01-03-2','2026-01-03-3')
    $null = Invoke-MultipartRefresh $flex $threeDays
    Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $withLeftovers -DestinationPath (Join-Path $script:Root leftovers)
    $snapshotDate = '2026-01-01'
    $before = $script:UploadCount
    $errorText = try { Invoke-MultipartRefresh $automation $firstIds } catch { $_.Exception.Message }
    Assert-True ($errorText -like '*older than*' -and $script:UploadCount -eq $before) 'Fresh backfill bypassed the store guard.'

    # A pre-generation root contains Jan 1 canonical data and outstanding
    # Jan 2 multipart data. A stale Jan 3 part must yield to the fresh set.
    $roots = @{}
    foreach ($member in $dayOne.Manifest.Files) { $roots[$member.Name] = $script:Blobs[$member.BlobName] }
    foreach ($index in 1..3) {
        $row = Get-TestVulnRow -Id "2026-01-02-$index" -CveId "CVE-2026-000$index" -SnapshotDate '2026-01-02' -Version '1'
        $roots["VulnExport_1_2026-01-02_part_$($index-1).json"] = [Text.Encoding]::UTF8.GetBytes(($row | ConvertTo-Json -Compress))
    }
    $roots['VulnExport_9_2026-01-03_part_0.json'] = [Text.Encoding]::UTF8.GetBytes('{"Id":"stale"}')
    $script:Blobs = $roots.Clone()
    $script:Version = 0
    $snapshotDate = '2026-01-03'
    $null = Invoke-MultipartRefresh $automation $threeDays
    foreach ($name in $roots.Keys) {
        Assert-True ([object]::ReferenceEquals($roots[$name], $script:Blobs[$name])) 'Migration changed a legacy root.'
    }
    Write-Host 'Covered immutable leftovers, incoming backfill rejection and outstanding multipart root migration passed.'

    # Restore Jan 2, then replace Jan 3 repeatedly across both publishers.
    # One earlier row closes on the first run, a second on the next run.
    $script:Blobs = @{}
    $script:Version = 0
    foreach ($raw in Get-VulnLegacySnapshotFile $second) { Remove-Item -LiteralPath $raw.FullName }
    Publish-Store $second (Get-Snapshot)
    $replacementIds = @('2026-01-02-2','2026-01-02-3','temporary')
    $null = Invoke-MultipartRefresh $automation ($bothDays + 'temporary')
    $replacementIds = @('2026-01-02-2','added')
    $secondGroup = '7'
    $payloadVersion = '2'
    $changed = Invoke-MultipartRefresh $flex ($bothDays + 'added')
    $changedVersion = $script:Version
    $null = Invoke-MultipartRefresh $automation ($bothDays + 'added')
    Assert-True ($script:Version -eq $changedVersion) 'Identical replacement changed the generation.'
    $rows = @(Read-VulnContentStoreRow -BasePath $changed)
    $carry = $rows | Where-Object Id -eq '2026-01-02-2'
    Assert-True ($carry.SoftwareVersion -eq '2' -and $carry.FirstSeenTimestamp -eq '2026-01-02' -and $carry.LastSeenTimestamp -eq '2026-01-03') 'Same-date change lost payload or continuity.'
    foreach ($row in $rows) {
        Assert-True ($row.FirstSeenTimestamp -le $row.LastSeenTimestamp) 'Inverted observation window.'
        if ($row.Id -in $firstIds) { Assert-True ($row.LastSeenTimestamp -eq '2026-01-01') 'Prior history changed.' }
        if ($row.Id -in '2026-01-02-1','2026-01-02-3') { Assert-True ($row.LastSeenTimestamp -eq '2026-01-02') 'Incorrect closure date.' }
    }
    Assert-True ((Test-VulnHistoryFile -Path (Get-VulnHistoryPath $changed '2026Q1')) -eq 2) 'Duplicate or missing history date.'
    Assert-True ((Test-VulnHistoryRowSidecarMatch -HistoryPath (Get-VulnHistoryPath $changed '2026Q1') -RowsPath (Get-VulnHistoryRowsPath $changed '2026Q1')) -eq 5) 'History row sidecar lost a closure.'
    $payloadVersion = '3'
    $updated = Invoke-MultipartRefresh $automation ($bothDays + 'added')
    Assert-True (@(Read-VulnContentStoreRow $updated | Where-Object SoftwareVersion -eq '3').Count -eq 2) 'A content-only replacement was skipped.'
    # A previously closed identity can reappear today. Its two intervals
    # must remain disjoint, including on a retry after a failed transaction.
    $replacementIds = @('2026-01-02-1','2026-01-02-2')
    $before = $script:UploadCount
    $errorText = try {
        & {
            function Publish-StoreFilesTransactional { throw 'Synthetic transaction failure' }
            Invoke-MultipartRefresh $flex $bothDays
        }
    }
    catch { $_.Exception.Message }
    Assert-True ($errorText -eq 'Synthetic transaction failure' -and $before -eq $script:UploadCount) 'Failed replacement published a generation.'
    $reopened = Invoke-MultipartRefresh $flex (@($bothDays + '2026-01-02-1') | Sort-Object)
    $intervals = @(Read-VulnContentStoreRow $reopened | Where-Object Id -eq '2026-01-02-1' | Sort-Object FirstSeenTimestamp)
    Assert-True ($intervals.Count -eq 2 -and $intervals[0].LastSeenTimestamp -eq '2026-01-02' -and $intervals[1].FirstSeenTimestamp -eq '2026-01-03') 'Reopened intervals overlap.'
    $replacementIds = @()
    $payloadVersion = '1'
    $snapshotDate = '2026-01-02'
    Write-Host 'Same-date replacement, changed partitioning, removal, continuity, content-only update and identical replay passed.'

    # A raw-only generation must retain all older parts but no stale members
    # of the incoming date, including a bucket missing from the fresh export.
    $legacyOnly = Join-Path $script:Root 'raw-only'
    [void][IO.Directory]::CreateDirectory($legacyOnly)
    foreach ($index in 1..3) {
        $row = Get-TestVulnRow -Id $firstIds[$index-1] -CveId "CVE-2026-000$index" -SnapshotDate '2026-01-01' -Version '1'
        Write-GzipTextFile -Path (Join-Path $legacyOnly "VulnExport_1_2026-01-01_part_$($index-1).json.gz") -Content ($row | ConvertTo-Json -Compress)
    }
    foreach ($bucket in 1,9) {
        $row = Get-TestVulnRow -Id "stale-$bucket" -CveId 'CVE-2026-0099' -SnapshotDate $snapshotDate -Version '1'
        Write-GzipTextFile -Path (Join-Path $legacyOnly "VulnExport_${bucket}_2026-01-02_part_0.json.gz") -Content ($row | ConvertTo-Json -Compress)
    }
    Publish-Store $legacyOnly (Get-Snapshot)
    $null = Invoke-MultipartRefresh $flex $bothDays

    # A part the store would filter out must stop the whole import.
    $secondGroup = 'unknown'
    $before = $script:UploadCount
    $errorText = try { Invoke-MultipartRefresh $automation $bothDays } catch { $_.Exception.Message }
    Assert-True ($errorText -like 'Unrecognized bulk vulnerability snapshot*' -and $script:UploadCount -eq $before) 'An incomplete export was accepted.'

    # Unrelated publication callers must still fail on colliding output names.
    $duplicate = Join-Path $legacyOnly 'VulnExport_1_2026-01-02_part_0.json'
    Expand-GzipFile -InputPath "$duplicate.gz" -OutputPath $duplicate
    $before = $script:UploadCount
    $errorText = try { Publish-Store $legacyOnly (Get-Snapshot); '' } catch { $_.Exception.Message }
    Assert-True ($errorText -ceq 'Duplicate export generation filename.' -and $script:UploadCount -eq $before) 'Duplicate guard was bypassed.'
    Write-Host 'Sequential multipart publication, prior generation recovery, saved replay and duplicate guard passed.'
}

$script:Root = Join-Path ([System.IO.Path]::GetTempPath()) ('atomic-export-regression-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $script:Root -ItemType Directory)
try {
    Test-SequentialExportRefresh
    $script:Blobs = @{}; $script:Version = 0
    $old = Join-Path $script:Root 'old'
    $new = Join-Path $script:Root 'new'
    [void](New-Item -Path $old, $new -ItemType Directory)
    foreach ($pair in @(@($old, 'old', '2026-01-01', '1.0'), @($new, 'new', '2026-01-02', '2.0'))) {
        if ($pair[1] -eq 'new') {
            foreach ($name in (Get-ExportTransferArtifactNames -BasePath $old)) { Copy-Item -LiteralPath (Join-Path $old $name) -Destination $new }
        }
        $source = Join-Path $pair[0] ("VulnExport_1_$($pair[2]).json")
        $row = Get-TestVulnRow -Id $pair[1] -CveId $(if ($pair[1] -eq 'old') { 'CVE-2026-0001' } else { 'CVE-2026-0002' }) -SnapshotDate $pair[2] -Version $pair[3]
        $row.DeviceId = "device-$($pair[1])"
        Write-NdjsonRecordsFile -Path $source -Records @($row)
        Publish-VulnerabilityHistoryStore -OutputPath $pair[0] -DownloadedFiles @($source) | Out-Null
        # Enrichment travels in the same generation as the vulnerability files.
        foreach ($name in @($Script:MachineCurrentFileName, $Script:AdvancedHuntingCurrentFileName)) {
            Write-GzipTextFile -Path (Join-Path $pair[0] $name) -Content ('{"generation":"' + $pair[1] + '"}')
        }
        Set-Content -LiteralPath (Join-Path $pair[0] 'synthetic-manifest.json') -Value ('{"generation":"' + $pair[1] + '"}') -Encoding utf8
    }
    $absent = Get-Snapshot
    Assert-True ($null -eq $absent.Manifest) 'Missing pointer should admit read-only legacy migration.'
    # Frozen pre-migration root files must never be overwritten or deleted.
    foreach ($file in (Get-ChildItem -LiteralPath $old -File)) { $script:Blobs[$file.Name] = [System.IO.File]::ReadAllBytes($file.FullName) }
    $legacy = $script:Blobs.Clone()
    Publish-Store $old $absent
    Assert-VisibleStore old
    $baseline = $script:Blobs.Clone()
    $baselineVersion = $script:Version
    $oldSnapshot = Get-Snapshot
    $fileCount = @(Get-ExportTransferArtifactNames -BasePath $new).Count
    Assert-True (@(Get-ExportTransferArtifactNames -BasePath $new | Where-Object { $_ -like 'VulnHistory*' }).Count -gt 0) 'Expected real history files in upload boundary coverage.'

    $script:UploadCount = 0
    $reused = Publish-ExportGeneration -AccountName fixture -StorageToken synthetic -ExportsPath $old -Snapshot $oldSnapshot
    $memberBytes = ($oldSnapshot.Manifest.Files | Measure-Object Length -Sum).Sum
    Assert-True ($script:UploadCount -eq 0 -and $reused -ceq $oldSnapshot.Manifest.Generation) 'Identical replay must verify and reuse without any PUT.'
    Write-Host "Identical replay avoided $($oldSnapshot.Manifest.Files.Count) member PUTs ($memberBytes bytes), plus pointer PUT."
    Publish-Store $new $oldSnapshot
    $historySnapshot = Get-Snapshot
    $historyBaseline = $script:Blobs.Clone()
    $historyVersion = $script:Version
    $changed = Join-Path $script:Root changed
    foreach ($member in @($Script:MachineCurrentFileName, ($historySnapshot.Manifest.Files.Name | Where-Object { $_ -like 'VulnHistory*' } | Select-Object -First 1))) {
        Copy-Item -LiteralPath $new -Destination $changed -Recurse
        $path = Join-Path $changed $member
        $bytes = [IO.File]::ReadAllBytes($path)
        $bytes[-1] = $bytes[-1] -bxor 1
        [IO.File]::WriteAllBytes($path, $bytes)
        Publish-Store $changed $historySnapshot
        Assert-True ((Get-Snapshot).Manifest.Generation -cne $historySnapshot.Manifest.Generation) "Same-length change to $member must publish."
        Remove-Item -LiteralPath $changed -Recurse -Force
        $script:Blobs = $historyBaseline.Clone(); $script:Version = $historyVersion
    }

    $script:Version++
    Assert-Failure { Publish-Store $new $historySnapshot } 'A new ETag must invalidate identical replay even for an unchanged manifest.'

    # Interruption at every immutable-file and pointer upload boundary leaves
    # the entire old generation readable. Retrying recovers to the new one.
    foreach ($boundary in 1..($fileCount + 1)) {
        $script:Blobs = $baseline.Clone(); $script:Version = $baselineVersion
        $script:UploadCount = 0; $script:FailAt = $boundary
        Assert-Failure { Publish-Store $new $oldSnapshot } "Upload boundary $boundary should interrupt."
        Assert-VisibleStore old
        $script:FailAt = 0
        Publish-Store $new (Get-Snapshot)
        Assert-VisibleStore new
        Assert-VisibleStore old $oldSnapshot
    }
    # Every committed-but-lost response is reconciled from real stored bytes.
    foreach ($boundary in 1..($fileCount + 1)) {
        $script:Blobs = $baseline.Clone(); $script:Version = $baselineVersion
        $script:UploadCount = 0; $script:FailAt = $boundary; $script:CommitThenFail = $true
        Publish-Store $new $oldSnapshot
        Assert-VisibleStore new
    }
    # If response loss cannot be reconciled, stop. A committed pointer is still
    # coherent; an uncommitted pointer still selects the complete prior store.
    $script:HideReadbackOnFailure = $true
    foreach ($boundary in 1..($fileCount + 1)) {
        $script:Blobs = $baseline.Clone(); $script:Version = $baselineVersion
        $script:UploadCount = 0; $script:FailAt = $boundary
        Assert-Failure { Publish-Store $new $oldSnapshot } 'Unavailable response-loss readback must stop.'
        $script:FailRead = $false
        Assert-VisibleStore $(if ($boundary -eq $fileCount + 1) { 'new' } else { 'old' })
    }
    $script:HideReadbackOnFailure = $false
    $script:FailAt = 0; $script:CommitThenFail = $false
    $script:Blobs = $baseline.Clone(); $script:Version = $baselineVersion
    $script:UploadCount = 0; $script:CorruptUploadAt = 1
    Assert-Failure { Publish-Store $new $oldSnapshot } 'Incorrect successful upload bytes must not publish.'
    Assert-VisibleStore old
    $script:CorruptUploadAt = 0
    $script:Blobs = $baseline.Clone(); $script:Version = $baselineVersion
    $script:ObserveUploads = $true
    Publish-Store $new $oldSnapshot
    $script:ObserveUploads = $false
    Assert-Failure { Publish-Store $old $oldSnapshot } 'A stale concurrent publisher must not replace the winner.'
    Assert-VisibleStore new
    Assert-VisibleStore old $oldSnapshot

    # Two first-generation writers use create-only CAS, never last-writer wins.
    $script:Blobs = $legacy.Clone(); $script:Version = 0
    Publish-Store $new $absent
    Assert-Failure { Publish-Store $old $absent } 'A stale legacy publisher must not replace a new pointer.'
    Assert-VisibleStore new
    foreach ($name in $legacy.Keys) {
        Assert-True ([Convert]::ToBase64String($legacy[$name]) -ceq [Convert]::ToBase64String($script:Blobs[$name])) 'Legacy canonical bytes were changed.'
    }

    $snapshot = Get-Snapshot
    $entry = $snapshot.Manifest.Files[0]
    $saved = $script:Blobs[$entry.BlobName]
    $script:Blobs[$entry.BlobName] = [byte[]]@(0, 1, 2)
    Assert-Failure { Publish-Store $new $snapshot } 'Replay cannot trust corrupt stored members.'
    Assert-Failure { Assert-VisibleStore new } 'Corrupt immutable bytes must fail closed.'
    $script:Blobs.Remove($entry.BlobName)
    Assert-Failure { Assert-VisibleStore new } 'Missing immutable bytes must fail closed.'
    $script:Blobs[$entry.BlobName] = $saved
    $script:Blobs[$script:PointerName] = [System.Text.Encoding]::UTF8.GetBytes('{broken')
    Assert-Failure { Get-Snapshot } 'Malformed pointer must not fall back to legacy.'
    $missingFieldManifest = [pscustomobject]@{ Version = 1; Generation = 'a' * 32 }
    Assert-Failure { Assert-ExportGenerationManifest -Manifest $missingFieldManifest } 'Missing manifest fields must fail closed.'
    Assert-Failure { Set-StrictMode -Off; Assert-ExportGenerationManifest -Manifest $missingFieldManifest } 'Validation must not rely on caller StrictMode.'
    $integerManifest = $snapshot.Manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json -Depth 12
    $integerManifest.Files[0].Length = [int]$integerManifest.Files[0].Length
    Assert-ExportGenerationManifest -Manifest $integerManifest
    $integerManifest.Files[0].Name = '../VulnCurrentRefs.json.gz'
    Assert-Failure { Assert-ExportGenerationManifest -Manifest $integerManifest } 'Integer lengths must not bypass path validation.'
    $snapshot.Manifest.Files[0].Name = '../VulnCurrentRefs.json.gz'
    Assert-Failure { Assert-ExportGenerationManifest -Manifest $snapshot.Manifest } 'Path traversal must be rejected.'

    # Exercise both legacy compression modes without mutating the source path.
    $plain = Join-Path $script:Root 'plain'
    [void](New-Item -Path $plain -ItemType Directory)
    $plainName = 'VulnExport_1_2026-01-03.json'
    $plainPath = Join-Path $plain $plainName
    Set-Content -LiteralPath $plainPath -Value '{"synthetic":"compression-control"}' -Encoding utf8
    foreach ($gzip in @($true, $false)) {
        $script:Blobs = @{}; $script:Version = 0
        $null = Publish-ExportGeneration -AccountName fixture -StorageToken synthetic -ExportsPath $plain -Snapshot $absent -UseGzip $gzip
        $snapshot = Get-Snapshot
        $expectedName = if ($gzip) { "$plainName.gz" } else { $plainName }
        Assert-True ($snapshot.Manifest.Files[0].Name -ceq $expectedName) 'Incorrect compressed generation filename.'
        $received = Join-Path $script:Root ([guid]::NewGuid().ToString('N'))
        Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $snapshot -DestinationPath $received
        $receivedPath = Join-Path $received $expectedName
        if ($gzip) {
            Expand-GzipFile -InputPath $receivedPath -OutputPath (Join-Path $received $plainName)
            $receivedPath = Join-Path $received $plainName
        }
        Assert-True ((Get-FileSha256Hex -Path $receivedPath) -ceq (Get-FileSha256Hex -Path $plainPath)) 'Compressed/uncompressed transfer changed source bytes.'
        Assert-True (-not (Test-Path -LiteralPath "$plainPath.gz")) 'Publication must not add compressed files to source exports.'
    }

    $bind = [scriptblock]::Create($ast.ParamBlock.Extent.Text + [Environment]::NewLine + '$Export')
    foreach ($target in @('SharePoint','StaticWebApp')) {
        Assert-Failure { & $bind -Export $target } "Unsupported destination $target passed parameter binding."
    }
    foreach ($mode in @('SelfContained','Hosted','Dual')) {
        Assert-True ((& $bind -DashboardDeliveryMode $mode -Export BlobStorage) -eq 'BlobStorage') "BlobStorage rejected $mode."
    }
    # Simulate a fresh job directory populated solely by generation transfer.
    $script:Blobs = $historyBaseline.Clone()
    $fresh = Join-Path $script:Root fresh
    Receive-ExportGeneration -AccountName fixture -StorageToken synthetic -Snapshot $historySnapshot -DestinationPath $fresh
    Assert-True ($null -eq (Get-NormalizedPayloadCacheEntry -BasePath $fresh)) 'Unexpected cache in fresh workspace.'
    $payload = Join-Path $script:Root payload.gz
    $noise = [byte[]]::new(1MB)
    [Random]::new(42).NextBytes($noise)
    Write-GzipTextFile -Path $payload -Content ([Convert]::ToBase64String($noise))
    $cache = Publish-NormalizedPayloadCache -BasePath $fresh -PayloadPath $payload -VulnCount 1 -DeviceCount 1 -CveCount 1
    Assert-True ((Get-FileSha256Hex -Path $cache.PayloadPath) -ceq (Get-FileSha256Hex -Path $payload)) 'Cache probe copy mismatch.'
    Assert-True (@(Get-ExportTransferArtifactNames -BasePath $fresh | Where-Object { $_ -like '.dashboard-cache/*' }).Count -eq 0) 'Transient payload entered export generation.'
    Write-Host "Fresh workspace cache miss. Excluded cache copy $((Get-Item $cache.PayloadPath).Length) bytes plus $((Get-Item $cache.ManifestPath).Length) manifest bytes."

    # Keep production wiring tied to the initial read snapshot, not a later GET.
    Assert-True ($ast.Extent.Text.Contains('dashboard-pipeline-$Script:PipelineRunId')) 'Concurrent runs must use unique local export workspaces.'
    $calls = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Export-ToBlobStorage' }, $true))
    Assert-True ($calls.Count -eq 1 -and @($calls | Where-Object { $_.Extent.Text -notlike '*-ExportSnapshot $exportSnapshot*' }).Count -eq 0) 'All production export targets must retain the read snapshot.'
    Write-Host "Atomic export publication passed: $fileCount file boundaries, pointer CAS, retries, response loss, concurrent readers/writers, hash failures and legacy migration."
}
finally {
    Remove-Item -LiteralPath $script:Root -Recurse -Force
}
