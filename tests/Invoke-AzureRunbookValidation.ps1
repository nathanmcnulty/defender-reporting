#Requires -Version 7.6

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$SubscriptionId,
    [Parameter(Mandatory = $true)][string]$AutomationAccountName,
    [Parameter(Mandatory = $true)][string]$AutomationResourceGroup,
    [Parameter(Mandatory = $true)][string]$RunbookName,
    [Parameter(Mandatory = $true)][string]$StorageAccountName,
    [Parameter(Mandatory = $true)][string]$DatasetPath,
    [Parameter(Mandatory = $false)][string]$CandidateRunbookPath = (Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'azure\Invoke-DashboardPipeline.ps1'),
    [Parameter(Mandatory = $false)][ValidateSet('Exact', 'RawReplay', 'ContentReplay')][string]$SeedMode = 'RawReplay',
    [Parameter(Mandatory = $false)][ValidateSet('SelfContained', 'Hosted', 'Dual')][string]$DashboardDeliveryMode = 'SelfContained',
    [Parameter(Mandatory = $false)][string]$OutputRoot = (Join-Path (Split-Path -Path $PSScriptRoot -Parent) '.local\azure-validation'),
    [Parameter(Mandatory = $false)][ValidateRange(5, 120)][int]$PollIntervalSeconds = 15,
    [Parameter(Mandatory = $false)]$ExpectedTotalRows = 0,
    [Parameter(Mandatory = $false)][ValidateRange(60, 86400)][int]$StallWarningSeconds = 300,
    [Parameter(Mandatory = $false)][ValidateRange(120, 172800)][int]$StallFailureSeconds = 1800,
    [Parameter(Mandatory = $false)][switch]$UseExistingExportsOnly,
    [Parameter(Mandatory = $false)][bool]$UseBoundedPublicationMetadataReader = $true,
    [Parameter(Mandatory = $false)][switch]$UseDirectMergeDeviceLookup,
    [Parameter(Mandatory = $false)][bool]$UseCompiledNormalization = $true,
    [Parameter(Mandatory = $false)][switch]$ValidatePublishedSemanticParity,
    [Parameter(Mandatory = $false)][ValidateSet('None', 'AfterBackup', 'AfterDeploy', 'AfterSeed')][string]$FailureInjectionPoint = 'None',
    [Parameter(Mandatory = $false)][switch]$Execute
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'helpers\BenchmarkEvidenceTools.ps1')
. (Join-Path $repoRoot 'build\Import-SharedHelpers.ps1')

if (-not $Execute) { throw 'Azure validation is mutation-capable. Re-run with -Execute after reviewing the target parameters.' }
if (-not (Test-Path -LiteralPath $DatasetPath -PathType Container)) { throw "Dataset path '$DatasetPath' was not found." }
if (-not (Test-Path -LiteralPath $CandidateRunbookPath -PathType Leaf)) { throw "Candidate runbook '$CandidateRunbookPath' was not found." }
$expectedRowParameters = @{ DatasetPath = $DatasetPath }
if ($PSBoundParameters.ContainsKey('ExpectedTotalRows')) { $expectedRowParameters.ExpectedTotalRows = $ExpectedTotalRows }
$resolvedExpectedTotalRows = Resolve-AzureValidationExpectedRowCount @expectedRowParameters

function Invoke-AzValidationCli {
    param([Parameter(Mandatory = $true)][string[]]$Arguments, [switch]$Json, [switch]$AllowEmpty)
    if ($Arguments -notcontains '--subscription') { $Arguments = @($Arguments) + @('--subscription', $SubscriptionId) }
    if ($Arguments -notcontains '--only-show-errors') { $Arguments = @($Arguments) + '--only-show-errors' }
    $output = (& az @Arguments 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "az $($Arguments[0..2] -join ' ') failed (exit $LASTEXITCODE)." }
    if ([string]::IsNullOrWhiteSpace($output)) { if ($AllowEmpty) { return $null }; return '' }
    if ($Json) { return ($output | ConvertFrom-Json -Depth 100 -DateKind String) }
    return $output
}

function Test-AzureValidationSeedFile {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('Exact', 'RawReplay', 'ContentReplay')][string]$Mode
    )

    if ($Mode -eq 'Exact') { return $true }
    if ($Name -in @('AdvancedHunting_Current.json.gz', 'NvdCve_Current.json.gz', 'Machines_Current.json.gz', 'benchmark-dataset.json', 'synthetic-manifest.json')) { return $true }
    if ($Mode -eq 'ContentReplay') { return $Name -in @('VulnContentDictionary.json.gz', 'VulnCurrentRefs.json.gz') -or $Name -like 'VulnHistoryRefs_*.json.gz' }
    return $Name -like 'VulnExport_*.json*' -and $Name -notlike 'VulnExport_current*'
}

function Save-PublishedRunbookContent([string]$Path) {
    try {
        $token = Invoke-AzValidationCli @('account','get-access-token','--resource','https://management.azure.com/','--query','accessToken','--output','tsv')
        $uri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$AutomationResourceGroup/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName/runbooks/$RunbookName/content?api-version=2023-11-01"
        Invoke-WebRequest -Uri $uri -Headers @{ Authorization = "Bearer $token" } -OutFile $Path -UseBasicParsing
    }
    catch { throw 'Published runbook content download failed.' }
    finally { $token = $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -eq 0) { throw 'Published runbook content backup was empty.' }
}

function Set-ValidationRunbookContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The validation harness gates deployment with ShouldProcess and must unconditionally restore its backup in finally.')]
    [CmdletBinding()]
    param([string]$Path)

    $content = [System.IO.File]::ReadAllBytes([System.IO.Path]::GetFullPath($Path))
    try {
        $token = Invoke-AzValidationCli @('account','get-access-token','--resource','https://management.azure.com/','--query','accessToken','--output','tsv')
        $uri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$AutomationResourceGroup/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName/runbooks/$RunbookName/draft/content?api-version=2023-11-01"
        Invoke-WebRequest -Uri $uri -Method Put -Headers @{ Authorization = "Bearer $token" } -Body $content -ContentType 'text/powershell' -UseBasicParsing | Out-Null
    }
    catch { throw 'Runbook draft content upload failed.' }
    finally { $token = $null }
}

function Get-ValidationBlobList([string]$Container) {
    $items = @(Invoke-AzValidationCli @('storage','blob','list','--account-name',$StorageAccountName,'--container-name',$Container,'--auth-mode','login','--include','mt','--num-results','*','--output','json') -Json)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $items) {
        $name = [string]$item.name
        if ($Container -eq 'dashboards' -and $name -ceq $lockBlobName) { continue }
        if ($name -match '(^|/)(\.{1,2}|)(/|$)|[\\:\x00-\x1f]' -or -not $names.Add($name)) {
            throw 'Unsafe or ambiguous validation blob path.'
        }
        $item
    }
}

function Backup-ValidationContainer([string]$Container, [string]$Path) {
    [void](New-Item -Path $Path -ItemType Directory -Force)
    foreach ($item in @(Get-ValidationBlobList $Container | Sort-Object name -CaseSensitive)) {
        $properties = $item.properties
        if ($properties.blobType -ne 'BlockBlob' -or $properties.blobTier -notin @('Hot','Cool','Cold')) {
            throw "Unsupported blob type or tier in $Container."
        }
        $file = Join-Path $Path $item.name
        [void](New-Item -Path (Split-Path $file -Parent) -ItemType Directory -Force)
        Invoke-AzValidationCli @('storage','blob','download','--account-name',$StorageAccountName,'--container-name',$Container,'--name',$item.name,'--file',$file,'--if-match',$properties.etag,'--auth-mode','login','--no-progress') -AllowEmpty | Out-Null
        $length = (Get-Item -LiteralPath $file -Force).Length
        if ($length -ne $properties.contentLength) { throw "Incomplete $Container backup." }
        $settings = [ordered]@{}
        foreach ($key in 'contentType','contentEncoding','contentLanguage','contentDisposition','cacheControl','contentMd5') {
            $settings[$key] = [string]$properties.contentSettings.$key
        }
        $entry = [ordered]@{
            path = $item.name
            bytes = $length
            sha256 = (Get-FileHash -LiteralPath $file).Hash
            tier = $properties.blobTier
            settings = $settings
        }
        foreach ($field in 'metadata','tags') {
            $entry[$field] = @(
                if ($null -ne $item.$field) {
                    foreach ($pair in ($item.$field.PSObject.Properties | Sort-Object Name -CaseSensitive)) {
                        "$($pair.Name)=$($pair.Value)"
                    }
                }
            )
        }
        [pscustomobject]$entry
    }
}

function Restore-ValidationContainer([string]$Container, [string]$Path, $Manifest) {
    $keep = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $options = @{
        contentType = '--content-type'; contentEncoding = '--content-encoding'; contentLanguage = '--content-language'
        contentDisposition = '--content-disposition'; cacheControl = '--content-cache-control'; contentMd5 = '--content-md5'
    }
    $common = @('--account-name',$StorageAccountName,'--container-name',$Container,'--auth-mode','login')
    foreach ($entry in $Manifest) {
        $file = Join-Path $Path $entry.path
        if ((Get-FileHash -LiteralPath $file).Hash -cne $entry.sha256) { throw "Damaged $Container backup." }
        [void]$keep.Add($entry.path)
        $upload = @('storage','blob','upload') + $common + @('--name',$entry.path,'--file',$file,'--overwrite','true','--tier',$entry.tier,'--no-progress')
        foreach ($key in $options.Keys) {
            if ($entry.settings[$key]) { $upload += @($options[$key],$entry.settings[$key]) }
        }
        foreach ($field in 'metadata','tags') {
            if ($entry.$field.Count) { $upload += @("--$field") + $entry.$field }
        }
        Invoke-AzValidationCli $upload -AllowEmpty | Out-Null
    }
    # The ownership blob is never part of the data inventory or batch deletion.
    foreach ($item in @(Get-ValidationBlobList $Container)) {
        if (-not $keep.Contains($item.name)) {
            Invoke-AzValidationCli (@('storage','blob','delete') + $common + @('--name',$item.name,'--if-match',$item.properties.etag)) -AllowEmpty | Out-Null
        }
    }
}

function Assert-ValidationManifestMatch($Expected, $Actual, [string]$Label) {
    if ((ConvertTo-Json -InputObject $Expected -Depth 10 -Compress) -cne (ConvertTo-Json -InputObject $Actual -Depth 10 -Compress)) {
        throw "Restored $Label bytes or properties did not match the backup."
    }
}

if (-not $PSCmdlet.ShouldProcess("$AutomationAccountName/$RunbookName and $StorageAccountName", 'Deploy candidate, seed validation dataset, run benchmark, and restore original state')) { return }

$runId = [guid]::NewGuid().ToString('N')
$runRoot = Join-Path ([System.IO.Path]::GetFullPath($OutputRoot)) ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $runId.Substring(0, 8))
$backupRoot = Join-Path $runRoot 'backup'
$lockPath = Join-Path $runRoot 'validation-lock.json'
$lockBlobName = '_validation/Invoke-AzureRunbookValidation.lock.json'
$lockAcquired = $false
$restoreRequired = $false
$jobGuard = @{ MayWrite = $false }
$originalRunbookPath = Join-Path $backupRoot 'Invoke-DashboardPipeline.published.ps1'
$resultPath = Join-Path $runRoot 'benchmark-result.json'
[void](New-Item -Path $backupRoot -ItemType Directory -Force)

$lock = [PSCustomObject]@{ run_id = $runId; machine = [Environment]::MachineName; process_id = $PID; acquired_utc = [datetime]::UtcNow.ToString('o') }
[System.IO.File]::WriteAllText($lockPath, ($lock | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))

try {
    $account = Invoke-AzValidationCli @('account','show','--output','json') -Json
    if ([string]$account.id -ne $SubscriptionId) { throw "Azure CLI resolved subscription '$($account.id)', expected '$SubscriptionId'." }
    Invoke-AzValidationCli @('automation','runbook','show','--automation-account-name',$AutomationAccountName,'--resource-group',$AutomationResourceGroup,'--name',$RunbookName,'--output','json') -Json | Out-Null
    Invoke-AzValidationCli @('storage','account','show','--resource-group',$AutomationResourceGroup,'--name',$StorageAccountName,'--output','json') -Json | Out-Null

    $receipt = Invoke-AzValidationCli @('storage','blob','upload','--account-name',$StorageAccountName,'--container-name','dashboards','--name',$lockBlobName,'--file',$lockPath,'--auth-mode','login','--if-none-match','*','--output','json') -Json
    $lockETag = [string]$receipt.etag
    if ([string]::IsNullOrWhiteSpace($lockETag) -or $lockETag -eq '*') { throw 'Missing validation ownership ETag.' }
    $lockAcquired = $true

    Save-PublishedRunbookContent $originalRunbookPath
    $exportsManifest = @(Backup-ValidationContainer 'exports' (Join-Path $backupRoot 'exports'))
    $dashboardBackupPath = Join-Path $backupRoot 'dashboards'
    $dashboardsManifest = @(Backup-ValidationContainer 'dashboards' $dashboardBackupPath)
    $backupManifest = [PSCustomObject]@{ runbook_sha256 = (Get-FileHash $originalRunbookPath -Algorithm SHA256).Hash.ToLowerInvariant(); exports = $exportsManifest; dashboards = $dashboardsManifest }
    Write-BenchmarkEvidenceEnvelope -Path (Join-Path $backupRoot 'backup-manifest.json') -Evidence $backupManifest
    if ($FailureInjectionPoint -eq 'AfterBackup') { throw 'Injected Azure validation failure after backup.' }

    $restoreRequired = $true
    Set-ValidationRunbookContent $CandidateRunbookPath
    Invoke-AzValidationCli @('automation','runbook','publish','--automation-account-name',$AutomationAccountName,'--resource-group',$AutomationResourceGroup,'--name',$RunbookName) -AllowEmpty | Out-Null
    if ($FailureInjectionPoint -eq 'AfterDeploy') { throw 'Injected Azure validation failure after candidate deployment.' }

    Invoke-AzValidationCli @('storage','blob','delete-batch','--account-name',$StorageAccountName,'--source','exports','--auth-mode','login','--only-show-errors') -AllowEmpty | Out-Null
    $seedFiles = @(Get-ChildItem -LiteralPath $DatasetPath -File | Where-Object { Test-AzureValidationSeedFile -Name $_.Name -Mode $SeedMode })
    if ($seedFiles.Count -eq 0) { throw "Seed mode '$SeedMode' selected no files from '$DatasetPath'." }
    foreach ($file in $seedFiles) {
        $uploadError = $null
        for ($uploadAttempt = 1; $uploadAttempt -le 4; $uploadAttempt++) {
            try {
                Invoke-AzValidationCli @('storage','blob','upload','--account-name',$StorageAccountName,'--container-name','exports','--name',$file.Name,'--file',$file.FullName,'--auth-mode','login','--overwrite','true','--max-connections','4','--timeout','600','--only-show-errors') -AllowEmpty | Out-Null
                $uploadError = $null
                break
            }
            catch {
                $uploadError = $_
                if ($uploadAttempt -lt 4) { Start-Sleep -Seconds ([math]::Pow(2, $uploadAttempt)) }
            }
        }
        if ($null -ne $uploadError) { throw $uploadError }
    }
    $remoteNames = @(Invoke-AzValidationCli @('storage','blob','list','--account-name',$StorageAccountName,'--container-name','exports','--auth-mode','login','--query','[].name','--output','json') -Json)
    if (@($remoteNames).Count -ne $seedFiles.Count) { throw "Seed verification found $(@($remoteNames).Count) remote blobs, expected $($seedFiles.Count)." }
    if ($FailureInjectionPoint -eq 'AfterSeed') { throw 'Injected Azure validation failure after dataset seeding.' }

    & (Join-Path $PSScriptRoot 'Measure-RunbookOnlyAzureBenchmark.ps1') `
        -SubscriptionId $SubscriptionId -RepoPath $repoRoot -AutomationAccountName $AutomationAccountName -AutomationResourceGroup $AutomationResourceGroup `
        -RunbookName $RunbookName -StorageAccountName $StorageAccountName -UseExistingExportsOnly:$UseExistingExportsOnly `
        -DashboardDeliveryMode $DashboardDeliveryMode `
        -UseBoundedPublicationMetadataReader $UseBoundedPublicationMetadataReader -UseDirectMergeDeviceLookup:$UseDirectMergeDeviceLookup `
        -UseCompiledNormalization $UseCompiledNormalization `
        -ExpectedTotalRows $resolvedExpectedTotalRows `
        -PollIntervalSeconds $PollIntervalSeconds -StallWarningSeconds $StallWarningSeconds -StallFailureSeconds $StallFailureSeconds `
        -JobGuard $jobGuard -SkipDeployRunbook -SkipTemplateUpload -ResultsOutputPath $resultPath

    if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) { throw 'Azure benchmark completed without publishing its evidence record.' }
    $pointerPath = Join-Path $runRoot 'exports.current.json'
    Invoke-AzValidationCli @('storage','blob','download','--account-name',$StorageAccountName,'--container-name','exports','--name','_publication/exports.current.json','--file',$pointerPath,'--auth-mode','login','--no-progress') -AllowEmpty | Out-Null
    $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
    $candidateDashboardPath = Join-Path $runRoot 'candidate-dashboards'
    $null = Backup-ValidationContainer 'dashboards' $candidateDashboardPath
    $benchmarkResult = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json -Depth 100
    if ($pointer.Generation -cne $benchmarkResult.runbook_status.exportGeneration) {
        throw 'Export pointer does not match the generation reported by the validation job.'
    }
    $candidateValidation = Assert-AzureDashboardCandidateEvidence `
        -DashboardRootPath $candidateDashboardPath `
        -RunbookStatus $benchmarkResult.runbook_status -ExpectedJobId $jobGuard.JobId -ExpectedRunId $jobGuard.RunId `
        -DashboardDeliveryMode $DashboardDeliveryMode `
        -ExpectedTotalRows $resolvedExpectedTotalRows `
        -PayloadRowCounter { param($Path) Get-CompressedPayloadVulnCount -Path $Path }
    $benchmarkResult | Add-Member -NotePropertyName candidate_artifact_validation -NotePropertyValue $candidateValidation -Force
    if ($null -ne $benchmarkResult.benchmark_evidence -and $null -ne $benchmarkResult.benchmark_evidence.validation) {
        $benchmarkResult.benchmark_evidence.validation | Add-Member -NotePropertyName candidate_artifacts -NotePropertyValue $candidateValidation -Force
    }
    if ($ValidatePublishedSemanticParity) {
        $normalizationPlan = Get-NormalizationExecutionPlan -Path ([System.IO.Path]::GetFullPath($DatasetPath)) -DeliveryMode $DashboardDeliveryMode
        if ($DashboardDeliveryMode -in @('Hosted', 'Dual')) {
            $semanticStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $referencePayloadPath = Join-Path $runRoot 'source-reference-payload.json.gz'
            $referenceMachines = @{}
            $referenceAdvancedHuntingData = @{}
            $referenceDeviceUsers = @{}
            $referenceInventoryData = @{}
            $referenceNvdData = @{}
            try {
                if ($normalizationPlan.ContentNormalizationMode -ne 'compiled-bounded-standard-payload') {
                    $referenceMachines = Read-NormalizationMachineLookup -Path ([System.IO.Path]::GetFullPath($DatasetPath)) -FileBacked -Bucketed
                    $referenceAdvancedHuntingBundle = Read-AdvancedHuntingBundle -Path ([System.IO.Path]::GetFullPath($DatasetPath)) -IncludeDeviceUsers -IncludeInventoryData
                    $referenceAdvancedHuntingData = [hashtable]$referenceAdvancedHuntingBundle.AdvancedHuntingData
                    $referenceDeviceUsers = [hashtable]$referenceAdvancedHuntingBundle.DeviceUsers
                    $referenceInventoryData = [hashtable]$referenceAdvancedHuntingBundle.InventoryData
                    $referenceNvdData = Read-NvdCveData -Path ([System.IO.Path]::GetFullPath($DatasetPath))
                    $referenceAdvancedHuntingBundle = $null
                }
                $referenceResult = ConvertTo-NormalizedData `
                    -DataPath ([System.IO.Path]::GetFullPath($DatasetPath)) `
                    -VulnOutputPath (Join-Path $runRoot 'source-reference-vulns.json') `
                    -PayloadOutputPath $referencePayloadPath `
                    -Machines $referenceMachines -AdvancedHuntingData $referenceAdvancedHuntingData -AdvancedHuntingDeviceUsers $referenceDeviceUsers -AdvancedHuntingInventoryData $referenceInventoryData -NvdCveData $referenceNvdData `
                    -SkipObservedWindowMerge:([bool](Test-Path -LiteralPath (Join-Path $DatasetPath 'synthetic-manifest.json') -PathType Leaf)) -ConsumeLookupsOnPayloadClose
            }
            finally {
                if (Test-FileBackedNormalizationMachineLookup -Machines $referenceMachines) { Remove-FileBackedNormalizationMachineLookup -Machines $referenceMachines }
            }
            if ([int64]$referenceResult.VulnCount -ne $resolvedExpectedTotalRows) { throw 'Fresh source-reference projection row count does not match the expected Azure workload.' }
            $publishedPayloadPath = Join-Path $candidateDashboardPath ([string]$candidateValidation.hosted_payload_blob_name)
            $referenceContent = Get-GzipDecompressedContentEvidence -Path $referencePayloadPath
            $publishedContent = Get-GzipDecompressedContentEvidence -Path $publishedPayloadPath
            $expandedComparison = $null
            if ($referenceContent.decompressed_bytes -ne $publishedContent.decompressed_bytes -or $referenceContent.decompressed_sha256 -ne $publishedContent.decompressed_sha256) {
                if ($normalizationPlan.ContentNormalizationMode -eq 'compiled-bounded-standard-payload') {
                    throw ("Published compiled payload does not exactly match the fresh source-reference JSON. Reference={0}; published={1}." -f ($referenceContent | ConvertTo-Json -Compress), ($publishedContent | ConvertTo-Json -Compress))
                }
                # Lookup insertion order can legitimately differ when enrichment maps are materialized in
                # separate processes. Expand the modest compatibility workload and compare canonical rows;
                # high-cardinality compiled workloads retain the bounded byte-exact path above.
                . (Join-Path $repoRoot 'build\generated\validation-helpers.ps1')
                $referenceRows = Read-DashboardRow -Payload (Read-CompressedPayloadObject -Path $referencePayloadPath)
                $publishedRows = Read-DashboardRow -Payload (Read-CompressedPayloadObject -Path $publishedPayloadPath)
                $expandedComparison = Compare-RowSet -ExpectedRows $referenceRows -ActualRows $publishedRows
                if ($expandedComparison.Match -ne $true) {
                    throw ("Published payload does not semantically match the fresh normalized source reference: {0}" -f ($expandedComparison | ConvertTo-Json -Compress -Depth 20))
                }
            }
            $semanticStopwatch.Stop()
            $semanticEvidence = [PSCustomObject]@{
                audit_mode = if ($normalizationPlan.ContentNormalizationMode -eq 'compiled-bounded-standard-payload') { 'fresh-compiled-source-reference' } else { 'fresh-normalized-source-reference' }
                source_rows = [int64]$referenceResult.VulnCount
                dashboard_rows = [int64]$resolvedExpectedTotalRows
                missing_rows = 0
                extra_rows = 0
                comparison_storage = if ($null -eq $expandedComparison) { 'streaming-decompressed-sha256' } else { 'bounded-compatibility-row-map' }
                verification_mode = if ($null -eq $expandedComparison) { 'exact-standard-payload-json' } else { 'canonical-expanded-row-equivalence' }
                decompressed_bytes = [int64]$referenceContent.decompressed_bytes
                decompressed_sha256 = [string]$referenceContent.decompressed_sha256
                elapsed_seconds = [math]::Round($semanticStopwatch.Elapsed.TotalSeconds, 2)
            }
        }
        else {
            $semanticDashboardPath = if ($DashboardDeliveryMode -eq 'SelfContained') { Join-Path $candidateDashboardPath ([string]$candidateValidation.dashboard_blob_name) } else { Join-Path $candidateDashboardPath ([string]$candidateValidation.hosted_blob_name) }
            $semanticAuditPath = Join-Path $runRoot 'candidate-semantic-audit.json'
            & (Join-Path $repoRoot 'Generate-VulnerabilityDashboard.ps1') -DirectoryPath ([System.IO.Path]::GetFullPath($DatasetPath)) -OutputPath $semanticDashboardPath -ValidateOnly -ForceFullValidation -ValidationOutputPath $semanticAuditPath
            if (-not (Test-Path -LiteralPath $semanticAuditPath -PathType Leaf)) { throw 'Published dashboard semantic validation did not produce an audit record.' }
            $semanticAudit = Get-Content -LiteralPath $semanticAuditPath -Raw | ConvertFrom-Json -Depth 100
            if ($semanticAudit.RowComparison.Match -ne $true -or [int64]$semanticAudit.RowComparison.MissingCount -ne 0 -or [int64]$semanticAudit.RowComparison.ExtraCount -ne 0) { throw ("Published dashboard semantic comparison failed: {0}" -f ($semanticAudit.RowComparison | ConvertTo-Json -Compress -Depth 20)) }
            $semanticEvidence = [PSCustomObject]@{
                audit_mode = [string]$semanticAudit.AuditMode; source_rows = [int64]$semanticAudit.RowComparison.ExpectedRows; dashboard_rows = [int64]$semanticAudit.RowComparison.ActualRows
                missing_rows = [int64]$semanticAudit.RowComparison.MissingCount; extra_rows = [int64]$semanticAudit.RowComparison.ExtraCount; comparison_storage = [string]$semanticAudit.RowComparison.ComparisonStorage
                verification_mode = [string]$semanticAudit.RowComparison.VerificationMode; elapsed_seconds = [double]$semanticAudit.PhaseTimings.TotalElapsedSeconds
                audit_sha256 = (Get-FileHash -LiteralPath $semanticAuditPath -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        $benchmarkResult | Add-Member -NotePropertyName candidate_semantic_validation -NotePropertyValue $semanticEvidence -Force
        if ($null -ne $benchmarkResult.benchmark_evidence -and $null -ne $benchmarkResult.benchmark_evidence.validation) {
            $benchmarkResult.benchmark_evidence.validation | Add-Member -NotePropertyName semantic_parity -NotePropertyValue $semanticEvidence -Force
        }
    }
    Write-BenchmarkEvidenceEnvelope -Path $resultPath -Evidence $benchmarkResult
}
finally {
    if ($lockAcquired) {
        if ($jobGuard.MayWrite) { throw "Automation termination unconfirmed. Restore deferred and lock retained. See $runRoot" }
        if ($restoreRequired) {
            $ownership = Invoke-AzValidationCli @('storage','blob','show','--account-name',$StorageAccountName,'--container-name','dashboards','--name',$lockBlobName,'--auth-mode','login','--output','json') -Json
            if ($ownership.properties.etag -cne $lockETag) { throw "Validation ownership lost. Restore deferred. See $runRoot" }
            $verifyRoot = Join-Path $runRoot 'restoration-verification'
            [void](New-Item -Path $verifyRoot -ItemType Directory -Force)
            $failures = [Collections.Generic.List[string]]::new()
            try {
                Restore-ValidationContainer 'exports' (Join-Path $backupRoot 'exports') $exportsManifest
                $actual = @(Backup-ValidationContainer 'exports' (Join-Path $verifyRoot 'exports'))
                Assert-ValidationManifestMatch $exportsManifest $actual 'exports'
            } catch { $failures.Add('exports') }
            try {
                Restore-ValidationContainer 'dashboards' $dashboardBackupPath $dashboardsManifest
                $actual = @(Backup-ValidationContainer 'dashboards' (Join-Path $verifyRoot 'dashboards'))
                Assert-ValidationManifestMatch $dashboardsManifest $actual 'dashboards'
            } catch { $failures.Add('dashboards') }
            try {
                if ((Get-FileHash -LiteralPath $originalRunbookPath).Hash -ne $backupManifest.runbook_sha256) { throw 'Damaged runbook backup.' }
                Set-ValidationRunbookContent $originalRunbookPath
                Invoke-AzValidationCli @('automation','runbook','publish','--automation-account-name',$AutomationAccountName,'--resource-group',$AutomationResourceGroup,'--name',$RunbookName) -AllowEmpty | Out-Null
                $restoredRunbookPath = Join-Path $verifyRoot 'Invoke-DashboardPipeline.published.ps1'
                Save-PublishedRunbookContent $restoredRunbookPath
                if ((Get-FileHash -LiteralPath $restoredRunbookPath).Hash -ne $backupManifest.runbook_sha256) { throw 'Published runbook mismatch.' }
            } catch { $failures.Add('runbook') }
            if ($failures.Count) { throw "Restoration incomplete ($($failures -join ', ')). Lock retained. See $runRoot" }
        }
        Invoke-AzValidationCli @('storage','blob','delete','--account-name',$StorageAccountName,'--container-name','dashboards','--name',$lockBlobName,'--auth-mode','login','--if-match',$lockETag) -AllowEmpty | Out-Null
    }
}

Write-Output "Azure validation completed and original state restored. Results: $resultPath"
