#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $false)]
    [string]$RepoPath = (Split-Path -Path $PSScriptRoot -Parent),

    [Parameter(Mandatory = $false)]
    [string]$AutomationAccountName = 'aa-defender-reporting',

    [Parameter(Mandatory = $false)]
    [string]$AutomationResourceGroup = 'rg-defender-reporting',

    [Parameter(Mandatory = $false)]
    [string]$RunbookName = 'Invoke-DashboardPipeline',

    [Parameter(Mandatory = $false)]
    [string]$StorageAccountName = 'stdefenderrepaad73',

    [Parameter(Mandatory = $false)]
    [ValidateSet('SelfContained', 'Hosted', 'Dual')]
    [string]$DashboardDeliveryMode = 'SelfContained',

    [Parameter(Mandatory = $false)]
    [switch]$UseExistingExportsOnly,

    [Parameter(Mandatory = $false)]
    [switch]$UseDirectMergeDeviceLookup,

    [Parameter(Mandatory = $false)]
    [bool]$UseCompiledNormalization = $true,

    [Parameter(Mandatory = $false)]
    [bool]$UseBoundedPublicationMetadataReader = $true,

    [Parameter(Mandatory = $false)]
    [int]$ExpectedTotalRows = 1500000,

    [Parameter(Mandatory = $false)]
    [ValidateRange(5, 120)]
    [int]$PollIntervalSeconds = 15,

    [Parameter(Mandatory = $false)]
    [ValidateRange(60, 86400)]
    [int]$StallWarningSeconds = 300,

    [Parameter(Mandatory = $false)]
    [ValidateRange(120, 172800)]
    [int]$StallFailureSeconds = 1800,

    [Parameter(Mandatory = $false)]
    [switch]$SkipDeployRunbook,

    [Parameter(Mandatory = $false)]
    [switch]$SkipTemplateUpload,

    [Parameter(Mandatory = $false)]
    [hashtable]$JobGuard = @{},

    [Parameter(Mandatory = $false)]
    [string]$ResultsOutputPath = (Join-Path (Split-Path -Path $PSScriptRoot -Parent) '.local\large-azure-validation\runbook-only-current-ahbundle.result.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:AutomationAccountName = $AutomationAccountName
$script:AutomationResourceGroup = $AutomationResourceGroup
$script:RunbookName = $RunbookName
$script:StorageAccountName = $StorageAccountName
$script:DashboardDeliveryMode = $DashboardDeliveryMode
$script:UseExistingExportsOnly = if ($PSBoundParameters.ContainsKey('UseExistingExportsOnly')) { [bool]$UseExistingExportsOnly } else { $true }
$script:UseDirectMergeDeviceLookup = if ($PSBoundParameters.ContainsKey('UseDirectMergeDeviceLookup')) { [bool]$UseDirectMergeDeviceLookup } else { $false }
$script:UseCompiledNormalization = $UseCompiledNormalization
$script:UseBoundedPublicationMetadataReader = $UseBoundedPublicationMetadataReader
$script:ExpectedTotalRows = $ExpectedTotalRows
$script:PollIntervalSeconds = $PollIntervalSeconds
. (Join-Path $PSScriptRoot 'helpers\TestScriptSupport.ps1')
. (Join-Path $PSScriptRoot 'helpers\BenchmarkEvidenceTools.ps1')

function Invoke-AzCli {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $false)]
        [switch]$ExpectJson,

        [Parameter(Mandatory = $false)]
        [switch]$AllowEmpty
    )

    if (-not [string]::IsNullOrWhiteSpace($SubscriptionId) -and $Arguments -notcontains '--subscription') {
        $Arguments = @($Arguments) + @('--subscription', $SubscriptionId)
    }
    $output = (& az @Arguments 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw ("az {0}`n{1}" -f ($Arguments -join ' '), $output.Trim())
    }

    $trimmed = $output.Trim()
    if (-not $ExpectJson) {
        return $trimmed
    }

    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        if ($AllowEmpty) {
            return $null
        }

        throw ("Expected JSON output from az {0}, but command returned nothing." -f ($Arguments -join ' '))
    }

    $jsonLines = @($trimmed -split "`r?`n")
    $jsonStartIndex = -1
    for ($index = 0; $index -lt $jsonLines.Count; $index++) {
        if ($jsonLines[$index] -match '^\s*[\[{]') {
            $jsonStartIndex = $index
            break
        }
    }

    if ($jsonStartIndex -ge 0) {
        $trimmed = (($jsonLines[$jsonStartIndex..($jsonLines.Count - 1)]) -join "`n").Trim()
    }

    return ($trimmed | ConvertFrom-Json -Depth 100)
}

function Get-RunbookExecutionStatus {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$StorageAccountName
    )

    $tempPath = Join-Path ([System.IO.Path]::GetTempPath()) ('runbook-status-' + [guid]::NewGuid().ToString('N') + '.json')
    try {
        Invoke-AzCli -Arguments @(
            'storage', 'blob', 'download',
            '--account-name', $StorageAccountName,
            '--container-name', 'dashboards',
            '--name', '_diagnostics/ExportAndGenerate.status.json',
            '--file', $tempPath,
            '--overwrite', 'true',
            '--auth-mode', 'login',
            '-o', 'json'
        ) -ExpectJson -AllowEmpty | Out-Null

        if (-not (Test-Path -LiteralPath $tempPath -PathType Leaf)) {
            return $null
        }

        $content = Get-Content -LiteralPath $tempPath -Raw
        if ([string]::IsNullOrWhiteSpace($content)) {
            return $null
        }

        return ($content | ConvertFrom-Json -Depth 100)
    }
    catch {
        Write-Verbose ("Unable to download runbook status blob: {0}" -f $_.Exception.Message)
        return $null
    }
    finally {
        if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-RepoScript {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoPath,

        [Parameter(Mandatory = $true)]
        [string]$RelativeScriptPath,

        [Parameter(Mandatory = $false)]
        [hashtable]$Arguments = @{}
    )

    $scriptPath = Join-Path -Path $RepoPath -ChildPath $RelativeScriptPath
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Script not found: $scriptPath"
    }

    Push-Location $RepoPath
    try {
        & $scriptPath @Arguments | Out-Host
    }
    finally {
        Pop-Location
    }
}

function Build-AndDeploy-Runbook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoPath
    )

    Invoke-RepoScript -RepoPath $RepoPath -RelativeScriptPath 'build/azure/Build-Runbook.ps1'

    $artifactPath = Join-Path -Path $RepoPath -ChildPath 'azure/Invoke-DashboardPipeline.ps1'
    Invoke-AzCli -Arguments @(
        'automation', 'runbook', 'replace-content',
        '--automation-account-name', $script:AutomationAccountName,
        '--resource-group', $script:AutomationResourceGroup,
        '--name', $script:RunbookName,
        '--content', ("@{0}" -f $artifactPath)
    ) | Out-Null
    Invoke-AzCli -Arguments @(
        'automation', 'runbook', 'publish',
        '--automation-account-name', $script:AutomationAccountName,
        '--resource-group', $script:AutomationResourceGroup,
        '--name', $script:RunbookName
    ) | Out-Null
}

function Publish-RunbookTemplateBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoPath,

        [Parameter(Mandatory = $true)]
        [string]$StorageAccountName
    )

    Invoke-RepoScript -RepoPath $RepoPath -RelativeScriptPath 'build/Publish-DashboardTemplates.ps1' -Arguments @{ StorageAccountName = $StorageAccountName }
}

function Start-RunbookBenchmark {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param([hashtable]$Guard = @{})

    if (-not $PSCmdlet.ShouldProcess(("{0}/{1}" -f $script:AutomationAccountName, $script:RunbookName), 'Start Azure Automation runbook benchmark job')) {
        return $null
    }

    $parameterPairs = @("DashboardDeliveryMode=$script:DashboardDeliveryMode", "StorageAccountName=$script:StorageAccountName")
    if ($script:UseExistingExportsOnly) {
        $parameterPairs += 'UseExistingExportsOnly=true'
    }
    if ($script:UseDirectMergeDeviceLookup) {
        $parameterPairs += 'UseDirectMergeDeviceLookup=true'
    }
    # Only pass non-default opt-outs so the same benchmark can start runbooks that predate these parameters.
    if (-not $script:UseCompiledNormalization) {
        $parameterPairs += 'UseCompiledNormalization=false'
    }
    if (-not $script:UseBoundedPublicationMetadataReader) {
        $parameterPairs += 'UseBoundedPublicationMetadataReader=false'
    }

    $arguments = @(
        'automation', 'runbook', 'start',
        '--automation-account-name', $script:AutomationAccountName,
        '--resource-group', $script:AutomationResourceGroup,
        '--name', $script:RunbookName,
        '--parameters'
    )
    $arguments += $parameterPairs
    $arguments += @('-o', 'json')

    # A lost start response is not proof that no job was created.
    $Guard.MayWrite = $true
    $job = Invoke-AzCli -Arguments $arguments -ExpectJson
    if ([string]::IsNullOrWhiteSpace($job.name) -or [string]::IsNullOrWhiteSpace($job.jobId)) {
        throw 'Automation start response lacks a job name or runtime ID.'
    }
    $Guard.Name = [string]$job.name
    $Guard.JobId = [string]$job.jobId

    $creationTimeUtc = ConvertTo-UtcDateTime -Value $job.creationTime
    if ($null -eq $creationTimeUtc) {
        throw ("Azure Automation job '{0}' did not return a usable creationTime value." -f [string]$job.name)
    }

    return [PSCustomObject]@{
        name = [string]$job.name
        jobId = [string]$job.jobId
        status = [string]$job.status
        creationTimeUtc = $creationTimeUtc
    }
}

function Get-RunbookJobStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$JobName
    )

    return (Invoke-AzCli -Arguments @(
        'automation', 'job', 'show',
        '--automation-account-name', $script:AutomationAccountName,
        '--resource-group', $script:AutomationResourceGroup,
        '--name', $JobName,
        '-o', 'json'
    ) -ExpectJson)
}

function Test-RunbookJobFinished {
    param($Job, [hashtable]$Guard)
    if ($Job.name -ne $Guard.Name -or $Job.jobId -ne $Guard.JobId) { throw 'Automation job identity changed.' }
    # Suspended jobs can resume.
    return $Job.status -in @('Completed', 'Failed', 'Stopped')
}

function Stop-RunbookBenchmarkJob {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Mandatory cleanup of the benchmark job started by this script.')]
    param([hashtable]$Guard)
    for ($attempt = 0; $attempt -le 60; $attempt++) {
        $job = Get-RunbookJobStatus -JobName $Guard.Name
        if (Test-RunbookJobFinished $job $Guard) {
            $Guard.MayWrite = $false
            return
        }
        if ($attempt -eq 0 -and $job.status -ne 'Stopping') {
            try {
                Invoke-AzCli -Arguments @('automation', 'job', 'stop', '--automation-account-name', $script:AutomationAccountName, '--resource-group', $script:AutomationResourceGroup, '--name', $Guard.Name, '-o', 'none') -AllowEmpty | Out-Null
            }
            catch { Write-Warning 'Stop request failed or response was lost. Checking for termination.' }
        }
        if ($attempt -lt 60) { Start-Sleep -Seconds 5 }
    }
    throw "Could not confirm termination of Automation job '$($Guard.Name)'."
}

function Get-CorrelatedRunbookStatus {
    param($Sample, [hashtable]$Guard, [datetime]$CreatedUtc)
    if ($null -eq $Sample) { return }
    foreach ($field in @('automationJobId','runId','startedOnUtc','updatedOnUtc','status')) {
        if (-not $Sample.PSObject.Properties[$field]) { return }
    }
    if ($Sample.automationJobId -isnot [string] -or $Sample.automationJobId -ne $Guard.JobId -or
        $Sample.runId -isnot [string] -or [string]::IsNullOrWhiteSpace($Sample.runId) -or
        ($Guard.RunId -and $Sample.runId -cne $Guard.RunId)) { return }
    $start = ConvertTo-UtcDateTime $Sample.startedOnUtc
    $updated = ConvertTo-UtcDateTime $Sample.updatedOnUtc
    if ($null -eq $start -or $null -eq $updated -or $start -lt $CreatedUtc.AddMinutes(-1) -or $updated -lt $start) { return }
    $Guard.RunId = $Sample.runId
    return $Sample
}

function Get-RunbookEventList {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$JobName,

        [Parameter(Mandatory = $true)]
        [string]$SubscriptionId,

        [Parameter(Mandatory = $true)]
        [datetime]$NotBeforeUtc
    )

    $uri = "/subscriptions/$SubscriptionId/resourceGroups/$script:AutomationResourceGroup/providers/Microsoft.Automation/automationAccounts/$script:AutomationAccountName/jobs/$JobName/streams?api-version=2019-06-01"
    $payload = Invoke-AzCli -Arguments @('rest', '--method', 'get', '--url', $uri, '-o', 'json') -ExpectJson
    $events = [System.Collections.Generic.List[object]]::new()

    foreach ($item in @($payload.value)) {
        $summary = [string]$item.properties.summary
        if ([string]::IsNullOrWhiteSpace($summary)) {
            continue
        }

        $timestamp = ([datetimeoffset]$item.properties.time).UtcDateTime
        if ($timestamp -lt $NotBeforeUtc.AddSeconds(-5)) {
            continue
        }

        $events.Add([PSCustomObject]@{
            timestamp_utc = $timestamp
            message = $summary
        }) | Out-Null
    }

    return @($events | Sort-Object -Property timestamp_utc, message -Unique)
}

function Get-PipelineEventSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Events,

        [Parameter(Mandatory = $true)]
        [double]$TotalElapsedSeconds,

        [Parameter(Mandatory = $false)]
        [int]$TotalRows = 0,

        [Parameter(Mandatory = $false)]
        [string]$TerminalStatus = 'Completed'
    )

    $orderedEvents = @($Events | Sort-Object -Property timestamp_utc, message)
    $stageInfo = [ordered]@{}
    $peakWorkingSetMb = 0.0
    $peakGcHeapMb = 0.0
    $devices = 0
    $cves = 0
    $dashboardSizeMb = 0.0
    $usedCachedPayload = $false
    $skippedFreshExport = $false
    $sawFailure = $false

    foreach ($entry in $orderedEvents) {
        $message = [string]$entry.message
        if ($message -match '^\s*--- Stage (?<letter>[A-Z]): (?<name>.+) ---$') {
            $stageInfo[$matches.letter] = [PSCustomObject]@{
                letter = $matches.letter
                name = $matches.name
                started_utc = $entry.timestamp_utc
            }
            continue
        }

        if ($message -match 'Memory .*?Working set: (?<working>[0-9.]+)MB\s+\|\s+GC heap: (?<heap>[0-9.]+)MB') {
            $working = [double]$matches.working
            $heap = [double]$matches.heap
            if ($working -gt $peakWorkingSetMb) {
                $peakWorkingSetMb = $working
            }
            if ($heap -gt $peakGcHeapMb) {
                $peakGcHeapMb = $heap
            }
            continue
        }

        if ($message -match '^\s*Devices:\s*(?<count>\d+)') {
            $devices = [int]$matches.count
            continue
        }

        if ($message -match '^\s*CVEs:\s*(?<count>\d+)') {
            $cves = [int]$matches.count
            continue
        }

        if ($message -match '^\s*Dashboard size:\s*(?<size>[0-9.]+)MB') {
            $dashboardSizeMb = [double]$matches.size
            continue
        }

        if ($message -match 'Reusing cached normalized payload') {
            $usedCachedPayload = $true
            continue
        }

        if ($message -match 'Skipping fresh MDE export') {
            $skippedFreshExport = $true
            continue
        }

        if ($message -match 'Pipeline Failed!') {
            $sawFailure = $true
        }
    }

    $stageDurations = [ordered]@{}
    $stageKeys = @($stageInfo.Keys | Sort-Object)
    for ($index = 0; $index -lt $stageKeys.Count; $index++) {
        $currentKey = $stageKeys[$index]
        $currentStage = $stageInfo[$currentKey]
        $nextStage = if ($index + 1 -lt $stageKeys.Count) { $stageInfo[$stageKeys[$index + 1]] } else { $null }
        $endTime = if ($null -ne $nextStage) {
            $nextStage.started_utc
        }
        elseif ($orderedEvents.Count -gt 0) {
            $orderedEvents[-1].timestamp_utc
        }
        else {
            $currentStage.started_utc
        }

        $stageDurations[$currentStage.name] = [math]::Round((New-TimeSpan -Start $currentStage.started_utc -End $endTime).TotalSeconds, 2)
    }

    return [PSCustomObject]@{
        status = if ($sawFailure -or $TerminalStatus -eq 'Failed') { 'Failed' } else { $TerminalStatus }
        elapsed_seconds = [math]::Round($TotalElapsedSeconds, 2)
        stage_elapsed_seconds = $stageDurations
        peak_working_set_mb = [math]::Round($peakWorkingSetMb, 1)
        peak_gc_heap_mb = [math]::Round($peakGcHeapMb, 1)
        rows_per_second = if ($TotalElapsedSeconds -gt 0 -and $TotalRows -gt 0) { [math]::Round(($TotalRows / $TotalElapsedSeconds), 0) } else { 0 }
        devices = $devices
        cves = $cves
        dashboard_mb = $dashboardSizeMb
        used_cached_payload = $usedCachedPayload
        skipped_fresh_export = $skippedFreshExport
    }
}

$repoFullPath = [System.IO.Path]::GetFullPath($RepoPath)
$resultsFullPath = [System.IO.Path]::GetFullPath($ResultsOutputPath)
$resultsDirectory = Split-Path -Path $resultsFullPath -Parent
if (-not [string]::IsNullOrWhiteSpace($resultsDirectory)) {
    [void](New-Item -Path $resultsDirectory -ItemType Directory -Force)
}

$subscription = Invoke-AzCli -Arguments @('account', 'show', '-o', 'json') -ExpectJson

if (-not $SkipDeployRunbook) {
    Write-Host 'Deploying updated runbook artifact...' -ForegroundColor Yellow
    Build-AndDeploy-Runbook -RepoPath $repoFullPath
}

if (-not $SkipTemplateUpload) {
    Write-Host 'Uploading templates for the runbook benchmark...' -ForegroundColor Yellow
    Publish-RunbookTemplateBundle -RepoPath $repoFullPath -StorageAccountName $script:StorageAccountName
}

$JobGuard.MayWrite = $false
$JobGuard.Name = $null
$JobGuard.RunId = $null
$runbookStatusTimeline = [System.Collections.Generic.List[object]]::new()
$runbookStatus = $null
try {
    $runbookState = Start-RunbookBenchmark -Guard $JobGuard
    if ($null -eq $runbookState) { throw 'Runbook benchmark start was skipped before a job was created.' }
    Write-Host ("Started runbook job {0}" -f $runbookState.name) -ForegroundColor Yellow
    $lastProgressUtc = $runbookState.creationTimeUtc
    $stallWarningIssued = $false
    do {
        Start-Sleep -Seconds $script:PollIntervalSeconds
        $runbookJob = Get-RunbookJobStatus -JobName $runbookState.name
        $JobGuard.MayWrite = -not (Test-RunbookJobFinished $runbookJob $JobGuard)
        $sample = Get-RunbookExecutionStatus -StorageAccountName $script:StorageAccountName
        $statusSample = Get-CorrelatedRunbookStatus $sample $JobGuard $runbookState.creationTimeUtc
        if ($null -ne $statusSample) {
            $updated = ConvertTo-UtcDateTime $statusSample.updatedOnUtc
            if ($updated -gt $lastProgressUtc) {
                $runbookStatusTimeline.Add($statusSample)
                $lastProgressUtc = $updated
                $stallWarningIssued = $false
            }
            if ($statusSample.status -in @('succeeded','failed') -and $updated -ge $lastProgressUtc) { $runbookStatus = $statusSample }
        }
        Write-Host ("Runbook status: {0}" -f $runbookJob.status) -ForegroundColor DarkGray
        if (-not $JobGuard.MayWrite) { break }
        if ($runbookJob.status -eq 'Suspended') { throw 'Benchmark job suspended.' }
        $stall = Get-ProgressStallAssessment -LastProgressUtc $lastProgressUtc -WarningSeconds $StallWarningSeconds -FailureSeconds $StallFailureSeconds
        if ($stall.State -eq 'Warning' -and -not $stallWarningIssued) {
            Write-Warning ("Runbook has not published correlated progress for {0:N1}s." -f $stall.AgeSeconds)
            $stallWarningIssued = $true
        }
        elseif ($stall.State -eq 'Failed') {
            throw ("Runbook made no correlated progress for {0:N1}s." -f $stall.AgeSeconds)
        }
    } while ($JobGuard.MayWrite)
}
finally {
    if ($JobGuard.MayWrite -and $JobGuard.Name) { Stop-RunbookBenchmarkJob $JobGuard }
}

$runbookEvents = @(Get-RunbookEventList -JobName $runbookState.name -SubscriptionId ([string]$subscription.id) -NotBeforeUtc $runbookState.creationTimeUtc)
$runbookCompletedUtc = ConvertTo-UtcDateTime -Value $runbookJob.lastModifiedTime
if ($null -eq $runbookCompletedUtc) {
    $runbookCompletedUtc = ConvertTo-UtcDateTime -Value $runbookJob.endTime
}
if ($null -eq $runbookCompletedUtc) {
    $runbookCompletedUtc = ConvertTo-UtcDateTime -Value $runbookJob.lastStatusModifiedTime
}
if ($null -eq $runbookCompletedUtc) {
    throw ("Azure Automation job '{0}' did not return a usable completion timestamp." -f [string]$runbookState.name)
}

$elapsedSeconds = [math]::Round((New-TimeSpan -Start $runbookState.creationTimeUtc -End $runbookCompletedUtc).TotalSeconds, 2)
$runbookSummary = Get-PipelineEventSummary -Events $runbookEvents -TotalElapsedSeconds $elapsedSeconds -TotalRows $script:ExpectedTotalRows -TerminalStatus ([string]$runbookJob.status)
$publicationVerified = $null -ne $runbookStatus -and $runbookStatus.status -eq 'succeeded' -and
    (Get-ObjectPropertyValue $runbookStatus stage) -eq 'Completed' -and
    (Get-ObjectPropertyValue $runbookStatus publicationOutcome) -eq 'DashboardPublished' -and
    (Get-ObjectPropertyValue $runbookStatus exportGeneration) -cmatch '^[0-9a-f]{32}$'
if ($runbookSummary.status -eq 'Completed' -and -not $publicationVerified) { $runbookSummary.status = 'Failed' }
$runbookStatusSummary = $null
if ($null -ne $runbookStatus -and $runbookStatus.PSObject.Properties['memoryPeaks'] -and $null -ne $runbookStatus.memoryPeaks) {
    $runbookStatusSummary = [ordered]@{
        peak_working_set_mb = [math]::Round([double]$runbookStatus.memoryPeaks.peakWorkingSetMb, 1)
        peak_working_set_stage = [string]$runbookStatus.memoryPeaks.peakWorkingSetStage
        peak_private_memory_mb = [math]::Round([double]$runbookStatus.memoryPeaks.peakPrivateMemoryMb, 1)
        peak_private_memory_stage = [string]$runbookStatus.memoryPeaks.peakPrivateMemoryStage
        peak_gc_heap_mb = [math]::Round([double]$runbookStatus.memoryPeaks.peakGcHeapMb, 1)
        peak_gc_heap_stage = [string]$runbookStatus.memoryPeaks.peakGcHeapStage
    }
}

$repoCommit = Invoke-GitText -RepoPath $repoFullPath -Arguments @('rev-parse', 'HEAD')
if ([string]::IsNullOrWhiteSpace($repoCommit)) {
    $repoCommit = '<unknown>'
}

$repoBranch = Invoke-GitText -RepoPath $repoFullPath -Arguments @('branch', '--show-current')
if ([string]::IsNullOrWhiteSpace($repoBranch)) {
    $repoBranch = '<detached>'
}

$result = [ordered]@{
    benchmark_schema_version = 4
    generated_utc = (Get-Date).ToUniversalTime().ToString('o')
    repo = [ordered]@{
        path = $repoFullPath
        branch = $repoBranch
        commit = $repoCommit
    }
    subscription = [ordered]@{
        id = [string]$subscription.id
        name = [string]$subscription.name
        tenantId = [string]$subscription.tenantId
    }
    runbook = $runbookSummary
    runbook_job = [ordered]@{
        name = [string]$runbookState.name
        jobId = [string]$runbookState.jobId
        runId = $JobGuard.RunId
        created_utc = $runbookState.creationTimeUtc.ToString('o')
        completed_utc = $runbookCompletedUtc.ToString('o')
        terminal_status = [string]$runbookJob.status
    }
    parameters = [ordered]@{
        dashboard_delivery_mode = $script:DashboardDeliveryMode
        use_existing_exports_only = $script:UseExistingExportsOnly
        use_direct_merge_device_lookup = $script:UseDirectMergeDeviceLookup
        use_compiled_normalization = $script:UseCompiledNormalization
        use_bounded_publication_metadata_reader = $script:UseBoundedPublicationMetadataReader
        expected_total_rows = $script:ExpectedTotalRows
    }
    runbook_events = @($runbookEvents)
    runbook_status = $runbookStatus
    runbook_status_timeline = @($runbookStatusTimeline)
    runbook_status_summary = $runbookStatusSummary
}

$result['benchmark_evidence'] = Get-BenchmarkEvidenceEnvelope `
    -Kind 'azure-runbook-only' `
    -RepoPath $repoFullPath `
    -Dataset ([PSCustomObject]@{ source = 'azure-blob-exports'; expected_total_rows = $script:ExpectedTotalRows }) `
    -Environment ([PSCustomObject]@{ subscription = $result.subscription; automation_account = $script:AutomationAccountName; resource_group = $script:AutomationResourceGroup; runbook = $script:RunbookName; storage_account = $script:StorageAccountName }) `
    -Execution ([PSCustomObject]@{ summary = $runbookSummary; job = $result.runbook_job; status = $runbookStatus; status_timeline = @($runbookStatusTimeline); events = @($runbookEvents) }) `
    -Validation ([PSCustomObject]@{ publication_verified = $publicationVerified; terminal_status = [string]$runbookJob.status; expected_total_rows = $script:ExpectedTotalRows })

Write-BenchmarkEvidenceEnvelope -Path $resultsFullPath -Evidence $result

Write-Host ''
if ($null -ne $runbookStatusSummary) {
    Write-Host ("Runbook status-blob peak working set: {0}MB ({1})" -f $runbookStatusSummary.peak_working_set_mb, $runbookStatusSummary.peak_working_set_stage) -ForegroundColor Green
    Write-Host ("Runbook status-blob peak private memory: {0}MB ({1})" -f $runbookStatusSummary.peak_private_memory_mb, $runbookStatusSummary.peak_private_memory_stage) -ForegroundColor Green
    Write-Host ("Runbook status-blob peak GC heap: {0}MB ({1})" -f $runbookStatusSummary.peak_gc_heap_mb, $runbookStatusSummary.peak_gc_heap_stage) -ForegroundColor Green
}
else {
    Write-Host ("Runbook peak working set: {0}MB" -f $runbookSummary.peak_working_set_mb) -ForegroundColor Green
    Write-Host ("Runbook peak GC heap: {0}MB" -f $runbookSummary.peak_gc_heap_mb) -ForegroundColor Green
}
Write-Host ("Runbook elapsed: {0}s" -f $runbookSummary.elapsed_seconds) -ForegroundColor Green
Write-Host ("Results written to {0}" -f $resultsFullPath) -ForegroundColor Green

if ([string]$runbookJob.status -ne 'Completed') {
    throw ("Azure Automation job '{0}' ended with terminal status '{1}'. Diagnostic evidence was written to '{2}'." -f [string]$runbookState.name, [string]$runbookJob.status, $resultsFullPath)
}

if (-not $publicationVerified) {
    throw "Missing successful publication evidence for the benchmark job. Diagnostics written to '$resultsFullPath'."
}
