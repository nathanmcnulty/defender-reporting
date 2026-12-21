#Requires -Version 7.6
<#
.SYNOPSIS
    Stages a Defender Reporting Flex replacement and coordinates a reversible timer cutover.
.EXAMPLE
    ./Move-AzureReportingToFlex.ps1 -Action Stage -SubscriptionId <guid> -ResourceGroupName reporting -LegacyApp old -FlexApp replacement -StatePath ./migration.json -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidateSet('Stage','Cutover','Verify','Rollback','Finalize')][string]$Action,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_.()-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]{2,60}$')][string]$LegacyApp,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]{2,60}$')][string]$FlexApp,
    [Parameter(Mandatory)][string]$StatePath,
    [string]$UtcSchedule,
    [switch]$RecoverStalledFlex,
    [switch]$RecoverStalledSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'azure/PublisherOperations.ps1')

Get-Command az -ErrorAction Stop | Out-Null
$timerDisabledKey = 'AzureWebJobs.ExportAndGenerate.Disabled'
$scope = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
$legacyId = "$scope/providers/Microsoft.Web/sites/$LegacyApp"
$flexId = "$scope/providers/Microsoft.Web/sites/$FlexApp"
$lockName = $reportingMaintenanceLock
$statusName = '_diagnostics/ExportAndGenerate.status.json'
$receiptName = '_publication/dashboard.receipts.json'
$StatePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StatePath)
$setup = Join-Path $PSScriptRoot 'Setup-AzureResources.ps1'

function Get-MigrationApp {
    param([string]$Id)
    $name = $Id.Split('/')[-1]
    $site = Get-UpdateArmResource "${Id}?${webApi}" "Read $name"
    $settings = (Get-UpdateArmResource "$Id/config/appsettings/list?${webApi}" "Read reporting settings in $name" -Post)['properties']
    $plan = Get-UpdateArmResource "$($site['properties']['serverFarmId'])?${webApi}" "Read hosting plan for $name"
    $hostStore = $settings['AzureWebJobsStorage__accountName']
    if (-not $hostStore -and $settings['AzureWebJobsStorage'] -match '(?:^|;)AccountName=(?<account>[a-z0-9]{3,24})(?:;|$)') {
        $hostStore = $Matches.account
    }
    $config = $site['properties']['functionAppConfig']
    [pscustomobject]@{
        Id = $Id
        Name = $name
        State = $site['properties']['state']
        Principal = if ($site['identity']) { $site['identity']['principalId'] }
        Kind = $site['kind']
        Sku = $plan['sku']['name']
        Runtime = if ($config) { $config['runtime'] }
        Package = if ($config) { $config['deployment']['storage']['value'] }
        DefaultHostName = if ($site['properties']['defaultHostName'] -is [string] -and
            $site['properties']['defaultHostName'].Trim() -match '^[a-z0-9.-]+$') {
            $site['properties']['defaultHostName'].Trim().ToLowerInvariant()
        }
        HostStore = $hostStore
        Store = $settings['STORAGE_ACCOUNT_NAME']
        Mode = if ($settings['DASHBOARD_DELIVERY_MODE']) { $settings['DASHBOARD_DELIVERY_MODE'] } else { 'SelfContained' }
        Disabled = $settings[$timerDisabledKey] -in '1','true'
        UseSavedExports = $settings['USE_EXISTING_EXPORTS_ONLY'] -eq 'true'
        AdvancedHunting = $settings['INCLUDE_ADVANCED_HUNTING'] -ne 'false'
    }
}

function Invoke-MigrationBlobRequest {
    param([string]$Store, [string]$Container, [string]$Name, [string]$Method = 'Get', [hashtable]$Conditions = @{}, [string]$Body, [string]$OutFile)
    Invoke-ReportingBlobRequest -AccessToken $storageToken -Store $Store -Container $Container -Name $Name -Method $Method `
        -Conditions $Conditions -Body $Body -OutFile $OutFile
}

function Get-MigrationBlobJson {
    param([string]$Store, [string]$Name, [switch]$AllowMissing)
    $response = Invoke-MigrationBlobRequest $Store dashboards $Name
    if ($AllowMissing -and $response.StatusCode -eq 404) { return }
    if ($response.StatusCode -ne 200) { throw "Could not read '$Name' in $Store (HTTP $($response.StatusCode))." }
    @{
        ETag = [string]($response.Headers['ETag'] | Select-Object -First 1)
        Document = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
    }
}

function Get-MigrationQuietStore {
    param([string]$Store, [switch]$Recovery, [switch]$WaitForPublisher)
    $status = Get-MigrationBlobJson $Store $statusName
    if ($WaitForPublisher -and $status.Document['status'] -eq 'running') {
        Write-Host "Waiting up to 60 seconds for the active publisher in $Store to finish."
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while ($status.Document['status'] -eq 'running' -and $wait.Elapsed.TotalSeconds -lt 60) {
            Start-Sleep -Seconds 3
            $status = Get-MigrationBlobJson $Store $statusName
        }
    }
    $run = $status.Document
    if ($run['status'] -ne 'succeeded' -and -not $Recovery) {
        throw "The latest report in $Store has no successful terminal status. Verify the publisher is idle before switching."
    }
    if ($Recovery -and [datetimeoffset]$run['updatedOnUtc'] -gt [datetimeoffset]::UtcNow.AddSeconds(-60)) {
        throw 'Wait for at least one lease lifetime without status writes before attempting recovery.'
    }
    $rootNames = if ($state.Mode -eq 'Dual') {
        @('VulnerabilityDashboard.html', 'VulnerabilityDashboard.Hosted.html')
    }
    else { @('VulnerabilityDashboard.html') }

    $history = Get-MigrationBlobJson $Store $receiptName
    $receipt = $history.Document['receipts'] | Select-Object -First 1
    if (-not $receipt -or (-not $Recovery -and $receipt['runId'] -ne $run['runId'])) {
        throw "The latest status and verified dashboard receipt in $Store do not identify the same run."
    }
    $pointer = Invoke-MigrationBlobRequest $Store exports '_publication/exports.current.json' Head
    $pointerETag = $pointer.Headers['ETag'] | Select-Object -First 1
    if ($pointer.StatusCode -ne 200 -or -not $pointerETag) { throw "The current export generation is unavailable for $Store." }
    $proof = [ordered]@{
        RunId = $run['runId']; LastUpdate = $run['updatedOnUtc']; Status = $run['status']
        StatusETag = $status.ETag; ReceiptETag = $history.ETag; PublishedRunId = $receipt['runId']; ExportETag = $pointerETag
    }
    foreach ($name in @('_publication/publication.lock') + $rootNames) {
        $object = Invoke-MigrationBlobRequest $Store dashboards $name Head
        if ($object.StatusCode -ne 200 -or [string]($object.Headers['x-ms-lease-status'] | Select-Object -First 1) -ne 'unlocked') {
            throw "Publication lease state is unavailable or active for '$name' in $Store."
        }
        if ($name -in $rootNames) {
            $hash = [string]($object.Headers['x-ms-meta-sha256'] | Select-Object -First 1)
            if (-not $hash -or $hash -cne $receipt['rootSha256'][$name]) { throw "The published root '$name' does not match its receipt." }
            $proof[$name] = [string]($object.Headers['ETag'] | Select-Object -First 1)
        }
    }
    $artifacts = $receipt['artifactSha256']
    if (-not $artifacts -and $receipt['runId'] -eq $run['runId']) { $artifacts = $run['artifactSha256'] }
    if (-not $artifacts -and $receipt['runId'] -eq $state['LegacyPublicationRun']) { $artifacts = $state['LegacyArtifactHashes'] }
    if (-not $artifacts -or @($rootNames | Where-Object { $artifacts[$_] -cne $receipt['rootSha256'][$_] }).Count -or
        @($artifacts.Values | Where-Object { $_ -notmatch '^[0-9a-f]{64}$' }).Count -or
        ($state.Mode -ne 'SelfContained' -and -not @($artifacts.Keys | Where-Object { $_ -like '*/data/payload.json.gz' }).Count)) {
        throw 'No complete artifact checksum record is available for the last committed report.'
    }
    if ($Recovery) {
        $path = [IO.Path]::GetTempFileName()
        try {
            foreach ($name in ($artifacts.Keys | Sort-Object)) {
                if ($name -notin $rootNames -and $name -cnotmatch '^VulnerabilityDashboard(?:\.Hosted)?\.assets/generations/[0-9a-f]{32}/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+$') {
                    throw 'The publication receipt includes an unsupported artifact path.'
                }
                $object = Invoke-MigrationBlobRequest $Store dashboards $name -OutFile $path
                if ($object.StatusCode -ne 200 -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $artifacts[$name]) {
                    throw "The committed artifact '$name' could not be verified."
                }
                $proof[$name] = [string]($object.Headers['ETag'] | Select-Object -First 1)
            }
        }
        finally { [IO.File]::Delete($path) }
    }
    [pscustomobject]@{
        Fingerprint = ($proof | ConvertTo-Json -Compress)
        PublishedRun = $receipt['runId']
        Artifacts = $artifacts
    }
}

function Assert-MigrationPublication {
    param([string]$Store, [string]$Mode, [datetimeoffset]$After, [string]$App)
    $current = (Get-MigrationBlobJson $Store $statusName)['Document']
    if ($current['functionAppName'] -ne $App -or $current['status'] -ne 'succeeded' -or
        $current['functionRuntimeSha256'] -cne $state.StagedRuntimeSha256 -or
        $current['stage'] -ne 'Completed' -or $current['publicationOutcome'] -ne 'DashboardPublished' -or
        $current['useExistingExportsOnly'] -isnot [bool] -or $current['useExistingExportsOnly'] -ne $state.UseSavedExports -or
        $current['includeAdvancedHunting'] -isnot [bool] -or $current['includeAdvancedHunting'] -ne $state.AdvancedHunting -or
        [datetimeoffset]$current['startedOnUtc'] -lt $After) {
        throw "No current, successful dashboard publication from $App since $After."
    }
    # Verification reads Azure and needs local download scratch even during a migration preview.
    & $setup -SubscriptionId $SubscriptionId -ComputeType FunctionApp -VerifyDashboardOnly -StorageAccountName $Store `
        -DashboardDeliveryMode $Mode -ValidationNotBefore $After -WhatIf:$false -Confirm:$false | Out-Host
    $readback = (Get-MigrationBlobJson $Store $statusName)['Document']
    if ($readback['runId'] -cne $current['runId'] -or $readback['status'] -ne 'succeeded') {
        throw 'The publication changed during verification. Try again between scheduled runs.'
    }
    $current
}

function Assert-MigrationPublisherExclusivity {
    param([string]$Store)
    $resources = Invoke-UpdateAzureCli -Arguments @('resource','list','--resource-group',$ResourceGroupName,'--output','json') -Operation 'List competing publishers'
    foreach ($resource in $resources) {
        if ($resource['id'] -in $legacyId,$flexId) { continue }
        $publisher = Get-ReportingPublisher $resource
        if ($publisher -and $publisher.ScheduleEnabled -and ($Store -in $publisher.Storage -or -not $publisher.Storage)) {
            throw "Another enabled publisher '$($publisher.Name)' can write to the same reporting store."
        }
    }
}

function Set-MigrationAppState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'All migration changes follow one confirmed top-level plan.')]
    param([string]$Name, [ValidateSet('Running','Stopped')][string]$Expected)
    $verb = if ($Expected -eq 'Stopped') { 'stop' } else { 'start' }
    $id = "$scope/providers/Microsoft.Web/sites/$Name"
    $site = Get-UpdateArmResource "${id}?${webApi}" "Read app state for $Name"
    if ($site['properties']['state'] -ne $Expected) {
        Invoke-UpdateAzureCli -Arguments @('functionapp',$verb,'--resource-group',$ResourceGroupName,'--name',$Name,'--output','none') -Operation "$verb $Name"
    }
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        $site = Get-UpdateArmResource "${id}?${webApi}" "Verify app state for $Name"
        if ($site['properties']['state'] -eq $Expected) { return }
        Start-Sleep -Seconds 5
    }
    throw "App '$Name' did not reach '$Expected'."
}

function Set-MigrationAppSetting {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'All migration changes follow one confirmed top-level plan.')]
    param([string]$AppName, [hashtable]$Values)
    $arguments = @('functionapp','config','appsettings','set','--resource-group',$ResourceGroupName,'--name',$AppName,'--output','none','--settings')
    foreach ($entry in $Values.GetEnumerator()) { $arguments += "$($entry.Key)=$($entry.Value)" }
    Invoke-UpdateAzureCli -Arguments $arguments -Operation "Apply reporting settings on $AppName"
    $path = "$scope/providers/Microsoft.Web/sites/$AppName/config/appsettings/list?${webApi}"
    $current = (Get-UpdateArmResource $path "Verify updated reporting settings on $AppName" -Post)['properties']
    foreach ($entry in $Values.GetEnumerator()) {
        if ([string]$current[$entry.Key] -cne [string]$entry.Value) {
            throw "App '$AppName' did not reach the requested value for '$($entry.Key)'."
        }
    }
}

function Write-MigrationState {
    param([System.Collections.IDictionary]$State)
    $temp = "$StatePath.$([guid]::NewGuid().ToString('N'))"
    try {
        $State | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $temp -Encoding utf8
        [IO.File]::Move($temp, $StatePath, $true)
    }
    finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Assert-MigrationJournalRevision {
    $latest = if (Test-Path -LiteralPath $StatePath -PathType Leaf) { (Get-FileHash -LiteralPath $StatePath).Hash }
    if ($latest -cne $journalHash) { throw 'The migration journal changed during confirmation. Read the updated journal and retry.' }
}

function Assert-MigrationPackage {
    if ($state.FlexPackage -notmatch '^https://(?<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net/(?<container>[a-z0-9-]+)/?$') {
        throw 'The Flex deployment container could not be verified.'
    }
    $publisher = @{ Name = $FlexApp; Package = @{ Account = $Matches.account; Container = $Matches.container; DefaultHostName = $flex.DefaultHostName } }
    if ((Get-UpdateFunctionRevision $publisher).Identity -cne $state.StagedPackageRevision) {
        throw 'The Flex package changed since staging. Reconcile or restage before cutover.'
    }
}

function Assert-MigrationStorageAccess {
    $accounts = Invoke-UpdateAzureCli -Arguments @('storage','account','list','--resource-group',$ResourceGroupName,'--output','json') -Operation 'Find reporting store scope'
    $store = @($accounts | Where-Object { $_['name'] -eq $state.SourceStore })
    if ($store.Count -ne 1) { throw 'Could not verify the reporting account in the selected resource group.' }
    foreach ($container in 'exports','dashboards','templates') {
        $scopeId = "$($store[0]['id'])/blobServices/default/containers/$container"
        $roles = Invoke-UpdateAzureCli -Arguments @('role','assignment','list','--assignee-object-id',$state.FlexPrincipal,
            '--scope',$scopeId,'--include-inherited','--fill-principal-name','false','--output','json') -Operation "Verify Flex storage access to $container"
        $allowed = @('Storage Blob Data Owner','Storage Blob Data Contributor')
        if ($container -eq 'templates') { $allowed += 'Storage Blob Data Reader' }
        if (-not ($roles | Where-Object { $_['roleDefinitionName'] -in $allowed -and -not $_['condition'] })) {
            throw "The Flex identity needs verified built-in blob data access to '$container' before cutover."
        }
    }
}

function Assert-MigrationTemplateParity {
    $catalog = @{}
    foreach ($store in $state.SourceStore,$state.StageStore) {
        $names = Invoke-UpdateAzureCli -Arguments @('storage','blob','list','--account-name',$store,'--container-name','templates',
            '--auth-mode','login','--num-results=*','--query','[].name','--output','json') -Operation "Inventory templates in $store"
        $catalog[$store] = @($names | Sort-Object)
    }
    $source = $catalog[$state.SourceStore]
    if ($source.Count -eq 0 -or ($source -join "`n") -cne ($catalog[$state.StageStore] -join "`n")) {
        throw 'The source and staging template inventories differ. Mirror the current shared templates to staging and verify a new staging run.'
    }
    $path = [IO.Path]::GetTempFileName()
    try {
        foreach ($name in $source) {
            if ($name -cnotmatch '^[A-Za-z0-9._/-]+$' -or $name -match '(^/|//|/$|(^|/)\.{1,2}(/|$))') { throw 'A template has an unsupported path.' }
            $checksums = foreach ($store in $state.SourceStore,$state.StageStore) {
                $download = Invoke-MigrationBlobRequest -Store $store -Container templates -Name $name -OutFile $path
                if ($download.StatusCode -ne 200) { throw "Could not verify '$name' in $store." }
                (Get-FileHash -LiteralPath $path).Hash
            }
            if ($checksums[0] -cne $checksums[1]) { throw "Template '$name' differs between source and staging." }
        }
    }
    finally { [IO.File]::Delete($path) }
}

function Assert-MigrationLock {
    param([System.Collections.IDictionary]$State, [switch]$Acquire)
    $found = Get-MigrationBlobJson $State.SourceStore $lockName -AllowMissing
    if (-not $found -and $Acquire) {
        $body = @{ id = $State.Id; legacy = $legacyId; flex = $flexId } | ConvertTo-Json -Compress
        $response = Invoke-MigrationBlobRequest $State.SourceStore dashboards $lockName Put @{ 'If-None-Match' = '*' } $body
        if ($response.StatusCode -ne 201) { throw 'Could not acquire the shared-store migration lock. Recheck migration ownership before retrying.' }
        $found = Get-MigrationBlobJson $State.SourceStore $lockName
    }
    if (-not $found -or -not $found.ETag -or $found.Document['id'] -cne $State.Id -or
        $found.Document['legacy'] -ne $legacyId -or $found.Document['flex'] -ne $flexId) {
        throw 'The shared-store migration lock does not match this journal.'
    }
    $found
}

function Remove-MigrationLock {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Released only after the confirmed, verified migration or rollback.')]
    param([System.Collections.IDictionary]$State)
    if (-not (Get-MigrationBlobJson $State.SourceStore $lockName -AllowMissing)) { return }
    $owned = Assert-MigrationLock $State
    $response = Invoke-MigrationBlobRequest $State.SourceStore dashboards $lockName Delete @{ 'If-Match' = $owned.ETag }
    if ($response.StatusCode -ne 202) { throw 'Could not release the owned migration lock.' }
}

if ($LegacyApp -eq $FlexApp) { throw 'Supply distinct legacy and Flex app names.' }
if ($UtcSchedule -and $Action -ne 'Stage') { throw '-UtcSchedule applies during Stage.' }
if ($RecoverStalledFlex -and $Action -ne 'Rollback') { throw '-RecoverStalledFlex applies during Rollback.' }
if ($RecoverStalledSource -and $Action -ne 'Cutover') { throw '-RecoverStalledSource applies during Cutover.' }

$legacy = Get-MigrationApp $legacyId
$flex = Get-MigrationApp $flexId
if ($legacy.Sku -ne 'Y1' -or $flex.Sku -ne 'FC1' -or $flex.Kind -notmatch '\blinux\b' -or -not $flex.Runtime -or
    $flex.Runtime['name'] -ne 'powershell' -or $flex.Runtime['version'] -ne '7.6') {
    throw 'The migration requires a Y1 source and a Linux Flex Consumption PowerShell 7.6 target.'
}
if (-not $legacy.Principal -or -not $flex.Principal -or $legacy.Principal -eq $flex.Principal -or
    $legacy.HostStore -cnotmatch '^[a-z0-9]{3,24}$' -or $flex.HostStore -cnotmatch '^[a-z0-9]{3,24}$' -or
    $legacy.HostStore -eq $flex.HostStore -or $legacy.Store -cnotmatch '^[a-z0-9]{3,24}$' -or
    $flex.Store -cnotmatch '^[a-z0-9]{3,24}$' -or $legacy.Mode -notin 'SelfContained','Hosted','Dual') {
    throw 'Could not verify distinct identities, distinct host storage and valid reporting configuration.'
}

$journalHash = if (Test-Path -LiteralPath $StatePath -PathType Leaf) { (Get-FileHash -LiteralPath $StatePath).Hash }
$state = if ($journalHash) {
    Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
}
if ($state -and ($state.Version -ne 1 -or $state.Legacy -ne $legacyId -or $state.Flex -ne $flexId -or
    $state.SourceStore -ne $legacy.Store -or $state.Mode -ne $legacy.Mode -or
    $state.UseSavedExports -ne $legacy.UseSavedExports -or $state.AdvancedHunting -ne $legacy.AdvancedHunting -or $state.FlexPrincipal -ne $flex.Principal -or
    $state.LegacyPrincipal -ne $legacy.Principal -or $state.FlexHostStore -ne $flex.HostStore -or
    $state.LegacyHostStore -ne $legacy.HostStore -or $state.FlexPackage -ne $flex.Package)) {
    throw 'The journal does not match the current migration resources and reporting configuration.'
}
if ($Action -ne 'Stage' -and -not $state) { throw 'Run Stage first using a new journal path.' }

$token = Invoke-UpdateAzureCli -Arguments @('account','get-access-token','--resource','https://storage.azure.com/','--query','accessToken','--output','tsv') -Operation 'Get storage access token' -Raw
$storageToken = [Net.NetworkCredential]::new('', $token).SecurePassword
$token = $null

if ($Action -eq 'Stage') {
    if (($state -and $state.Phase -notin 'Staging','Staged') -or -not $flex.Disabled -or $flex.State -ne 'Running' -or
        $legacy.Disabled -or $legacy.State -ne 'Running' -or $flex.Store -eq $legacy.Store -or
        $flex.Mode -ne $legacy.Mode -or ($state -and $state.StageStore -ne $flex.Store)) {
        throw 'Stage requires the legacy timer running and a separate, running Flex app with its timer disabled and its report mode matched.'
    }
    $source = Get-ReportingPublisher @{ id = $legacyId; name = $LegacyApp; type = 'Microsoft.Web/sites'; kind = 'functionapp' }
    $destination = Get-ReportingPublisher @{ id = $flexId; name = $FlexApp; type = 'Microsoft.Web/sites'; kind = 'functionapp' }
    if (-not $source -or $source.FunctionCount -ne 1 -or -not $destination -or $destination.Blocked -or -not $source.ScheduleEnabled -or $source.TimerOptions.RunOnStartup) {
        throw 'Could not verify reporting timers and a dedicated Flex destination without startup invocations.'
    }
    if ($source.TimerTimeZone -and -not $UtcSchedule) { throw 'The legacy timer uses a time-zone setting. Supply the explicitly agreed -UtcSchedule for Flex.' }
    $schedule = if ($UtcSchedule) { $UtcSchedule } else { $source.EffectiveSchedule }
    if (-not (Test-UpdateTimerCronShape $schedule) -or ($state -and $state.Schedule -cne $schedule)) {
        throw 'The chosen schedule is missing, invalid or differs from the staged journal.'
    }
    Write-Host "Stage $FlexApp with UTC schedule '$schedule' in $($flex.Store). Legacy stays on $($legacy.Store)."
    if (-not $PSCmdlet.ShouldProcess($FlexApp, 'Deploy the release with its timer disabled on isolated storage')) { return }

    if (-not $state) {
        $state = [ordered]@{
            Version = 1; Id = [guid]::NewGuid().ToString('N'); Legacy = $legacyId; Flex = $flexId
            SourceStore = $legacy.Store; StageStore = $flex.Store; Mode = $legacy.Mode; Schedule = $schedule
            UseSavedExports = $legacy.UseSavedExports; AdvancedHunting = $legacy.AdvancedHunting
            FlexPrincipal = $flex.Principal; LegacyPrincipal = $legacy.Principal; FlexHostStore = $flex.HostStore
            LegacyHostStore = $legacy.HostStore; FlexPackage = $flex.Package
        }
    }
    [IO.Directory]::CreateDirectory((Split-Path -Parent $StatePath)) | Out-Null
    $journalLock = [IO.File]::Open("$StatePath.lock", 'OpenOrCreate', 'ReadWrite', 'None')
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ("dr-flex-stage-" + [guid]::NewGuid().ToString('N'))
    try {
        [IO.Directory]::CreateDirectory($scratch) | Out-Null
        $state.Phase = 'Staging'
        Assert-MigrationJournalRevision
        Write-MigrationState $state
        $baseZip = Join-Path $scratch 'release.zip'
        $build = Join-Path $PSScriptRoot 'build/Build-FunctionAppPackage.ps1'
        if (Test-Path -LiteralPath $build -PathType Leaf) { & $build -OutputPath $baseZip | Out-Host }
        else { Compress-Archive -Path (Join-Path $PSScriptRoot 'azure/function-app/*') -DestinationPath $baseZip }
        $zip = Join-Path $scratch 'migration.zip'
        $timer = @{ schedule = $schedule }
        if ($source.TimerOptions.UseMonitor -is [bool]) { $timer.useMonitor = $source.TimerOptions.UseMonitor }
        Copy-ReportingFunctionPackage -ReleasePath $baseZip -Destination $zip -TimerOptions $timer -Confirm:$false
        Invoke-UpdateAzureCli -Arguments @('functionapp','deployment','source','config-zip','--src',$zip,'--name',$FlexApp,
            '--resource-group',$ResourceGroupName,'--output','none') -Operation "Stage $FlexApp"
        $deployed = Join-Path $scratch 'deployed.zip'
        $stagedPackage = Save-UpdateFunctionPackage -Publisher $destination -Path $deployed -PassThru
        $expected = Get-UpdateFunctionPackageFileHash -Path $zip
        $actual = Get-UpdateFunctionPackageFileHash -Path $deployed
        if ($expected.Count -ne $actual.Count -or @($expected.GetEnumerator() | Where-Object { $actual[$_.Key] -cne $_.Value }).Count) {
            throw 'The deployed Flex package differs from the staged release.'
        }
        $state.StagedRuntimeSha256 = $expected['ExportAndGenerate/run.ps1'].ToLowerInvariant()
        $state.StagedPackageRevision = $stagedPackage.Identity
        Assert-MigrationPackage
        $verified = Get-MigrationApp $flexId
        if (-not $verified.Disabled -or $verified.Store -ne $state.StageStore) { throw 'Flex settings changed during deployment.' }
        $registeredTimer = $false
        for ($attempt = 0; $attempt -lt 12; $attempt++) {
            $registered = Get-ReportingPublisher @{ id = $flexId; name = $FlexApp; type = 'Microsoft.Web/sites'; kind = 'functionapp,linux' }
            if ($registered -and $registered.BindingSchedule -ceq $schedule -and -not $registered.ScheduleEnabled) {
                $registeredTimer = $true
                break
            }
            if ($attempt -lt 11) { Start-Sleep -Seconds 5 }
        }
        if (-not $registeredTimer) { throw 'Flex did not register the expected disabled timer and schedule.' }
        $state.StagedAfterUtc = [datetimeoffset]::UtcNow.ToString('o')
        $state.Phase = 'Staged'
        Write-MigrationState $state
        Write-Output ([pscustomobject]@{ Status = 'Staged'; FlexApp = $FlexApp; StatePath = $StatePath; ValidationNotBefore = $state.StagedAfterUtc })
    }
    finally {
        $journalLock.Dispose()
        if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
    }
    return
}

if ($Action -in 'Verify','Finalize') {
    if ($state.Phase -notin 'Active','ReleasingFinalization' -or -not $legacy.Disabled -or $legacy.State -ne 'Stopped' -or $flex.Disabled -or
        $flex.State -ne 'Running' -or $flex.Store -ne $state.SourceStore) { throw 'The migration does not have one active Flex publisher.' }
    Assert-MigrationPublisherExclusivity $state.SourceStore
    $verified = Assert-MigrationPublication $state.SourceStore $state.Mode ([datetimeoffset]$state.CutoverAfterUtc) $FlexApp
    if ($Action -eq 'Verify') { return [pscustomobject]@{ Status = 'Verified'; RunId = $verified['runId']; StatePath = $StatePath } }
    if (-not $PSCmdlet.ShouldProcess($FlexApp, 'Finalize the verified cutover and release its migration lock')) { return }
}
elseif ($Action -eq 'Cutover') {
    if ($state.Phase -notin 'Staged','Switching' -or ($state.Phase -eq 'Staged' -and -not $flex.Disabled)) {
        throw 'Cutover requires an isolated, staged Flex release.'
    }
    if ($RecoverStalledSource) {
        if ($state.Phase -ne 'Switching' -or $legacy.State -ne 'Stopped' -or -not $legacy.Disabled -or -not $flex.Disabled) {
            throw 'Source recovery requires a prior verified cutover attempt, stopped and disabled legacy, and a disabled Flex timer.'
        }
        Assert-MigrationLock $state | Out-Null
        Get-MigrationQuietStore $state.SourceStore -Recovery | Out-Null
        Write-Host 'Resume using the last verified committed dashboard while both timers are disabled.'
    }
    Assert-MigrationPublisherExclusivity $state.SourceStore
    if ($state.Phase -eq 'Staged') {
        Assert-MigrationPackage
        Assert-MigrationStorageAccess
        Assert-MigrationTemplateParity
        Assert-MigrationPublication $state.StageStore $state.Mode ([datetimeoffset]$state.StagedAfterUtc) $FlexApp | Out-Null
        Get-MigrationQuietStore $state.SourceStore -WaitForPublisher | Out-Null
    }
    Write-Host "Switch $($state.SourceStore) from $LegacyApp to $FlexApp on '$($state.Schedule)' UTC. This stops the legacy Function App."
    if (-not $PSCmdlet.ShouldProcess($state.SourceStore, 'Stop legacy publishing and enable the verified Flex timer')) { return }
}
else {
    if ($state.Phase -notin 'Switching','Active','RollingBack','ReleasingRollback') { throw 'No active cutover can be rolled back.' }
    Assert-MigrationPublisherExclusivity $state.SourceStore
    Write-Host "Switch $($state.SourceStore) back to $LegacyApp. This stops the Flex Function App."
    if (-not $PSCmdlet.ShouldProcess($state.SourceStore, 'Stop Flex and restore the legacy timer')) { return }
}

$journalLock = [IO.File]::Open("$StatePath.lock", 'OpenOrCreate', 'ReadWrite', 'None')
try {
    Assert-MigrationJournalRevision
    $legacy = Get-MigrationApp $legacyId
    $flex = Get-MigrationApp $flexId
    if ($legacy.Principal -ne $state.LegacyPrincipal -or $flex.Principal -ne $state.FlexPrincipal -or
        $legacy.HostStore -ne $state.LegacyHostStore -or $flex.HostStore -ne $state.FlexHostStore -or
        $legacy.Store -ne $state.SourceStore -or $flex.Package -ne $state.FlexPackage) {
        throw 'An app changed after discovery. Reconcile the migration before proceeding.'
    }
    if ($Action -eq 'Finalize') {
        if ($state.Phase -eq 'Active') {
            Assert-MigrationLock $state | Out-Null
            $state.Phase = 'ReleasingFinalization'
            Write-MigrationState $state
        }
        Remove-MigrationLock $state
        $state.Phase = 'Finalized'
    }
    elseif ($Action -eq 'Cutover') {
        Assert-MigrationPackage
        Assert-MigrationLock $state -Acquire:($state.Phase -eq 'Staged') | Out-Null
        $state.Phase = 'Switching'
        if (-not $state['CutoverAfterUtc']) { $state.CutoverAfterUtc = [datetimeoffset]::UtcNow.ToString('o') }
        Write-MigrationState $state
        if ($flex.Disabled) {
            Assert-MigrationPublisherExclusivity $state.SourceStore
            Assert-MigrationStorageAccess
            Assert-MigrationTemplateParity
            Assert-MigrationPublication $state.StageStore $state.Mode ([datetimeoffset]$state.StagedAfterUtc) $FlexApp | Out-Null
            if ($legacy.State -eq 'Running' -and -not $legacy.Disabled) {
                $source = Get-ReportingPublisher @{ id = $legacyId; name = $LegacyApp; type = 'Microsoft.Web/sites'; kind = 'functionapp' }
                if (-not $source -or $source.FunctionCount -ne 1 -or -not $source.ScheduleEnabled -or $source.TimerOptions.RunOnStartup) {
                    throw 'Could not revalidate a dedicated running legacy publisher before shutdown.'
                }
            }
            if ($RecoverStalledSource -and ($legacy.State -ne 'Stopped' -or -not $legacy.Disabled)) {
                throw 'Legacy must remain stopped and disabled during source recovery.'
            }
            $before = Get-MigrationQuietStore $state.SourceStore -Recovery:$RecoverStalledSource -WaitForPublisher:(-not $RecoverStalledSource)
            if ($RecoverStalledSource) {
                Start-Sleep -Seconds 5
                if ((Get-MigrationQuietStore $state.SourceStore -Recovery).Fingerprint -cne $before.Fingerprint) {
                    throw 'Publication moved during the stalled-source recovery check.'
                }
            }
            if (-not $state['LegacyPublicationRun']) {
                $state.LegacyPublicationRun = $before.PublishedRun
                $state.LegacyArtifactHashes = $before.Artifacts
                Write-MigrationState $state
            }
            Set-MigrationAppState $LegacyApp Stopped
            if (-not $legacy.Disabled) { Set-MigrationAppSetting $LegacyApp @{ $timerDisabledKey = 'true' } }
            $checked = Get-MigrationApp $legacyId
            if ($checked.State -ne 'Stopped' -or -not $checked.Disabled) { throw 'Legacy must be stopped and disabled before Flex is enabled.' }
            if ((Get-MigrationQuietStore $state.SourceStore -Recovery:$RecoverStalledSource).Fingerprint -cne $before.Fingerprint) {
                throw 'Publication changed during legacy shutdown. Reconcile the source before resuming.'
            }
            Set-MigrationAppSetting $FlexApp @{
                $timerDisabledKey = 'true'
                STORAGE_ACCOUNT_NAME = $state.SourceStore
                DASHBOARD_DELIVERY_MODE = $state.Mode
                USE_EXISTING_EXPORTS_ONLY = $state.UseSavedExports.ToString().ToLowerInvariant()
                INCLUDE_ADVANCED_HUNTING = $state.AdvancedHunting.ToString().ToLowerInvariant()
            }
            Set-MigrationAppState $FlexApp Running
            Assert-MigrationPublisherExclusivity $state.SourceStore
            Assert-MigrationPackage
            $checked = Get-MigrationApp $flexId
            if ($checked.Store -ne $state.SourceStore -or -not $checked.Disabled -or $checked.State -ne 'Running' -or
                $checked.UseSavedExports -ne $state.UseSavedExports -or $checked.AdvancedHunting -ne $state.AdvancedHunting) {
                throw 'Flex must be running with its timer disabled and the shared reporting store configured before activation.'
            }
            $old = Get-MigrationApp $legacyId
            if ($old.State -ne 'Stopped' -or -not $old.Disabled) { throw 'Legacy must stay stopped and disabled throughout cutover.' }
            Set-MigrationAppSetting $FlexApp @{ $timerDisabledKey = 'false' }
        }
        $old = Get-MigrationApp $legacyId
        $new = Get-MigrationApp $flexId
        if ($old.State -ne 'Stopped' -or -not $old.Disabled -or $new.State -ne 'Running' -or $new.Disabled -or $new.Store -ne $state.SourceStore) {
            throw 'Publisher state could not be reconciled. Use the journal and verify both app states before retrying.'
        }
        $state.Phase = 'Active'
    }
    else {
        if ($state.Phase -ne 'ReleasingRollback') {
            Assert-MigrationLock $state | Out-Null
            $recovery = if ($state.Phase -eq 'RollingBack') { [bool]$state.Recovery } else { [bool]$RecoverStalledFlex }
            $before = Get-MigrationQuietStore $state.SourceStore -Recovery:$recovery
            if ($state.Phase -eq 'RollingBack' -and $state.RollbackProof -cne $before.Fingerprint) {
                throw 'Publication changed after rollback started. Reconcile the shared store before enabling legacy.'
            }
            if ($recovery -and ($flex.State -ne 'Stopped' -or -not $flex.Disabled)) {
                Start-Sleep -Seconds 5
                if ((Get-MigrationQuietStore $state.SourceStore -Recovery).Fingerprint -cne $before.Fingerprint) {
                    throw 'Publication moved during the stalled-run recovery check.'
                }
            }
            $state.Phase = 'RollingBack'
            $state.RollbackProof = $before.Fingerprint
            $state.Recovery = $recovery
            Write-MigrationState $state
            Set-MigrationAppState $FlexApp Stopped
            if (-not $flex.Disabled) { Set-MigrationAppSetting $FlexApp @{ $timerDisabledKey = 'true' } }
            $checked = Get-MigrationApp $flexId
            if ($checked.State -ne 'Stopped' -or -not $checked.Disabled) { throw 'Flex must be stopped and disabled before legacy is enabled.' }
            if ((Get-MigrationQuietStore $state.SourceStore -Recovery:$recovery).Fingerprint -cne $state.RollbackProof) {
                throw 'Publication changed during Flex shutdown. Verify it before enabling the legacy app.'
            }
            Assert-MigrationPublisherExclusivity $state.SourceStore
            # Persist the verified stop before restoring the legacy writer. A resumed invocation can
            # distinguish an already-restored timer from a publisher that still needs to be enabled.
            $state.Phase = 'ReleasingRollback'
            Write-MigrationState $state
        }
        $old = Get-MigrationApp $legacyId
        $new = Get-MigrationApp $flexId
        if ($new.State -ne 'Stopped' -or -not $new.Disabled) { throw 'Flex must remain stopped and disabled during rollback.' }
        if ($old.State -ne 'Running' -or $old.Disabled) {
            Assert-MigrationLock $state | Out-Null
            if ((Get-MigrationQuietStore $state.SourceStore -Recovery:([bool]$state.Recovery)).Fingerprint -cne $state.RollbackProof) {
                throw 'Publication changed before legacy restart. Reconcile the shared store before enabling legacy.'
            }
            if ($old.Disabled) { Set-MigrationAppSetting $LegacyApp @{ $timerDisabledKey = 'false' } }
            Set-MigrationAppState $LegacyApp Running
        }
        $old = Get-MigrationApp $legacyId
        if ($old.State -ne 'Running' -or $old.Disabled) { throw 'Rollback publisher state could not be verified.' }
        Remove-MigrationLock $state
        $state.Phase = 'RolledBack'
    }
    Write-MigrationState $state
    [pscustomobject]@{ Status = $state.Phase; StatePath = $StatePath }
}
finally { $journalLock.Dispose() }
