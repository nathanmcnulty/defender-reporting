#Requires -Version 7.6
<#
.SYNOPSIS
    Discovers and updates existing Defender Reporting publishers.
.EXAMPLE
    ./Update-AzureResources.ps1 -SubscriptionId <guid> -ResourceGroupName rg-reporting -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_.()-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
    [string[]]$PublisherName,
    [string]$BackupDirectory = (Join-Path $PWD 'defender-reporting-backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-UpdateAzureCli {
    param([string[]]$Arguments, [string]$Operation, [switch]$Raw)
    # Azure CLI can echo app settings or credential-bearing URLs on errors.
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & az @Arguments --subscription $SubscriptionId --only-show-errors 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$Operation failed (Azure CLI exit $LASTEXITCODE)." }
    if ($Raw) { return ($output -join "`n") }
    if ($output) { return ($output -join "`n" | ConvertFrom-Json -AsHashtable -NoEnumerate) }
}

function Get-UpdateArmResource {
    param([string]$Path, [string]$Operation, [switch]$Post)
    $url = if ($Path.StartsWith('/')) { "https://management.azure.com$Path" } else { $Path }
    $uri = [uri]$url
    if ($uri.Scheme -ne 'https' -or $uri.Authority -ne 'management.azure.com' -or $uri.UserInfo) {
        throw 'Azure returned an unexpected ARM endpoint.'
    }
    $method = if ($Post) { 'post' } else { 'get' }
    Invoke-UpdateAzureCli -Arguments @('rest', '--method', $method, '--url', $url, '--output', 'json') -Operation $Operation
}

function Get-UpdateArmCollection {
    param([string]$Path, [string]$Operation)
    while ($Path) {
        $page = Get-UpdateArmResource -Path $Path -Operation $Operation
        $page['value']
        $Path = $page['nextLink']
    }
}

function Test-UpdateTimerCronShape {
    param($Schedule)
    if ($Schedule -isnot [string] -or $Schedule.Length -gt 256) { return $false }
    $numeric = '[0-9*/,-]+'
    $month = '(?:[0-9*/,-]|Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)+'
    $day = '(?:[0-9*/,-]|Sun(?:day)?|Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?)+'
    $Schedule -match "\A[ \t]*(?:$numeric[ \t]+){3,4}$month[ \t]+$day[ \t]*\z"
}

function Get-UpdateTimerBinding {
    param($Definition)
    if ($Definition -isnot [System.Collections.IDictionary] -or $Definition['bindings'] -isnot [array]) { return }
    $bindings = $Definition['bindings']
    $timers = @($bindings | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['type'] -is [string] -and $_['type'] -eq 'timerTrigger' })
    if ($timers.Count -eq 1) { return $timers[0] }
}

function Get-ReportingPublisher {
    param([System.Collections.IDictionary]$Resource)
    $id = $Resource['id']
    $name = $Resource['name']
    $version = $null
    $storage = @()
    $schedule = $null
    $bindingSchedule = $null
    $scheduleSettingNames = @()
    $mode = $null
    $blocked = $null
    $package = $null

    if ($Resource['type'] -eq 'Microsoft.Automation/automationAccounts') {
        $kind = 'Automation'
        $runbook = Get-UpdateArmCollection "$id/runbooks?${automationApi}" "List runbooks in $name" |
            Where-Object { $_['name'] -eq 'Invoke-DashboardPipeline' } | Select-Object -First 1
        if (-not $runbook) { return }
        $details = Get-UpdateArmResource "$id/runbooks/Invoke-DashboardPipeline?${automationApi}" "Read runbook in $name"
        $runtimeName = $details['properties']['runtimeEnvironment']
        if ($runtimeName) {
            $escaped = [uri]::EscapeDataString($runtimeName)
            $runtime = Get-UpdateArmResource "$id/runtimeEnvironments/${escaped}?${automationApi}" "Read runtime in $name"
            $version = $runtime['properties']['runtime']['version']
        }
        if ($version -ne '7.6' -or $runtime['properties']['runtime']['language'] -ne 'PowerShell') {
            $blocked = 'Requires a PowerShell 7.6 Automation runtime with Az.Accounts.'
        }
        if ($details['properties']['state'] -ne 'Published' -or $details['properties']['draft']) {
            $blocked = 'Resolve the unpublished runbook draft first.'
        }
        $links = @(Get-UpdateArmCollection "$id/jobSchedules?${scheduleApi}" "List schedules in $name" |
            Where-Object { $_['properties']['runbook']['name'] -eq 'Invoke-DashboardPipeline' })
        $storageVariables = @{}
        foreach ($variable in (Get-UpdateArmCollection "$id/variables?${scheduleApi}" "Read reporting variables in $name")) {
            if ($variable['name'] -in 'StorageAccountName', 'DashboardDeliveryMode' -and -not $variable['properties']['isEncrypted']) {
                $value = $variable['properties']['value']
                if ($value) { $storageVariables[$variable['name']] = ConvertFrom-Json -InputObject $value }
            }
        }
        $mode = $storageVariables['DashboardDeliveryMode']
        if ($storageVariables['StorageAccountName']) { $storage += $storageVariables['StorageAccountName'] }
        $scheduleNames = foreach ($link in $links) {
            $linkId = [guid]$link['properties']['jobScheduleId']
            $linkDetails = Get-UpdateArmResource "$id/jobSchedules/${linkId}?${scheduleApi}" "Read schedule link in $name"
            $parameters = $linkDetails['properties']['parameters']
            $deliveryOverride = $null
            if ($parameters) {
                $storageKey = $parameters.Keys | Where-Object { $_ -eq 'StorageAccountName' } | Select-Object -First 1
                if ($storageKey -and $parameters[$storageKey]) { $storage += $parameters[$storageKey] }
                $deliveryKey = $parameters.Keys | Where-Object { $_ -eq 'DashboardDeliveryMode' } | Select-Object -First 1
                if ($deliveryKey) { $deliveryOverride = $parameters[$deliveryKey] }
            }
            $scheduleName = $link['properties']['schedule']['name']
            $escaped = [uri]::EscapeDataString($scheduleName)
            $scheduleState = Get-UpdateArmResource "$id/schedules/${escaped}?${scheduleApi}" "Read schedule state in $name"
            $state = if ($scheduleState['properties']['isEnabled']) { 'enabled' } else { 'disabled' }
            if ($deliveryOverride) { "$scheduleName ($state, $deliveryOverride)" }
            else { "$scheduleName ($state)" }
        }
        $schedule = if ($scheduleNames) { $scheduleNames -join ', ' } else { 'No linked schedule' }
    }
    elseif ($Resource['type'] -eq 'Microsoft.Web/sites' -and $Resource['kind'] -match '\bfunctionapp\b') {
        $kind = 'Function'
        $functions = @(Get-UpdateArmCollection "$id/functions?${webApi}" "List functions in $name")
        $reportingFunctions = @($functions | Where-Object { ($_['name'] -split '/')[-1] -eq 'ExportAndGenerate' })
        if (-not $reportingFunctions.Count) { return }
        if ($functions.Count -ne 1) { $blocked = 'The ZIP would replace other functions in this app.' }
        $site = Get-UpdateArmResource "${id}?${webApi}" "Read Function App $name"
        $settings = (Get-UpdateArmResource "$id/config/appsettings/list?${webApi}" "Read reporting settings in $name" -Post)['properties']
        if ($settings['STORAGE_ACCOUNT_NAME']) { $storage += $settings['STORAGE_ACCOUNT_NAME'] }
        $mode = $settings['DASHBOARD_DELIVERY_MODE']
        $functionProperties = $reportingFunctions[0]['properties']
        $timer = if (($functionProperties -and $functionProperties['isDisabled'] -eq $true) -or
            $settings['AzureWebJobs.ExportAndGenerate.Disabled'] -in 'true', '1') { 'disabled' } else { 'enabled' }
        $binding = if ($functionProperties) { Get-UpdateTimerBinding $functionProperties['config'] }
        if ($binding -and $binding['schedule'] -is [string] -and
            ((Test-UpdateTimerCronShape $binding['schedule']) -or
                $binding['schedule'] -cmatch $timerReferencePattern)) {
            $bindingSchedule = $binding['schedule']
        }
        $schedule = "Timer $timer, schedule unavailable from Azure, app $($site['properties']['state'])"
        if ($bindingSchedule) { $schedule = "Timer $timer, $bindingSchedule, app $($site['properties']['state'])" }
        $scheduleSettingNames = @($settings.Keys | Where-Object { Test-UpdateTimerCronShape $settings[$_] })
        $planId = $site['properties']['serverFarmId']
        if (-not $planId) { throw "Function App $name did not return a hosting plan." }
        $plan = Get-UpdateArmResource "${planId}?${webApi}" "Read hosting plan for $name"
        $sku = $plan['sku']['name']
        $config = $site['properties']['functionAppConfig']
        $version = if ($config -and $config['runtime']) { $config['runtime']['version'] }
        if ($sku -eq 'Y1' -or $plan['sku']['tier'] -eq 'Dynamic') {
            $kind = 'Legacy Consumption'
            $blocked = 'Migrate to a new Flex Consumption app using docs/azure-update.md.'
        }
        elseif ($sku -ne 'FC1' -or -not $config -or $version -ne '7.6' -or $config['runtime']['name'] -ne 'powershell') {
            $blocked = 'Requires a verified Flex Consumption PowerShell 7.6 app.'
        }
        else {
            $deploymentStorage = $config['deployment']['storage']
            $deploymentUrl = $deploymentStorage['value']
            if ($deploymentUrl -match '^https://(?<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net/(?<container>[a-z0-9-]+)/?$') {
                $package = @{ Account = $Matches.account; Container = $Matches.container }
            }
            else { $blocked = 'Could not identify the existing Flex deployment container for backup.' }
        }
    }
    else { return }

    $storage = @($storage | Sort-Object -Unique)
    if ($storage.Count -eq 0 -or @($storage | Where-Object { $_ -cnotmatch '^[a-z0-9]{3,24}$' }).Count) {
        $blocked = 'Could not verify the reporting storage account from the existing configuration.'
    }

    [pscustomobject]@{
        Name = $name
        Kind = $kind
        Id = $id
        Runtime = $version
        Schedule = $schedule
        BindingSchedule = $bindingSchedule
        ScheduleSettingNames = $scheduleSettingNames
        DeliveryMode = $mode
        Storage = $storage
        Package = $package
        Blocked = $blocked
    }
}

function Save-UpdateBlob {
    param([string]$Account, [string]$Container, [string]$Name, [string]$Path, [string]$ETag)
    $arguments = @('storage','blob','download','--auth-mode','login','--account-name',$Account,'--container-name',$Container,
        '--name',$Name,'--file',$Path,'--no-progress','--output','none')
    if ($ETag) { $arguments += @('--if-match', $ETag) }
    Invoke-UpdateAzureCli -Arguments $arguments -Operation "Back up $Account/$Container/$Name"
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Azure did not return $Account/$Container/$Name."
    }
}

function Save-UpdateFunctionPackage {
    param($Publisher, [string]$Path)
    $blob = Invoke-UpdateAzureCli -Arguments @('storage','blob','show','--auth-mode','login','--account-name',$Publisher.Package.Account,
        '--container-name',$Publisher.Package.Container,'--name','released-package.zip','--output','json') -Operation "Read active package for $($Publisher.Name)"
    $etag = $blob['properties']['etag']
    if (-not $etag) { throw "Azure did not return an ETag for the active Function package in $($Publisher.Name)." }
    Save-UpdateBlob -Account $Publisher.Package.Account -Container $Publisher.Package.Container -Name 'released-package.zip' -Path $Path -ETag $etag
}

function Read-UpdateFunctionDefinition {
    param([IO.Compression.ZipArchive]$Zip, [string]$Description)
    $entries = @($Zip.Entries | Where-Object FullName -EQ $functionDefinitionEntry)
    if ($entries.Count -ne 1 -or $entries[0].FullName -cne $functionDefinitionEntry) {
        throw "$Description must contain one $functionDefinitionEntry."
    }
    $runScripts = @($Zip.Entries | Where-Object FullName -EQ 'ExportAndGenerate/run.ps1')
    if ($runScripts.Count -ne 1 -or $runScripts[0].FullName -cne 'ExportAndGenerate/run.ps1') {
        throw "$Description must contain one ExportAndGenerate/run.ps1."
    }
    try {
        $reader = [IO.StreamReader]::new($entries[0].Open(), [Text.UTF8Encoding]::new($false, $true))
        try { $json = $reader.ReadToEnd() }
        finally { $reader.Dispose() }
        $options = [System.Text.Json.JsonDocumentOptions]::new()
        $options.AllowDuplicateProperties = $false
        [System.Text.Json.JsonDocument]::Parse($json, $options).Dispose()
        $definition = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String
    }
    catch { throw "$Description contains invalid function.json." }
    return $definition
}

function New-UpdateFunctionCandidate {
    [CmdletBinding(SupportsShouldProcess)]
    param($Publisher, [string]$ActivePath, [string]$ReleasePath, [string]$Destination)
    $description = "Active Function package for $($Publisher.Name)"
    $source = [IO.Compression.ZipFile]::OpenRead($ActivePath)
    try { $activeDefinition = Read-UpdateFunctionDefinition -Zip $source -Description $description }
    finally { $source.Dispose() }

    $activeBinding = Get-UpdateTimerBinding $activeDefinition
    if (-not $activeBinding -or $activeBinding['direction'] -isnot [string] -or $activeBinding['direction'] -ne 'in' -or
        $activeBinding['name'] -isnot [string] -or [string]::IsNullOrWhiteSpace($activeBinding['name']) -or
        $activeBinding['schedule'] -isnot [string] -or
        @($activeBinding.Keys | Group-Object | Where-Object Count -GT 1).Count) {
        throw "$description must contain one valid timer trigger."
    }
    $activeSchedule = $activeBinding['schedule']
    if ($activeSchedule -cmatch $timerReferencePattern) {
        if ($Matches.setting -cnotin $Publisher.ScheduleSettingNames) {
            throw "$description refers to an app setting without a verifiable timer schedule."
        }
    }
    elseif (-not (Test-UpdateTimerCronShape $activeSchedule)) { throw "$description contains an invalid timer schedule." }

    if ($Publisher.BindingSchedule -and $activeSchedule -cne $Publisher.BindingSchedule) {
        throw "$description has a different timer schedule from the Azure discovery result. Rerun discovery before deploying."
    }
    # Timer options are case-insensitive in the Functions extension.
    $activeOptions = @{} + $activeBinding
    foreach ($key in 'useMonitor', 'runOnStartup') {
        if ($activeOptions.Contains($key) -and $activeOptions[$key] -isnot [bool]) {
            throw "$description has an invalid $key value."
        }
    }
    if ($activeOptions['runOnStartup']) {
        throw "$description has runOnStartup enabled. Routine updates may restart the app."
    }

    if (-not $PSCmdlet.ShouldProcess($Destination, 'Build Function ZIP with the existing timer')) { return }
    Copy-Item -LiteralPath $ReleasePath -Destination $Destination
    $candidate = [IO.Compression.ZipFile]::Open($Destination, [IO.Compression.ZipArchiveMode]::Update)
    try {
        $definition = Read-UpdateFunctionDefinition -Zip $candidate -Description 'Release Function package'
        $binding = Get-UpdateTimerBinding $definition
        if (-not $binding) { throw 'Release Function package must contain one timer trigger.' }
        $timerOptions = 'schedule', 'useMonitor', 'runOnStartup'
        foreach ($key in @($binding.Keys | Where-Object { $_ -in $timerOptions })) {
            $binding.Remove($key)
        }
        foreach ($key in $timerOptions) {
            if ($activeOptions.Contains($key)) { $binding[$key] = $activeOptions[$key] }
        }
        $candidate.GetEntry($functionDefinitionEntry).Delete()
        $writer = [IO.StreamWriter]::new($candidate.CreateEntry($functionDefinitionEntry).Open())
        try {
            $writer.Write((ConvertTo-Json -InputObject $definition -Depth 100 -ErrorAction Stop))
        }
        finally { $writer.Dispose() }
    }
    finally { $candidate.Dispose() }
}

function Get-UpdateFunctionPackageFileHash {
    param([string]$Path)
    $hashes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/')) { continue }
            $stream = $entry.Open()
            try { $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
            finally { $stream.Dispose() }
            if (-not $hashes.TryAdd($entry.FullName, $hash)) {
                throw "Function package '$Path' contains duplicate file paths."
            }
        }
    }
    finally { $zip.Dispose() }
    return ,$hashes
}

function Get-UpdateRunbookContent {
    param([string]$Id, [string]$AccessToken)
    $uri = "https://management.azure.com$Id/runbooks/Invoke-DashboardPipeline/content?${scheduleApi}"
    $result = Invoke-WebRequest -Uri $uri -MaximumRedirection 0 -Headers @{ Authorization = "Bearer $AccessToken" }
    if ($result.Content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($result.Content) }
    return [string]$result.Content
}

Get-Command az -ErrorAction Stop | Out-Null
$automationApi = 'api-version=2024-10-23'
$scheduleApi = 'api-version=2023-11-01'
$webApi = 'api-version=2024-04-01'
$functionDefinitionEntry = 'ExportAndGenerate/function.json'
$timerReferencePattern = '\A%(?<setting>[a-zA-Z0-9_.]+)%\z'
$scope = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
$repeat = 'Rerun with -PublisherName to select the publishers you intend to update.'
$resources = Invoke-UpdateAzureCli -Arguments @('resource','list','--resource-group',$ResourceGroupName,'--output','json') -Operation 'List resource group'
$publishers = @(foreach ($resource in $resources) {
    if ($resource['id'] -notlike "$scope/providers/*") { throw 'Azure returned a resource outside the requested group.' }
    Get-ReportingPublisher -Resource $resource
})
$reportingApps = @($publishers | Where-Object Package)
foreach ($app in $reportingApps) {
    if (@($reportingApps | Where-Object { $_.Package.Account -eq $app.Package.Account -and
                $_.Package.Container -eq $app.Package.Container }).Count -gt 1) {
        $app.Blocked = 'Multiple detected Function Apps use the same deployment container.'
    }
}
if (-not $publishers.Count) { throw 'No Defender Reporting publishers were identified in the resource group.' }
foreach ($publisher in $publishers) {
    $selection = if ($PublisherName -and $publisher.Name -notin $PublisherName) { 'Not selected' }
    elseif ($publisher.Blocked) { "Blocked. $($publisher.Blocked)" }
    elseif ($publisher.Package) { "Deploy Function ZIP to $($publisher.Package.Account)/$($publisher.Package.Container)" }
    else { 'Publish reporting runbook' }
    Write-Host ("{0} [{1}] | {2} | {3} | Storage {4} | {5}" -f $publisher.Name, $publisher.Kind, $publisher.Schedule,
        $publisher.DeliveryMode, ($publisher.Storage -join ', '), $selection)
}
foreach ($name in $PublisherName) {
    if (@($publishers | Where-Object Name -EQ $name).Count -ne 1) { throw "Publisher name '$name' is missing or ambiguous." }
}
$selected = @($publishers | Where-Object { -not $PublisherName -or $_.Name -in $PublisherName })
if ($selected | Where-Object Blocked) { throw "The selected set contains blocked publishers. $repeat" }
$stores = @($selected.Storage | Sort-Object -Unique)
foreach ($publisher in ($publishers | Where-Object { $_ -notin $selected })) {
    foreach ($account in $publisher.Storage) {
        if ($account -in $stores) {
            throw "Updating shared templates in '$account' would also affect unselected publisher '$($publisher.Name)'. Select all publishers that share the store, or complete the migration first."
        }
    }
}
$groupStores = @($resources | Where-Object { $_['type'] -eq 'Microsoft.Storage/storageAccounts' } |
    ForEach-Object { $_['name'] })
$otherStores = @($stores | Where-Object { $_ -notin $groupStores })
if ($otherStores.Count) {
    $storageAccounts = Invoke-UpdateAzureCli -Arguments @('storage','account','list','--output','json') -Operation 'Verify reporting storage accounts outside the group'
    foreach ($account in $otherStores) {
        if ($account -notin @($storageAccounts | ForEach-Object { $_['name'] })) {
            throw "Reporting storage account '$account' is not visible in the selected subscription."
        }
    }
}

$releaseMarker = Join-Path $PSScriptRoot 'azure/release-version.txt'
$runbookPath = Join-Path $PSScriptRoot 'azure/Invoke-DashboardPipeline.ps1'
$templatePublisher = Join-Path $PSScriptRoot 'azure/Upload-Templates.ps1'
$prebuiltApp = Join-Path $PSScriptRoot 'azure/function-app'
$functionBuilder = Join-Path $PSScriptRoot 'build/Build-FunctionAppPackage.ps1'
$localVersion = if (Test-Path -LiteralPath $releaseMarker -PathType Leaf) { (Get-Content -LiteralPath $releaseMarker -Raw).Trim() } else { 'local source' }
$usesAutomation = $selected.Kind -contains 'Automation'
$usesFunction = $selected.Kind -contains 'Function'
$reportedVersion = if ($usesAutomation) { (Get-FileHash -LiteralPath $runbookPath -Algorithm SHA256).Hash }
if (-not (Test-Path -LiteralPath $templatePublisher -PathType Leaf)) { throw 'The Azure template publisher is missing.' }
if ($usesFunction -and -not (Test-Path -LiteralPath $functionBuilder -PathType Leaf) -and
    (-not (Test-Path -LiteralPath (Join-Path $prebuiltApp 'ExportAndGenerate/run.ps1') -PathType Leaf) -or
     -not (Test-Path -LiteralPath (Join-Path $prebuiltApp 'Modules/Az.Accounts') -PathType Container))) {
    throw 'Incomplete Function App package. Use the extracted Azure release ZIP.'
}

Write-Host "Subscription $SubscriptionId, resource group $ResourceGroupName"
Write-Host "Release $localVersion"
Write-Host "Replace dashboard templates in $($stores -join ', '). Existing schedules, identities and configuration stay in place."
if ($usesFunction) { Write-Host 'Function deployment can restart the selected app.' }
Write-Host "Create rollback files under $BackupDirectory before deploying."
if (-not $PSCmdlet.ShouldProcess("$ResourceGroupName ($($selected.Name -join ', '))", "Back up and update Defender Reporting to $localVersion")) { return }

$backup = Join-Path $BackupDirectory ([guid]::NewGuid().ToString('N'))
if ($IsWindows) {
    [IO.Directory]::CreateDirectory($backup) | Out-Null
}
else {
    $privateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute
    [IO.Directory]::CreateDirectory($backup, $privateMode) | Out-Null
}
Write-Host "Rollback files: $backup"
& $templatePublisher -StorageAccountName $stores[0] -WhatIf
$previous = [Collections.Generic.List[object]]::new()
$updates = [Collections.Generic.List[object]]::new()
$releaseZip = Join-Path $backup 'release-function.zip'
$functionCandidates = @{}

if ($usesFunction) {
    if (Test-Path -LiteralPath $functionBuilder -PathType Leaf) {
        & $functionBuilder -OutputPath $releaseZip
    }
    else {
        Compress-Archive -Path (Join-Path $prebuiltApp '*') -DestinationPath $releaseZip
    }
}
if ($usesAutomation) {
    $token = Invoke-UpdateAzureCli -Arguments @('account','get-access-token','--resource','https://management.azure.com/','--query','accessToken','--output','tsv') -Operation 'Get ARM access token' -Raw
}
foreach ($publisher in $selected) {
    $backupPath = Join-Path $backup "$($publisher.Kind)-$($publisher.Name)"
    New-Item -ItemType Directory -Path $backupPath | Out-Null
    if ($publisher.Kind -eq 'Automation') {
        $path = Join-Path $backupPath 'runbook.ps1'
        $content = Get-UpdateRunbookContent -Id $publisher.Id -AccessToken $token
        if ([string]::IsNullOrWhiteSpace($content)) { throw "Published runbook backup is empty for $($publisher.Name)." }
        [IO.File]::WriteAllText($path, $content)
    }
    else {
        $path = Join-Path $backupPath 'released-package.zip'
        Save-UpdateFunctionPackage -Publisher $publisher -Path $path
        $candidate = Join-Path $backupPath 'candidate-function.zip'
        New-UpdateFunctionCandidate -Publisher $publisher -ActivePath $path -ReleasePath $releaseZip -Destination $candidate -Confirm:$false
        $functionCandidates[$publisher.Id] = @{
            Path = $candidate
            FileHashes = Get-UpdateFunctionPackageFileHash -Path $candidate
        }
    }
    $previous.Add([ordered]@{ id = $publisher.Id; path = $path; sha256 = (Get-FileHash -LiteralPath $path).Hash })
}

foreach ($account in $stores) {
    # Map blobs to local ordinal file names. Storage blob names are never local paths.
    $folder = Join-Path $backup "templates-$account"
    New-Item -ItemType Directory -Path $folder | Out-Null
    $blobs = Invoke-UpdateAzureCli -Arguments @('storage','blob','list','--auth-mode','login','--account-name',$account,
        '--container-name','templates','--num-results','*','--output','json') -Operation "List template backups for $account"
    $index = 0
    foreach ($blob in $blobs) {
        $path = Join-Path $folder ('{0:D4}.blob' -f $index++)
        $etag = $blob['properties']['etag']
        if (-not $etag) { throw "Azure did not return an ETag for a template in $account." }
        Save-UpdateBlob -Account $account -Container 'templates' -Name $blob['name'] -Path $path -ETag $etag
        $previous.Add([ordered]@{ store = $account; container = 'templates'; blob = $blob['name']; path = $path
            sha256 = (Get-FileHash -LiteralPath $path).Hash; contentSettings = $blob['properties']['contentSettings']; metadata = $blob['metadata'] })
    }
}
ConvertTo-Json -InputObject @($previous.ToArray()) -Depth 8 | Set-Content -LiteralPath (Join-Path $backup 'backup.json')

try {
    foreach ($publisher in $selected) {
        Write-Host "Updating $($publisher.Name)..."
        if ($publisher.Kind -eq 'Automation') {
            $base = "https://management.azure.com$($publisher.Id)/runbooks/Invoke-DashboardPipeline"
            $headers = @{ Authorization = "Bearer $token" }
            Invoke-RestMethod -Uri "$base/draft/content?${automationApi}" -Method Put -Headers $headers -ContentType 'text/powershell' -InFile $runbookPath | Out-Null
            Invoke-RestMethod -Uri "$base/publish?${automationApi}" -Method Post -Headers $headers -ContentType 'application/json' -Body '{}' | Out-Null
            $expected = [IO.File]::ReadAllText($runbookPath)
            $verified = $false
            for ($attempt = 0; $attempt -lt 12; $attempt++) {
                $published = Get-UpdateRunbookContent -Id $publisher.Id -AccessToken $token
                if ($published.TrimStart([char]0xFEFF) -ceq $expected) { $verified = $true; break }
                Start-Sleep -Seconds 5
            }
            if (-not $verified) { throw "Published runbook content did not verify for $($publisher.Name)." }
        }
        else {
            $candidate = $functionCandidates[$publisher.Id]
            Invoke-UpdateAzureCli -Arguments @('functionapp','deployment','source','config-zip','--src',$candidate.Path,'--name',$publisher.Name,
                '--resource-group',$ResourceGroupName,'--output','none') -Operation "Deploy $($publisher.Name)"
            $verified = $false
            for ($attempt = 0; $attempt -lt 12; $attempt++) {
                $functions = Get-UpdateArmCollection "$($publisher.Id)/functions?${webApi}" "Verify registration in $($publisher.Name)"
                if ($functions | Where-Object { ($_['name'] -split '/')[-1] -eq 'ExportAndGenerate' }) { $verified = $true; break }
                Start-Sleep -Seconds 5
            }
            if (-not $verified) { throw "ExportAndGenerate did not register in $($publisher.Name)." }
            $deployedPath = Join-Path $backup "deployed-$($publisher.Name).zip"
            Save-UpdateFunctionPackage -Publisher $publisher -Path $deployedPath
            # OneDeploy can repack the ZIP. Verify all file paths and contents.
            $deployedHashes = Get-UpdateFunctionPackageFileHash -Path $deployedPath
            if ($deployedHashes.Count -ne $candidate.FileHashes.Count) {
                throw "Deployed Function package did not match the candidate for $($publisher.Name)."
            }
            foreach ($entry in $candidate.FileHashes.GetEnumerator()) {
                if ($deployedHashes[$entry.Key] -cne $entry.Value) {
                    throw "Deployed Function package did not match the candidate for $($publisher.Name)."
                }
            }
        }
        $updates.Add($publisher.Id)
    }
    # The template publisher authenticates independently using Az.Accounts or Azure CLI.
    # Use the Azure CLI identity that performed the backup, with the explicit subscription.
    $storageToken = Invoke-UpdateAzureCli -Arguments @('account','get-access-token','--resource','https://storage.azure.com/','--query','accessToken','--output','tsv') -Operation 'Get storage access token' -Raw
    $secureStorageToken = [Net.NetworkCredential]::new('', $storageToken).SecurePassword
    $storageToken = $null
    foreach ($account in $stores) {
        & $templatePublisher -StorageAccountName $account -AccessToken $secureStorageToken -Confirm:$false
        $updates.Add("$account/templates")
    }
}
catch {
    throw "Update stopped. Completed operations: $($updates -join ', '). Verify the last attempted operation before retrying. Rollback files: $backup. $($_.Exception.Message)"
}

[pscustomobject]@{
    Status = 'Deployed'
    Release = $localVersion
    PublisherIds = $selected.Id
    TemplateStores = $stores
    RunbookSha256 = $reportedVersion
    BackupPath = $backup
    RefreshVerified = $false
}
