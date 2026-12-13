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

function Get-ReportingPublisher {
    param([System.Collections.IDictionary]$Resource)
    $id = $Resource['id']
    $name = $Resource['name']
    $version = $null
    $storage = @()
    $schedule = $null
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
        if (-not ($functions | Where-Object { ($_['name'] -split '/')[-1] -eq 'ExportAndGenerate' })) { return }
        if ($functions.Count -ne 1) { $blocked = 'The ZIP would replace other functions in this app.' }
        $site = Get-UpdateArmResource "${id}?${webApi}" "Read Function App $name"
        $settings = (Get-UpdateArmResource "$id/config/appsettings/list?${webApi}" "Read reporting settings in $name" -Post)['properties']
        if ($settings['STORAGE_ACCOUNT_NAME']) { $storage += $settings['STORAGE_ACCOUNT_NAME'] }
        $mode = $settings['DASHBOARD_DELIVERY_MODE']
        $timer = if ($settings['AzureWebJobs.ExportAndGenerate.Disabled'] -in 'true', '1') { 'disabled' } else { 'enabled' }
        $schedule = "Timer $timer; app $($site['properties']['state'])"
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

function Get-FunctionPackageEntryHash {
    param([string]$Path, [string]$EntryName)
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $entry = $zip.GetEntry($EntryName)
        if (-not $entry) { throw "Package '$Path' does not contain '$EntryName'." }
        $stream = $entry.Open()
        try { (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
    }
    finally { $zip.Dispose() }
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
$appZip = Join-Path $backup 'candidate-function.zip'

if ($usesFunction) {
    if (Test-Path -LiteralPath $functionBuilder -PathType Leaf) {
        & $functionBuilder -OutputPath $appZip
    }
    else {
        Compress-Archive -Path (Join-Path $prebuiltApp '*') -DestinationPath $appZip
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
        foreach ($entryName in 'ExportAndGenerate/run.ps1', 'ExportAndGenerate/function.json') {
            Get-FunctionPackageEntryHash -Path $path -EntryName $entryName | Out-Null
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
            Invoke-UpdateAzureCli -Arguments @('functionapp','deployment','source','config-zip','--src',$appZip,'--name',$publisher.Name,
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
            foreach ($entryName in 'ExportAndGenerate/run.ps1', 'ExportAndGenerate/function.json') {
                if ((Get-FunctionPackageEntryHash -Path $appZip -EntryName $entryName) -cne
                    (Get-FunctionPackageEntryHash -Path $deployedPath -EntryName $entryName)) {
                    throw "Deployed Function package content did not verify for $($publisher.Name)."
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
