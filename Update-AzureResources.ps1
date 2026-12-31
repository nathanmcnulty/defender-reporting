#Requires -Version 7.6
<#
.SYNOPSIS
    Discovers and updates existing Defender Reporting publishers.
.PARAMETER UpgradePowerShellRuntime
    Include eligible Automation (PowerShell 5.1 or 7.4) and Flex (PowerShell 7.4) runtime upgrades in the update plan.
    Enabled by default. Set -UpgradePowerShellRuntime:$false to disallow runtime changes.
.PARAMETER SkipFunctionMonitoring
    Leave Flex monitoring unchanged. By default, connect unmonitored apps to workspace-based Application Insights.
.PARAMETER SkipDataBackup
    Skip the local copy of exports and dashboards if a verified recovery copy already exists.
    Compute and template backups still run.
.EXAMPLE
    ./Update-AzureResources.ps1 -SubscriptionId <guid> -ResourceGroupName rg-reporting -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_.()-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
    [string[]]$PublisherName,
    [switch]$UpgradePowerShellRuntime,
    [switch]$SkipDataBackup,
    [switch]$SkipFunctionMonitoring,
    [string]$BackupDirectory = (Join-Path $PWD 'defender-reporting-backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$includeRuntimeUpgrades = -not $PSBoundParameters.ContainsKey('UpgradePowerShellRuntime') -or $UpgradePowerShellRuntime.IsPresent

. (Join-Path $PSScriptRoot 'azure/PublisherOperations.ps1')
. (Join-Path $PSScriptRoot 'azure/FunctionMonitoring.ps1')

if (Get-Command Get-AzContext -ErrorAction SilentlyContinue) {
    $context = Get-AzContext
    if ($context -and $context.Account) {
        if ($context.Environment.Name -ne 'AzureCloud') { throw 'The updater supports the Azure public cloud.' }
        $updateAzContext = if ($context.Subscription.Id -eq "$SubscriptionId") { $context }
        else { Set-AzContext -Subscription $SubscriptionId -Scope Process -WhatIf:$false -ErrorAction Stop }
    }
}
if (-not $updateAzContext -and -not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw "Sign in to Azure PowerShell with Connect-AzAccount -Subscription '$SubscriptionId', then rerun the update."
}

$scope = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
$repeat = 'Rerun with -PublisherName to select the publishers you intend to update.'
$resources = if ($updateAzContext) {
    Get-UpdateArmCollection "$scope/resources?api-version=2021-04-01" 'List resource group'
}
else {
    Invoke-UpdateAzureCli -Arguments @('resource','list','--resource-group',$ResourceGroupName,'--output','json') -Operation 'List resource group'
}
$publishers = @(foreach ($resource in $resources) {
    if ($resource['id'] -notlike "$scope/providers/*") { throw 'Azure returned a resource outside the requested group.' }
    Get-ReportingPublisher -Resource $resource -AllowLegacyFlexPackageDiscovery:$includeRuntimeUpgrades -DiscoverGraphIdentity -DiscoverMonitoring
})
$reportingApps = @($publishers | Where-Object Package)
foreach ($app in $reportingApps) {
    if (@($reportingApps | Where-Object { $_.Package.Account -eq $app.Package.Account -and
                $_.Package.Container -eq $app.Package.Container }).Count -gt 1) {
        $app.Blocked = 'Multiple detected Function Apps use the same deployment container.'
        $app.RuntimeUpgradeAvailable = $false
    }
}
if (-not $publishers.Count) { throw 'No Defender Reporting publishers were identified in the resource group.' }
foreach ($publisher in $publishers) {
    $selection = if ($PublisherName -and $publisher.Name -notin $PublisherName) { 'Not selected' }
    elseif ($includeRuntimeUpgrades -and $publisher.RuntimeUpgradeAvailable -and $publisher.Kind -eq 'Automation') {
        "Publish reporting runbook and switch PowerShell $($publisher.Runtime) ($($publisher.RuntimeEnvironment)) to $reportingAutomationRuntime"
    }
    elseif ($includeRuntimeUpgrades -and $publisher.RuntimeUpgradeAvailable) { 'Deploy Function ZIP and switch Flex PowerShell 7.4 to 7.6' }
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
if ($selected | Where-Object { $_.Blocked -and -not ($includeRuntimeUpgrades -and $_.RuntimeUpgradeAvailable) }) {
    throw "The selected set contains blocked publishers. $repeat"
}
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
    $storageAccounts = if ($updateAzContext) {
        Get-UpdateArmCollection "/subscriptions/$SubscriptionId/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01" 'Verify reporting storage accounts outside the group'
    }
    else {
        Invoke-UpdateAzureCli -Arguments @('storage','account','list','--output','json') -Operation 'Verify reporting storage accounts outside the group'
    }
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
Write-Host "Replace dashboard templates in $($stores -join ', '). Existing schedules, identities and setting values stay in place."
if ($usesFunction) { Write-Host 'Function deployment can restart the selected app.' }
if ($includeRuntimeUpgrades -and ($selected | Where-Object { $_.Kind -eq 'Automation' -and $_.RuntimeUpgradeAvailable })) {
    Write-Host "Prepare PowerShell 7.6 and Az.Accounts $reportingAutomationAzAccountsVersion. Keep each former runtime available for rollback."
}
try {
    $tenantId = if ($updateAzContext) { $updateAzContext.Tenant.Id }
    else {
        Invoke-UpdateAzureCli -Arguments @('account','show','--query','tenantId','--output','tsv') -Operation 'Read deployment tenant' -Raw
    }
}
catch { $tenantId = $null }
Write-UpdateGraphPermissionGuidance -Publisher $selected -TenantId $tenantId

$monitoringPlans = @{}
$monitoringChanges = [Collections.Generic.List[object]]::new()
foreach ($app in ($selected | Where-Object Kind -EQ Function)) {
    $monitorToken = if (-not $SkipFunctionMonitoring -and -not $app.MonitoringConfigured) { Get-UpdateToken 'https://management.azure.com/' }
    $plan = Get-FlexMonitoringPlan -SiteId $app.Id -Location $app.FunctionLocation -Token $monitorToken -Configured $app.MonitoringConfigured -Skip:$SkipFunctionMonitoring
    if ($plan) { $monitoringPlans[$app.Id] = $plan }
}

Write-Host "Create rollback files under $BackupDirectory before deploying."
if ($SkipDataBackup) {
    Write-Host 'Data backup skipped by request. Confirm you have a verified copy of exports and dashboards.'
}
else {
    Write-Host "Copy exports and dashboards from each reporting store to the local rollback folder."
    Write-Host 'Use -BackupDirectory to choose a private drive with enough space.'
}
Write-Host 'Before confirming, resolve any required Graph grants and make sure all reporting publishers will stay idle until the update finishes.'
$updateAction = "Back up and update Defender Reporting to $localVersion"
if ($includeRuntimeUpgrades -and ($selected | Where-Object RuntimeUpgradeAvailable)) {
    $updateAction += ', including the planned PowerShell 7.6 upgrades'
}
if ($monitoringPlans.Count) { $updateAction += ', including the planned monitoring changes' }
if (-not $PSCmdlet.ShouldProcess("$ResourceGroupName ($($selected.Name -join ', '))", $updateAction)) { return }

$backupRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupDirectory)
$backup = Join-Path $backupRoot ([guid]::NewGuid().ToString('N'))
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
    $token = [Net.NetworkCredential]::new('', (Get-UpdateToken 'https://management.azure.com/')).Password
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
        $originalPackage = Save-UpdateFunctionPackage -Publisher $publisher -Path $path -PassThru
        if ($publisher.DiscoveryPackageRevision -and $originalPackage.Identity -cne $publisher.DiscoveryPackageRevision) {
            throw "The active package changed after the preview for $($publisher.Name). Rerun discovery before deploying."
        }
        $candidate = Join-Path $backupPath 'candidate-function.zip'
        New-UpdateFunctionCandidate -Publisher $publisher -ActivePath $path -ReleasePath $releaseZip -Destination $candidate -Confirm:$false
        $functionCandidates[$publisher.Id] = @{
            Path = $candidate
            FileHashes = Get-UpdateFunctionPackageFileHash -Path $candidate
            OriginalRevision = $originalPackage.Identity
        }
    }
    $backupEntry = [ordered]@{ id = $publisher.Id; path = $path; sha256 = (Get-FileHash -LiteralPath $path).Hash; runtime = $publisher.Runtime }
    if ($publisher.Kind -eq 'Automation') { $backupEntry['runtimeEnvironment'] = $publisher.RuntimeEnvironment }
    if ($monitoringPlans[$publisher.Id]) { $backupEntry['monitoringPlan'] = $monitoringPlans[$publisher.Id] }
    $previous.Add($backupEntry)
}

$backupContainers = @('templates')
if (-not $SkipDataBackup) { $backupContainers += 'exports', 'dashboards' }
foreach ($account in $stores) {
    foreach ($container in $backupContainers) {
        # Blob names never become local filesystem paths.
        $folder = Join-Path $backup "$container-$account"
        New-Item -ItemType Directory -Path $folder | Out-Null
        $blobs = @(Get-UpdateBlobInventory -Account $account -Container $container -Operation "List backups for $account/$container")
        if ($container -eq 'dashboards' -and ($blobs | Where-Object { $_['name'] -ceq $reportingMaintenanceLock })) {
            throw "Another update or migration owns '$account'. Check its status before retrying."
        }
        Write-Host "Saving $($blobs.Count) blobs from $account/$container..."
        $index = 0
        foreach ($blob in $blobs) {
            $file = '{0:D6}.blob' -f $index++
            $path = Join-Path $folder $file
            $etag = $blob['properties']['etag']
            if (-not $etag) { throw "Azure did not return an ETag for a blob in $account/$container." }
            Save-UpdateBlob -Account $account -Container $container -Name $blob['name'] -Path $path -ETag $etag
            $previous.Add([ordered]@{ store = $account; container = $container; blob = $blob['name']; path = $path
                sha256 = (Get-FileHash -LiteralPath $path).Hash; etag = $etag; contentSettings = $blob['properties']['contentSettings']; metadata = $blob['metadata'] })
        }
    }
}
ConvertTo-Json -InputObject @($previous.ToArray()) -Depth 8 | Set-Content -LiteralPath (Join-Path $backup 'backup.json')

# Fence ordinary updates and migrations on the same reporting store.
$secureStorageToken = Get-UpdateToken 'https://storage.azure.com/'
$owner = [guid]::NewGuid().ToString('N')
$lockBody = @{ id = $owner; operation = 'PublisherUpdate'; startedOnUtc = [datetime]::UtcNow.ToString('o'); publishers = $selected.Id } | ConvertTo-Json -Compress
$attemptedLocks = [Collections.Generic.List[string]]::new()
try {
    foreach ($account in $stores) {
        $attemptedLocks.Add($account)
        $acquired = Invoke-ReportingBlobRequest -AccessToken $secureStorageToken -Store $account -Container dashboards `
            -Method Put -Conditions @{ 'If-None-Match' = '*' } -Body $lockBody
        if ($acquired.StatusCode -ne 201) { throw "Could not acquire maintenance ownership on '$account' (HTTP $($acquired.StatusCode)). Check for a migration or another update." }
    }
    foreach ($publisher in $selected) {
        if ($publisher.Kind -eq 'Automation') {
            $saved = $previous | Where-Object { $_['id'] -eq $publisher.Id } | Select-Object -First 1
            if ((Get-UpdateRunbookContent -Id $publisher.Id -AccessToken $token) -cne [IO.File]::ReadAllText($saved['path'])) {
                throw "Published runbook changed since backup for $($publisher.Name)."
            }
        }
        elseif ((Get-UpdateFunctionRevision $publisher).Identity -cne $functionCandidates[$publisher.Id].OriginalRevision) {
            throw "Function package changed since backup for $($publisher.Name)."
        }
    }
    foreach ($account in $stores) {
        foreach ($container in $backupContainers) {
            $current = @(Get-UpdateBlobInventory -Account $account -Container $container -Operation "Recheck backups for $account/$container" |
                Where-Object { $container -ne 'dashboards' -or $_['name'] -cne $reportingMaintenanceLock })
            $saved = @($previous | Where-Object { $_['store'] -eq $account -and $_['container'] -eq $container })
            # Azure treats blob names as case sensitive.
            $etags = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
            foreach ($blob in $current) { $etags.Add($blob['name'], $blob['properties']['etag']) }
            if ($current.Count -ne $saved.Count -or @($saved | Where-Object { $etags[$_['blob']] -cne $_['etag'] }).Count) {
                throw "Blobs changed during backup of '$account/$container'. Keep all publishers idle and rerun the update."
            }
        }
    }
    foreach ($publisher in $selected) {
        Write-Host "Updating $($publisher.Name)..."
        if ($publisher.Kind -eq 'Automation') {
            $base = "https://management.azure.com$($publisher.Id)/runbooks/Invoke-DashboardPipeline"
            $headers = @{ Authorization = "Bearer $token" }
            $targetRuntime = $publisher.RuntimeEnvironment
            if ($includeRuntimeUpgrades -and $publisher.RuntimeUpgradeAvailable) {
                $targetRuntime = Initialize-ReportingAutomationRuntime -AccountId $publisher.Id -Headers $headers
                $currentRunbook = Get-UpdateArmResource "$base`?${automationApi}" "Recheck runtime for $($publisher.Name)"
                if ([string]$currentRunbook['properties']['runtimeEnvironment'] -cne [string]$publisher.LinkedRuntimeEnvironment -or
                    $currentRunbook['properties']['runbookType'] -ne $publisher.RunbookType -or
                    $currentRunbook['properties']['state'] -ne 'Published' -or $currentRunbook['properties']['draft']) {
                    throw "Runbook runtime or draft changed during preparation for $($publisher.Name)."
                }
                $saved = $previous | Where-Object { $_['id'] -eq $publisher.Id } | Select-Object -First 1
                if ((Get-UpdateRunbookContent -Id $publisher.Id -AccessToken $token) -cne [IO.File]::ReadAllText($saved['path'])) {
                    throw "Published runbook changed during runtime preparation for $($publisher.Name)."
                }
            }
            Invoke-RestMethod -Uri "$base/draft/content?${automationApi}" -Method Put -Headers $headers -ContentType 'text/powershell' -InFile $runbookPath | Out-Null
            if ($targetRuntime -cne $publisher.RuntimeEnvironment) {
                $runtimeBody = @{ properties = @{ runtimeEnvironment = $targetRuntime } } | ConvertTo-Json
                Invoke-RestMethod -Uri "$base`?${automationApi}" -Method Patch -Headers $headers `
                    -ContentType 'application/json' -Body $runtimeBody | Out-Null
                $updatedRuntime = Get-UpdateArmResource "$base`?${automationApi}" "Verify runtime for $($publisher.Name)"
                if ($updatedRuntime['properties']['runtimeEnvironment'] -cne $targetRuntime) {
                    throw "Automation runtime could not be verified for $($publisher.Name)."
                }
            }
            Invoke-RestMethod -Uri "$base/publish?${automationApi}" -Method Post -Headers $headers -ContentType 'application/json' -Body '{}' | Out-Null
            $expected = [IO.File]::ReadAllText($runbookPath)
            $verified = $false
            for ($attempt = 0; $attempt -lt 12; $attempt++) {
                $published = Get-UpdateRunbookContent -Id $publisher.Id -AccessToken $token
                if ($published.TrimStart([char]0xFEFF) -ceq $expected) { $verified = $true; break }
                Start-Sleep -Seconds 5
            }
            if (-not $verified) { throw "Published runbook content did not verify for $($publisher.Name)." }
            if ($targetRuntime -cne $publisher.RuntimeEnvironment) {
                $publishedRunbook = Get-UpdateArmResource "$base`?${automationApi}" "Verify published runtime for $($publisher.Name)"
                if ($publishedRunbook['properties']['runtimeEnvironment'] -cne $targetRuntime) {
                    throw "Published runbook runtime did not verify for $($publisher.Name)."
                }
            }
        }
        else {
            $candidate = $functionCandidates[$publisher.Id]
            if ($includeRuntimeUpgrades -and $publisher.RuntimeUpgradeAvailable) {
                $appUri = "$($publisher.Id)?${webApi}"
                $app = Get-UpdateArmResource $appUri "Recheck runtime for $($publisher.Name)"
                $config = $app['properties']['functionAppConfig']
                $deployment = $config['deployment']['storage']['value']
                $expectedDeployment = "https://$($publisher.Package.Account).blob.core.windows.net/$($publisher.Package.Container)"
                if ($config['runtime']['name'] -ne 'powershell' -or $config['runtime']['version'] -cne $publisher.Runtime -or
                    -not $deployment -or $deployment.TrimEnd('/') -cne $expectedDeployment) {
                    throw "Flex runtime or deployment storage changed during preparation for $($publisher.Name)."
                }
                if ($updateAzContext) {
                    Set-UpdateAzFlexRuntime -Publisher $publisher -Config $config
                }
                else {
                    Invoke-UpdateAzureCli -Arguments @('functionapp','runtime','config','set','--ids',$publisher.Id,
                        '--runtime-version','7.6','--output','none') -Operation "Upgrade Flex runtime for $($publisher.Name)"
                }
                $attempts = if ($updateAzContext) { 12 } else { 1 }
                for ($attempt = 0; $attempt -lt $attempts; $attempt++) {
                    $updatedApp = Get-UpdateArmResource $appUri "Verify runtime for $($publisher.Name)"
                    $updatedConfig = $updatedApp['properties']['functionAppConfig']
                    if ($updatedConfig['runtime']['name'] -ne 'powershell' -or $updatedConfig['deployment']['storage']['value'] -cne $deployment) {
                        throw "Flex deployment configuration changed unexpectedly for $($publisher.Name)."
                    }
                    if ($updatedConfig['runtime']['version'] -ceq '7.6') { break }
                    if ($attempt -lt ($attempts - 1)) { Start-Sleep -Seconds 5 }
                }
                if ($updatedConfig['runtime']['version'] -cne '7.6') { throw "Flex runtime could not be verified for $($publisher.Name)." }
            }
            if ($monitoringPlans[$publisher.Id]) {
                $monitorToken = Get-UpdateToken 'https://management.azure.com/'
                Enable-FlexMonitoring -Plan $monitoringPlans[$publisher.Id] -Token $monitorToken -Changes $monitoringChanges
            }
            if ($updateAzContext) {
                Publish-UpdateFlexPackage -Publisher $publisher -Path $candidate.Path
            }
            else {
                Invoke-UpdateAzureCli -Arguments @('functionapp','deployment','source','config-zip','--src',$candidate.Path,'--name',$publisher.Name,
                    '--resource-group',$ResourceGroupName,'--output','none') -Operation "Deploy $($publisher.Name)"
            }
            $verified = $false
            $registrationError = $null
            for ($attempt = 0; $attempt -lt 18; $attempt++) {
                try {
                    $registrationError = $null
                    $functions = @(Get-UpdateArmCollection "$($publisher.Id)/functions?${webApi}" "Verify registration in $($publisher.Name)")
                    if ($functions.Count -eq 1 -and ($functions[0]['name'] -split '/')[-1] -eq 'ExportAndGenerate') {
                        $binding = Get-UpdateTimerBinding $functions[0]['properties']['config']
                        if ($binding -and (-not $publisher.BindingSchedule -or $binding['schedule'] -ceq $publisher.BindingSchedule)) {
                            $verified = $true
                            break
                        }
                    }
                }
                catch { $registrationError = $_.Exception.Message }
                Start-Sleep -Seconds 5
            }
            if (-not $verified) { throw "The reporting timer did not register with its intended schedule in $($publisher.Name). $registrationError" }
            $settings = (Get-UpdateArmResource "$($publisher.Id)/config/appsettings/list?${webApi}" "Verify timer settings in $($publisher.Name)" -Post)['properties']
            foreach ($change in $monitoringChanges) {
                if ($change.SiteId -eq $publisher.Id -and $settings[$change.Key] -cne $change.Value) {
                    throw "Monitoring setting did not verify after deployment for $($publisher.Name)."
                }
            }
            if (($settings['AzureWebJobs.ExportAndGenerate.Disabled'] -in 'true', '1') -ne $publisher.TimerConfiguredDisabled) {
                throw "The configured timer disabled flag changed in $($publisher.Name)."
            }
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
    # Use the same identity that performed the backup.
    foreach ($account in $stores) {
        & $templatePublisher -StorageAccountName $account -AccessToken $secureStorageToken -Confirm:$false
        $updates.Add("$account/templates")
    }
}
catch {
    if ($monitoringChanges.Count) { Undo-FlexMonitoring -Changes $monitoringChanges -Token $monitorToken }
    throw "Update stopped. Completed operations: $($updates -join ', '). Verify the last attempted operation before retrying. Rollback files: $backup. $($_.Exception.Message)"
}
finally {
    foreach ($account in $attemptedLocks) {
        try {
            $lock = Invoke-ReportingBlobRequest -AccessToken $secureStorageToken -Store $account -Container dashboards
            if ($lock.StatusCode -eq 404) { continue }
            if ($lock.StatusCode -ne 200) { throw 'Could not read maintenance ownership.' }
            $currentOwner = ($lock.Content | ConvertFrom-Json -AsHashtable)['id']
            if ($currentOwner -cne $owner) { continue }
            $etag = $lock.Headers['ETag'] | Select-Object -First 1
            if (-not $etag) { throw 'Maintenance ownership has no ETag.' }
            $released = Invoke-ReportingBlobRequest -AccessToken $secureStorageToken -Store $account -Container dashboards `
                -Method Delete -Conditions @{ 'If-Match' = $etag }
            if ($released.StatusCode -ne 202) { throw 'Could not release maintenance ownership.' }
        }
        catch { Write-Warning "Could not confirm maintenance-lock release in '$account' for update '$owner'. Review the store before retrying." }
    }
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
