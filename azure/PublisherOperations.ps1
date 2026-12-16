#Requires -Version 7.6

# Shared publisher discovery, Azure CLI and package operations.

$automationApi = 'api-version=2024-10-23'
$scheduleApi = 'api-version=2023-11-01'
$reportingAutomationAzAccountsVersion = '5.5.5'
$reportingAutomationRuntime = 'DefenderReporting-PowerShell-76-AzAccounts-' + $reportingAutomationAzAccountsVersion.Replace('.', '-')
$webApi = 'api-version=2024-04-01'
$functionDefinitionEntry = 'ExportAndGenerate/function.json'
$timerReferencePattern = '\A%(?<setting>[a-zA-Z0-9_.]+)%\z'


$reportingMaintenanceLock = '_publication/legacy-flex-migration.lock'

function Invoke-ReportingBlobRequest {
    param([securestring]$AccessToken, [string]$Store, [string]$Container, [string]$Name = $reportingMaintenanceLock, [string]$Method = 'Get',
          [hashtable]$Conditions = @{}, [string]$Body, [string]$OutFile)
    $headers = @{ 'x-ms-version' = '2020-10-02'; 'x-ms-date' = [datetime]::UtcNow.ToString('R') }
    foreach ($key in $Conditions.Keys) { $headers[$key] = $Conditions[$key] }
    $parameters = @{
        Uri = "https://$Store.blob.core.windows.net/$Container/$Name"
        Method = $Method
        Headers = $headers
        Authentication = 'Bearer'
        Token = $AccessToken
        ConnectionTimeoutSeconds = 10
        OperationTimeoutSeconds = 10
        MaximumRedirection = 0
        SkipHttpErrorCheck = $true
    }
    if ($Method -eq 'Put') {
        $parameters['Body'] = $Body
        $parameters['ContentType'] = 'application/json'
        $headers['x-ms-blob-type'] = 'BlockBlob'
    }
    if ($OutFile) {
        $parameters['OutFile'] = $OutFile
        $parameters['PassThru'] = $true
    }
    Invoke-WebRequest @parameters
}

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
    param([System.Collections.IDictionary]$Resource, [switch]$AllowLegacyFlexPackageDiscovery)
    $id = $Resource['id']
    $name = $Resource['name']
    $version = $null
    $storage = @()
    $schedule = $null
    $bindingSchedule = $null
    $effectiveSchedule = $null
    $binding = $null
    $scheduleEnabled = $false
    $timerConfiguredDisabled = $null
    $functionState = $null
    $hostStorage = $null
    $timerTimeZone = $null
    $principalId = $null
    $runtimeName = $null
    $linkedRuntimeName = $null
    $runbookType = $null
    $runtimeUpgradeAvailable = $false
    $scheduleSettingNames = @()
    $mode = $null
    $functionCount = $null
    $blocked = $null
    $package = $null
    $discoveryPackageRevision = $null

    if ($Resource['type'] -eq 'Microsoft.Automation/automationAccounts') {
        $kind = 'Automation'
        $runbook = Get-UpdateArmCollection "$id/runbooks?${automationApi}" "List runbooks in $name" |
            Where-Object { $_['name'] -eq 'Invoke-DashboardPipeline' } | Select-Object -First 1
        if (-not $runbook) { return }
        $details = Get-UpdateArmResource "$id/runbooks/Invoke-DashboardPipeline?${automationApi}" "Read runbook in $name"
        $runbookType = $details['properties']['runbookType']
        $linkedRuntimeName = $details['properties']['runtimeEnvironment']
        $runtimeName = $linkedRuntimeName
        if (-not $runtimeName -and $runbookType -eq 'PowerShell') {
            # Classic text runbooks can omit the link and use the system 5.1 environment.
            $runtimeName = 'PowerShell-5.1'
        }
        if ($runtimeName) {
            $escaped = [uri]::EscapeDataString($runtimeName)
            $runtime = Get-UpdateArmResource "$id/runtimeEnvironments/${escaped}?${automationApi}" "Read runtime in $name"
            $version = $runtime['properties']['runtime']['version']
        }
        $language = if ($runtimeName) { $runtime['properties']['runtime']['language'] }
        if ($runbookType -notin 'PowerShell', 'PowerShell72') {
            $blocked = 'Requires a standard text PowerShell runbook.'
        }
        elseif ($version -ne '7.6' -or $language -ne 'PowerShell') {
            if ($version -in '5.1', '7.4' -and $language -eq 'PowerShell') {
                $runtimeUpgradeAvailable = $true
                $blocked = "PowerShell $version requires a runtime upgrade."
            }
            else { $blocked = 'Requires a PowerShell 7.6 Automation runtime with Az.Accounts.' }
        }
        if ($details['properties']['state'] -ne 'Published' -or $details['properties']['draft']) {
            $blocked = 'Resolve the unpublished runbook draft first.'
            $runtimeUpgradeAvailable = $false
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
            $state = if ($scheduleState['properties']['isEnabled']) {
                $scheduleEnabled = $true
                'enabled'
            }
            else { 'disabled' }
            if ($deliveryOverride) { "$scheduleName ($state, $deliveryOverride)" }
            else { "$scheduleName ($state)" }
        }
        $schedule = if ($scheduleNames) { $scheduleNames -join ', ' } else { 'No linked schedule' }
    }
    elseif ($Resource['type'] -eq 'Microsoft.Web/sites' -and $Resource['kind'] -match '\bfunctionapp\b') {
        $kind = 'Function'
        $registrationError = $null
        $functions = @()
        try { $functions = @(Get-UpdateArmCollection "$id/functions?${webApi}" "List functions in $name") }
        catch {
            if (-not $AllowLegacyFlexPackageDiscovery) { throw }
            $registrationError = $_
        }
        $functionCount = $functions.Count
        $reportingFunctions = @($functions | Where-Object { ($_['name'] -split '/')[-1] -eq 'ExportAndGenerate' })
        if ($functions.Count -and -not $reportingFunctions.Count) { return }
        if (-not $reportingFunctions.Count -and -not $AllowLegacyFlexPackageDiscovery) { return }
        if ($functions.Count -gt 1) { $blocked = 'The ZIP would replace other functions in this app.' }
        $site = Get-UpdateArmResource "${id}?${webApi}" "Read Function App $name"
        $settings = (Get-UpdateArmResource "$id/config/appsettings/list?${webApi}" "Read reporting settings in $name" -Post)['properties']
        if (-not $reportingFunctions.Count -and -not $settings['STORAGE_ACCOUNT_NAME']) { return }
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
        elseif ($sku -ne 'FC1' -or -not $config -or $version -notin '7.4', '7.6' -or $config['runtime']['name'] -ne 'powershell') {
            $blocked = 'Requires a verified Flex Consumption PowerShell 7.6 app.'
        }
        else {
            $deploymentUrl = $config['deployment']['storage']['value']
            if ($deploymentUrl -match '^https://(?<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net/(?<container>[a-z0-9-]+)/?$') {
                $package = @{ Account = $Matches.account; Container = $Matches.container }
                if ($version -eq '7.4' -and -not $blocked) {
                    $runtimeUpgradeAvailable = $true
                    $blocked = 'Flex PowerShell 7.4 requires a runtime upgrade.'
                }
            }
            else { $blocked = 'Could not identify the existing Flex deployment container for backup.' }
        }

        $timerFromPackage = $false
        $functionProperties = if ($reportingFunctions.Count) { $reportingFunctions[0]['properties'] }
        if ($functionProperties) { $binding = Get-UpdateTimerBinding $functionProperties['config'] }
        if (-not $reportingFunctions.Count) {
            if (-not $runtimeUpgradeAvailable) {
                if ($registrationError) { throw $registrationError }
                return
            }
            # A retired worker may fail to enumerate triggers although its last deployment is intact.
            $path = [IO.Path]::GetTempFileName()
            try {
                $revision = Save-UpdateFunctionPackage -Publisher @{ Name = $name; Package = $package } -Path $path -PassThru
                $zip = [IO.Compression.ZipFile]::OpenRead($path)
                try { $definition = Read-UpdateFunctionDefinition -Zip $zip -Description "Active Function package for $name" }
                finally { $zip.Dispose() }
                $binding = Get-UpdateTimerBinding $definition
                if (-not $binding) { throw "The active package for $name does not contain one reporting timer." }
                $discoveryPackageRevision = $revision.Identity
                $timerFromPackage = $true
                $functionCount = 1
            }
            finally { [IO.File]::Delete($path) }
        }
        $principalId = if ($site['identity']) { $site['identity']['principalId'] }
        $functionState = $site['properties']['state']
        $timerConfiguredDisabled = $settings['AzureWebJobs.ExportAndGenerate.Disabled'] -in 'true', '1'
        $hostStorage = $settings['AzureWebJobsStorage__accountName']
        if (-not $hostStorage -and $settings['AzureWebJobsStorage'] -match '(?:^|;)AccountName=(?<account>[a-z0-9]{3,24})(?:;|$)') {
            $hostStorage = $Matches.account
        }
        $timerTimeZone = $settings['WEBSITE_TIME_ZONE'], $settings['TZ'] | Where-Object { $_ }
        if ($settings['STORAGE_ACCOUNT_NAME']) { $storage += $settings['STORAGE_ACCOUNT_NAME'] }
        $mode = $settings['DASHBOARD_DELIVERY_MODE']
        $timer = if (($functionProperties -and $functionProperties['isDisabled'] -eq $true) -or $timerConfiguredDisabled) { 'disabled' } else { 'enabled' }
        if ($binding -and $binding['schedule'] -is [string] -and
            ((Test-UpdateTimerCronShape $binding['schedule']) -or $binding['schedule'] -cmatch $timerReferencePattern)) {
            $bindingSchedule = $binding['schedule']
        }
        $scheduleSettingNames = @($settings.Keys | Where-Object { Test-UpdateTimerCronShape $settings[$_] })
        $effectiveSchedule = if ($bindingSchedule -cmatch $timerReferencePattern) {
            if ($Matches.setting -cin $scheduleSettingNames) { $settings[$Matches.setting] }
        }
        else { $bindingSchedule }
        if ($timerFromPackage -and (-not $effectiveSchedule -or $binding['runOnStartup'])) {
            throw "The active package for $name must have a verifiable schedule without startup invocations."
        }
        $schedule = "Timer $timer, schedule unavailable from Azure, app $functionState"
        if ($bindingSchedule) { $schedule = "Timer $timer, $bindingSchedule, app $functionState" }
        if ($timerFromPackage) { $schedule += ' (verified active ZIP; host registration unavailable)' }
        $scheduleEnabled = $timer -eq 'enabled' -and $functionState -eq 'Running'
    }
    else { return }

    $storage = @($storage | Sort-Object -Unique)
    if ($storage.Count -eq 0 -or @($storage | Where-Object { $_ -cnotmatch '^[a-z0-9]{3,24}$' }).Count) {
        $blocked = 'Could not verify the reporting storage account from the existing configuration.'
        $runtimeUpgradeAvailable = $false
    }

    [pscustomobject]@{
        Name = $name
        Kind = $kind
        Id = $id
        Runtime = $version
        RuntimeEnvironment = $runtimeName
        LinkedRuntimeEnvironment = $linkedRuntimeName
        RunbookType = $runbookType
        RuntimeUpgradeAvailable = $runtimeUpgradeAvailable
        Schedule = $schedule
        BindingSchedule = $bindingSchedule
        EffectiveSchedule = $effectiveSchedule
        TimerOptions = if ($binding) { @{
            UseMonitor = $binding['useMonitor']
            RunOnStartup = $binding['runOnStartup']
        } }
        ScheduleEnabled = $scheduleEnabled
        TimerConfiguredDisabled = $timerConfiguredDisabled
        FunctionState = $functionState
        FunctionCount = $functionCount
        HostStorage = $hostStorage
        TimerTimeZone = $timerTimeZone
        PrincipalId = $principalId
        ScheduleSettingNames = $scheduleSettingNames
        DeliveryMode = $mode
        Storage = $storage
        Package = $package
        DiscoveryPackageRevision = $discoveryPackageRevision
        Blocked = $blocked
    }
}

function Initialize-ReportingAutomationRuntime {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called after the updater confirms the runtime upgrade and acquires maintenance ownership.')]
    param([string]$AccountId, [hashtable]$Headers)

    $account = Get-UpdateArmResource "${AccountId}?${automationApi}" 'Read Automation account location'
    $location = $account['location']
    if ([string]::IsNullOrWhiteSpace($location)) { throw 'Azure did not return the Automation account location.' }
    $runtimeUri = "https://management.azure.com$AccountId/runtimeEnvironments/$reportingAutomationRuntime"
    $version = $reportingAutomationAzAccountsVersion
    $request = @{ Headers = $Headers; MaximumRedirection = 0; ConnectionTimeoutSeconds = 10; OperationTimeoutSeconds = 30 }
    $runtime = Invoke-WebRequest -Uri "${runtimeUri}?${automationApi}" @request -SkipHttpErrorCheck
    if ($runtime.StatusCode -eq 404) {
        $body = @{ location = $location; properties = @{
            runtime = @{ language = 'PowerShell'; version = '7.6' }; defaultPackages = @{}
        } } | ConvertTo-Json -Depth 5
        Invoke-RestMethod -Uri "${runtimeUri}?${automationApi}" -Method Put @request `
            -ContentType 'application/json' -Body $body | Out-Null
        $runtime = Invoke-WebRequest -Uri "${runtimeUri}?${automationApi}" @request -SkipHttpErrorCheck
    }
    if ($runtime.StatusCode -ne 200) { throw "Could not read dedicated Automation runtime (HTTP $($runtime.StatusCode))." }
    $definition = ($runtime.Content | ConvertFrom-Json -AsHashtable)['properties']['runtime']
    if ($definition['language'] -ne 'PowerShell' -or $definition['version'] -ne '7.6') {
        throw "Existing Automation environment '$reportingAutomationRuntime' has an incompatible runtime."
    }

    $packageUri = "$runtimeUri/packages/Az.Accounts?${automationApi}"
    $package = Invoke-WebRequest -Uri $packageUri @request -SkipHttpErrorCheck
    if ($package.StatusCode -eq 404) {
        $body = @{ location = $location; properties = @{
            contentLink = @{ uri = "https://www.powershellgallery.com/api/v2/package/Az.Accounts/$version" }
        } } | ConvertTo-Json -Depth 5
        Invoke-RestMethod -Uri $packageUri -Method Put @request -ContentType 'application/json' -Body $body | Out-Null
    }
    elseif ($package.StatusCode -ne 200) {
        throw "Could not read Az.Accounts package (HTTP $($package.StatusCode))."
    }
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $package = Invoke-WebRequest -Uri $packageUri @request -SkipHttpErrorCheck
        if ($package.StatusCode -eq 200) {
            $properties = ($package.Content | ConvertFrom-Json -AsHashtable)['properties']
            $state = $properties['provisioningState']
            if ($state -in 'Failed', 'Canceled') { throw "Az.Accounts package import ended in state '$state'." }
            if ($state -in 'Succeeded', 'Created') {
                if ($properties['version'] -cne $version) { throw "Dedicated runtime must have Az.Accounts $version." }
                return $reportingAutomationRuntime
            }
        }
        elseif ($package.StatusCode -ne 404) { throw "Could not verify Az.Accounts package (HTTP $($package.StatusCode))." }
        Start-Sleep -Seconds 5
    }
    throw 'Az.Accounts package import did not complete before the updater deadline.'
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

function Get-UpdateFunctionRevision {
    param($Publisher)
    $account = $Publisher.Package.Account
    $container = $Publisher.Package.Container
    $entries = @(Invoke-UpdateAzureCli -Arguments @('storage','blob','list','--auth-mode','login','--account-name',$account,
        '--container-name',$container,'--num-results=*','--output','json') -Operation "List deployment blobs for $($Publisher.Name)")
    $pointers = @($entries | Where-Object { $_['name'] -cmatch '^kudu-state(?:-[0-9a-f]{64})?\.json$' })
    if ($pointers.Count -gt 1) { throw "Multiple deployment state blobs found for $($Publisher.Name). Use a dedicated deployment container." }

    $name = 'released-package.zip'
    $stateETag = $null
    if ($pointers.Count -eq 1) {
        $stateETag = $pointers[0]['properties']['etag']
        if (-not $stateETag) { throw "Deployment state lacks a revision for $($Publisher.Name)." }
        $path = [IO.Path]::GetTempFileName()
        try {
            Save-UpdateBlob -Account $account -Container $container -Name $pointers[0]['name'] -Path $path -ETag $stateETag
            $deployment = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
        }
        finally { [IO.File]::Delete($path) }

        $id = [string]$deployment['ActiveDeploymentId']
        if ($id -cnotmatch '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $deployment['LatestDeploymentId'] -cne $id) {
            throw "Deployment state does not identify a completed current deployment for $($Publisher.Name)."
        }
        $current = $deployment['Deployments'][$id]
        if (-not $current -or $current['Id'] -cne $id -or $current['Complete'] -ne $true -or $current['Status'] -ne 4 -or
            $current['FDMFallbackPendingReconciliation'] -eq $true) {
            throw "Deployment state is incomplete for $($Publisher.Name)."
        }
        # Read the filename inside the ARM-discovered container. Never follow a path or URL from Kudu.
        $name = if ($current['EffectivePackageName']) { $current['EffectivePackageName'] } else { $current['UploadedPackageName'] }
        if ($name -cnotmatch '^(?:released-package|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.zip$') {
            throw "Deployment state contains an unsupported package name for $($Publisher.Name)."
        }
    }
    elseif (@($entries | Where-Object { $_['name'] -ilike '*.zip' -and $_['name'] -cne $name }).Count) {
        throw "The active package could not be determined for $($Publisher.Name)."
    }
    $blob = @($entries | Where-Object { $_['name'] -ceq $name })
    if ($blob.Count -ne 1 -or -not $blob[0]['properties']['etag']) {
        throw "The active package or its ETag is unavailable for $($Publisher.Name)."
    }
    $etag = $blob[0]['properties']['etag']
    [pscustomobject]@{ Name = $name; ETag = $etag; Identity = "$account/$container/$name|${etag}|$stateETag" }
}

function Save-UpdateFunctionPackage {
    param($Publisher, [string]$Path, [switch]$PassThru)
    $pinned = Get-UpdateFunctionRevision $Publisher
    Save-UpdateBlob -Account $Publisher.Package.Account -Container $Publisher.Package.Container -Name $pinned.Name -Path $Path -ETag $pinned.ETag
    if ((Get-UpdateFunctionRevision $Publisher).Identity -cne $pinned.Identity) {
        throw "The active package changed during download for $($Publisher.Name)."
    }
    if ($PassThru) { $pinned }
}

function Read-UpdateFunctionDefinition {
    param([IO.Compression.ZipArchive]$Zip, [string]$Description)
    $entries = @($Zip.Entries | Where-Object FullName -EQ $functionDefinitionEntry)
    if ($entries.Count -ne 1 -or $entries[0].FullName -cne $functionDefinitionEntry) {
        throw "$Description must contain one $functionDefinitionEntry."
    }
    $otherDefinitions = @($Zip.Entries | Where-Object { $_.FullName -match '^[^/\\]+[/\\]function\.json$' -and $_.FullName -cne $functionDefinitionEntry })
    if ($otherDefinitions.Count) { throw "$Description contains other functions and cannot be replaced by this updater." }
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
    Copy-ReportingFunctionPackage -ReleasePath $ReleasePath -Destination $Destination -TimerOptions $activeOptions -Confirm:$false
}

function Copy-ReportingFunctionPackage {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ReleasePath, [string]$Destination, [hashtable]$TimerOptions)
    if (-not $PSCmdlet.ShouldProcess($Destination, 'Build Function ZIP')) { return }
    Copy-Item -LiteralPath $ReleasePath -Destination $Destination
    $candidate = [IO.Compression.ZipFile]::Open($Destination, [IO.Compression.ZipArchiveMode]::Update)
    try {
        $definition = Read-UpdateFunctionDefinition -Zip $candidate -Description 'Release Function package'
        $binding = Get-UpdateTimerBinding $definition
        if (-not $binding) { throw 'Release Function package must contain one timer trigger.' }
        $optionNames = 'schedule', 'useMonitor', 'runOnStartup'
        foreach ($key in @($binding.Keys | Where-Object { $_ -in $optionNames })) {
            $binding.Remove($key)
        }
        foreach ($key in $optionNames) {
            if ($TimerOptions.Contains($key)) { $binding[$key] = $TimerOptions[$key] }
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
