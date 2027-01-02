#Requires -Version 7.6
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$updater = Join-Path $PSScriptRoot '../Update-AzureResources.ps1'
$fixtureSubscription = '19fc8f94-ab46-4529-aac2-27f01539e1bc'
$base = "/subscriptions/$fixtureSubscription/resourceGroups/reporting/providers"
$monitorProviders = $base
$fixtureAutomation = "$base/Microsoft.Automation/automationAccounts/report-auto"
$fixtureSite = "$base/Microsoft.Web/sites/report-app"
$fixtureSecondSite = "$base/Microsoft.Web/sites/report-app-second"
$fixtureLegacy = "$base/Microsoft.Web/sites/report-legacy"
$fixturePlan = "$base/Microsoft.Web/serverfarms/report-plan"
$fixtureLegacyPlan = "$base/Microsoft.Web/serverfarms/legacy-plan"
$fixtureTenant = '7db9cb29-276c-4e53-bb95-43c08bfc0e19'
$fixtureAutomationPrincipal = 'd758b99b-72c7-473e-a305-0dd08b137a42'
$fixtureFunctionPrincipal = '38be2940-e4ca-4de1-a195-3c66f446ee4d'
$fixtureUserPrincipal = 'a7ab8346-451b-443b-96a6-1f1eceddd3fc'
$fixtureUserClient = '255a211e-aeea-4dbf-9828-b3ac9ded35af'
$fixtureLinkid = '47c9b380-3e66-4ef8-8134-3eef8045c253'
$backup = Join-Path ([IO.Path]::GetTempPath()) ('update-mock-' + [guid]::NewGuid().ToString('N'))
$mock = @{
    IncludeLegacy = $false
    GraphReads = 0
    DenyGraph = $false
    MonitorReads = 0
    MonitorWrites = 0
    LoseSettingReply = $false
    Connection = 'InstrumentationKey=synthetic'
    SiteSettings = @{ STORAGE_ACCOUNT_NAME = 'reportstore'; REPORT_TIMER = '0 45 12 * * *'; CUSTOM = '2026-02-20T00:00:00Z' }
    PrivateSetting = 'test-secret-must-not-be-printed'
    MutationCount = 0
    DenyBackup = $false
    DeployedZips = @{}
    DownloadedPackages = @{}
    OldZips = @{}
    FirstSchedule = '0 35 8 * * Mon-Fri'
    SecondSchedule = '%REPORT_TIMER%'
    ResolvedSecondSchedule = '0 45 12 * * *'
    RunbookPublished = $false
    TemplatesDownloaded = $false
    TemplatesPublished = 0
    MaintenanceOwner = $null
    TemplateDrift = $false
    LockReleases = 0
    RuntimeVersion = '7.6'
    RunbookType = 'PowerShell'
    FlexRuntimeVersion = '7.6'
    FlexRegistrationUnavailable = $false
    FlexRegistrationRetries = 0
    DuplicateDeploymentContainer = $false
    Environment = 'pwsh-release'
    TargetRuntime = 'DefenderReporting-PowerShell-76-AzAccounts-5-5-5'
    RuntimeProvisioned = $false
    PackageProvisioned = $false
    PackageFailed = $false
    LegacyKuduTransition = $false
    LegacyDeploymentId = '11111111-1111-4111-8111-111111111111'
    DeployedDeploymentId = '22222222-2222-4222-8222-222222222222'
    ReportAppStateBlob = ('kudu-state-' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('report-app.azurewebsites.net'))).ToLowerInvariant() + '.json')
}

function az {
    $arguments = $args
    $global:LASTEXITCODE = 0
    if ($arguments[$arguments.IndexOf('--subscription') + 1] -ne $fixtureSubscription) { throw 'Wrong subscription.' }
    if ($arguments[0] -eq 'resource') {
        $data = @(
            @{ id = $fixtureAutomation; name = 'report-auto'; type = 'Microsoft.Automation/automationAccounts' }
            @{ id = $fixtureSecondSite; name = 'report-app-second'; type = 'Microsoft.Web/sites'; kind = 'functionapp,linux' }
            @{ id = $fixtureSite; name = 'report-app'; type = 'Microsoft.Web/sites'; kind = 'functionapp,linux' }
            @{ id = "$base/Microsoft.Storage/storageAccounts/reportstore"; name = 'reportstore'; type = 'Microsoft.Storage/storageAccounts' }
        )
        if ($mock.IncludeLegacy) { $data += @{ id = $fixtureLegacy; name = 'report-legacy'; type = 'Microsoft.Web/sites'; kind = 'functionapp' } }
    }
    elseif ($arguments[0..1] -join ' ' -eq 'account show') { return $fixtureTenant }
    elseif ($arguments[0..2] -join ' ' -eq 'account get-access-token --resource') {
        return 'mock-token'
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob list' -and $mock.DenyBackup) {
        $global:LASTEXITCODE = 1
        return $mock.PrivateSetting
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob show') {
        $data = @{ properties = @{ etag = '"fixture-package"' } }
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob list') {
        if ('--num-results=*' -notin $arguments) { throw 'Azure CLI wildcard escaped the option argument.' }
        $container = $arguments[$arguments.IndexOf('--container-name') + 1]
        if ($container -eq 'templates') {
            $templateTag = if ($mock.TemplateDrift -and $mock.MaintenanceOwner) { '"fixture-template-edited"' } else { '"fixture-template"' }
            $data = @(@{ name = 'dashboard.html'; properties = @{ etag = $templateTag; contentSettings = @{ contentType = 'text/html' } }; metadata = @{} })
        }
        elseif ($container -in 'exports','dashboards') {
            $data = @(@{ name = "$container/example"; properties = @{ etag = '"data"'; contentSettings = @{ contentEncoding = 'gzip' } }; metadata = @{ fixture = $container } })
        }
        elseif ($container -eq 'app-package' -and $mock.LegacyKuduTransition) {
            $data = @(
                @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy-state"'; lastModified = '2026-07-15T06:00:00+00:00' } }
                @{ name = "$($mock.LegacyDeploymentId).zip"; properties = @{ etag = '"legacy-package"' } }
            )
            if ($mock.DeployedZips['app-package']) {
                $data += @(
                    @{ name = $mock.ReportAppStateBlob; properties = @{ etag = '"host-state"'; lastModified = '2026-12-21T06:00:00+00:00' } }
                    @{ name = "$($mock.DeployedDeploymentId).zip"; properties = @{ etag = '"deployed-package"' } }
                )
            }
        }
        else { $data = @(@{ name = 'released-package.zip'; properties = @{ etag = '"fixture-package"' } }) }
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob download') {
        $target = $arguments[$arguments.IndexOf('--file') + 1]
        $blobName = $arguments[$arguments.IndexOf('--name') + 1]
        $container = $arguments[$arguments.IndexOf('--container-name') + 1]
        if ($blobName -eq 'kudu-state.json') {
            $stateDoc = @{
                ActiveDeploymentId = $mock.LegacyDeploymentId
                LatestDeploymentId = $mock.LegacyDeploymentId
                Deployments = @{
                    $mock.LegacyDeploymentId = @{
                        Id = $mock.LegacyDeploymentId; Complete = $true; Status = 4
                        UploadedPackageName = "$($mock.LegacyDeploymentId).zip"
                    }
                }
            }
            [IO.File]::WriteAllText($target, ($stateDoc | ConvertTo-Json -Depth 8))
        }
        elseif ($blobName -eq $mock.ReportAppStateBlob) {
            $stateDoc = @{
                ActiveDeploymentId = $mock.DeployedDeploymentId
                LatestDeploymentId = $mock.DeployedDeploymentId
                Deployments = @{
                    $mock.DeployedDeploymentId = @{
                        Id = $mock.DeployedDeploymentId; Complete = $true; Status = 4
                        UploadedPackageName = "$($mock.DeployedDeploymentId).zip"
                    }
                }
            }
            [IO.File]::WriteAllText($target, ($stateDoc | ConvertTo-Json -Depth 8))
        }
        elseif ($blobName -in 'released-package.zip', "$($mock.LegacyDeploymentId).zip", "$($mock.DeployedDeploymentId).zip") {
            $previousZip = if ($blobName -eq "$($mock.LegacyDeploymentId).zip") {
                $mock.OldZips[$container]
            }
            elseif ($mock.DeployedZips[$container]) {
                $mock.DeployedZips[$container]
            }
            else {
                $mock.OldZips[$container]
            }
            Copy-Item -LiteralPath $previousZip -Destination $target -WhatIf:$false
            if ($mock.DeployedZips[$container] -and $blobName -ne "$($mock.LegacyDeploymentId).zip") {
                $archive = [IO.Compression.ZipFile]::Open($target, [IO.Compression.ZipArchiveMode]::Update)
                try { $archive.GetEntry('ExportAndGenerate/function.json').LastWriteTime = [datetime]'2000-01-01' }
                finally { $archive.Dispose() }
            }
            $mock.DownloadedPackages[$container] = $true
        }
        else {
            Set-Content -LiteralPath $target -Value '<html>Old dashboard</html>'
            $mock.TemplatesDownloaded = $true
        }
        return
    }
    elseif ($arguments[0..3] -join ' ' -eq 'functionapp runtime config set') {
        if ($mock.DownloadedPackages.Count -ne 2 -or -not $mock.TemplatesDownloaded -or -not $mock.MaintenanceOwner -or
            $arguments[$arguments.IndexOf('--ids') + 1] -ne $fixtureSite -or $arguments[$arguments.IndexOf('--runtime-version') + 1] -ne '7.6') {
            throw 'Flex runtime changed before backups or for the wrong target.'
        }
        $mock.FlexRuntimeVersion = '7.6'
        $mock.MutationCount++
        return
    }
    elseif ($arguments[0..2] -join ' ' -eq 'functionapp deployment source') {
        if ($mock.DownloadedPackages.Count -ne 2 -or -not $mock.TemplatesDownloaded -or -not $mock.RunbookPublished) {
            throw 'Function deployment started out of order.'
        }
        $app = $arguments[$arguments.IndexOf('--name') + 1]
        $container = if ($app -eq 'report-app-second') { 'second-app-package' } else { 'app-package' }
        $mock.DeployedZips[$container] = $arguments[$arguments.IndexOf('--src') + 1]
        $mock.MutationCount++
        return
    }
    elseif ($arguments[0] -eq 'rest') {
        $url = [uri]$arguments[$arguments.IndexOf('--url') + 1]
        $data = switch -Exact ($url.AbsolutePath) {
            $fixtureAutomation { @{ location = 'centralus'; identity = @{ principalId = $fixtureAutomationPrincipal } } }
            "$fixtureAutomation/runbooks" { @{ value = @(@{ name = 'Invoke-DashboardPipeline' }) } }
            "$fixtureAutomation/runbooks/Invoke-DashboardPipeline" { @{ properties = @{ state = 'Published'; runbookType = $mock.RunbookType; runtimeEnvironment = $mock.Environment } } }
            "$fixtureAutomation/runtimeEnvironments/pwsh-release" { @{ properties = @{ runtime = @{ language = 'PowerShell'; version = $mock.RuntimeVersion } } } }
            "$fixtureAutomation/runtimeEnvironments/PowerShell-5.1" { @{ properties = @{ runtime = @{ language = 'PowerShell'; version = '5.1' } } } }
            "$fixtureAutomation/variables" { @{ value = @(@{ name = 'StorageAccountName'; properties = @{ isEncrypted = $false; value = '"reportstore"' } }) } }
            "$fixtureAutomation/jobSchedules" { @{ value = @(@{ properties = @{ runbook = @{ name = 'Invoke-DashboardPipeline' }; schedule = @{ name = 'daily' }; jobScheduleId = $fixtureLinkid } }) } }
            "$fixtureAutomation/jobSchedules/$fixtureLinkid" { @{ properties = @{ parameters = @{ StorageAccountName = 'reportstore' } } } }
            "$fixtureAutomation/schedules/daily" { @{ properties = @{ isEnabled = $true } } }
            "$fixtureSite/functions" {
                if ($mock.FlexRegistrationUnavailable -and $mock.FlexRuntimeVersion -eq '7.4') {
                    $global:LASTEXITCODE = 1
                    return 'Synthetic retired host runtime error'
                }
                if ($mock.DeployedZips['app-package'] -and $mock.FlexRegistrationRetries -lt 1) {
                    $mock.FlexRegistrationRetries++
                    $global:LASTEXITCODE = 1
                    return 'Synthetic host restart'
                }
                @{ value = @(@{ name = 'report-app/ExportAndGenerate'; properties = @{
                config = @{ bindings = @(@{ type = 'timerTrigger'; schedule = $mock.FirstSchedule }) }
            } }) } }
            "$fixtureSecondSite/functions" { @{ value = @(@{ name = 'report-app-second/ExportAndGenerate'; properties = @{
                config = @{ bindings = @(@{ type = 'timerTrigger'; schedule = $mock.SecondSchedule }) }
            } }) } }
            "$fixtureLegacy/functions" { @{ value = @(@{ name = 'report-legacy/ExportAndGenerate' }) } }
            $fixtureSite { @{ kind = 'functionapp,linux'; identity = @{ principalId = $fixtureFunctionPrincipal
                userAssignedIdentities = @{ fixture = @{ clientId = $fixtureUserClient; principalId = $fixtureUserPrincipal } }
            }; properties = @{ state = 'Running'; defaultHostName = 'report-app.azurewebsites.net'; serverFarmId = $fixturePlan; hostNameSslStates = @(@{ hostType = 'Repository'; name = 'report-app.scm.azurewebsites.net' }); functionAppConfig = @{
                runtime = @{ name = 'powershell'; version = $mock.FlexRuntimeVersion }
                deployment = @{ storage = @{ value = 'https://reportstore.blob.core.windows.net/app-package' } }
            } } } }
            $fixtureSecondSite { @{ location = 'centralus'; kind = 'functionapp,linux'; properties = @{ state = 'Running'; defaultHostName = 'report-app-second.azurewebsites.net'; serverFarmId = $fixturePlan; functionAppConfig = @{
                runtime = @{ name = 'powershell'; version = '7.6' }
                deployment = @{ storage = @{ value = if ($mock.DuplicateDeploymentContainer) { 'https://reportstore.blob.core.windows.net/app-package' } else { 'https://reportstore.blob.core.windows.net/second-app-package' } } }
            } } } }
            $fixtureLegacy { @{ kind = 'functionapp'; properties = @{ state = 'Running'; serverFarmId = $fixtureLegacyPlan } } }
            "$fixtureSite/config/appsettings/list" { @{ properties = @{ STORAGE_ACCOUNT_NAME = 'reportstore'; DASHBOARD_DELIVERY_MODE = 'Dual'; AZURE_CLIENT_ID = $fixtureUserClient; 'AzureWebJobs.ExportAndGenerate.Disabled' = 'true'; APPINSIGHTS_INSTRUMENTATIONKEY = $mock.PrivateSetting; ClientSecret = $mock.PrivateSetting } } }
            "$fixtureSecondSite/config/appsettings/list" { @{ properties = $mock.SiteSettings } }
            "$fixtureLegacy/config/appsettings/list" { @{ properties = @{ STORAGE_ACCOUNT_NAME = 'legacyreportstore' } } }
            $fixturePlan { @{ sku = @{ name = 'FC1' } } }
            $fixtureLegacyPlan { @{ sku = @{ name = 'Y1'; tier = 'Dynamic' } } }
            default { throw "Unexpected Azure operation $($url.AbsolutePath)." }
        }
    }
    else {
        $mock.MutationCount++
        throw 'Unexpected write to Azure.'
    }
    ConvertTo-Json -InputObject $data -Depth 12 -Compress
}

function Invoke-MockWebRequest {
    param($Uri, $Headers, $MaximumRedirection, $Method, $Authentication, $Token, $ConnectionTimeoutSeconds,
        $OperationTimeoutSeconds, [switch]$SkipHttpErrorCheck, $Body, $ContentType)
    if ($Uri -like "https://management.azure.com$monitorProviders/Microsoft.*/*/report-app-second-*") {
        if ($Method -ne 'GET' -or $Authentication -ne 'Bearer') { throw 'Unexpected monitoring change.' }
        $mock.MonitorReads++
        $id = ([uri]$Uri).AbsolutePath
        $properties = @{ provisioningState = 'Succeeded' }
        if ($id.EndsWith('-ai')) {
            $properties.WorkspaceResourceId = "$monitorProviders/Microsoft.OperationalInsights/workspaces/report-app-second-la"
            $properties.ConnectionString = $mock.Connection
        }
        return @{ StatusCode = 200; Content = @{ id = $id; properties = $properties } | ConvertTo-Json }
    }
    if ($Uri -like "https://management.azure.com$fixtureSecondSite/config/appsettings*") {
        if ($Method -eq 'POST') {
            return @{ StatusCode = 200; Content = @{ properties = $mock.SiteSettings } | ConvertTo-Json }
        }
        if ($Method -ne 'PUT' -or -not $mock.MaintenanceOwner -or -not $mock.TemplatesDownloaded) { throw 'Unsafe settings write.' }
        $mock.MonitorWrites++
        $mock.SiteSettings = ($Body | ConvertFrom-Json -AsHashtable -DateKind String).properties
        if ($mock.LoseSettingReply) {
            $mock.LoseSettingReply = $false
            throw $mock.Connection
        }
        return @{ StatusCode = 200 }
    }
    if ($Uri -eq 'https://reportstore.blob.core.windows.net/dashboards/_publication/legacy-flex-migration.lock') {
        if ($Authentication -ne 'Bearer' -or -not $Token -or $MaximumRedirection -ne 0 -or
            $ConnectionTimeoutSeconds -ne 10 -or $OperationTimeoutSeconds -ne 10 -or -not $SkipHttpErrorCheck) {
            throw 'Unsafe maintenance lock call.'
        }
        switch ($Method) {
            Put {
                if ($Headers['If-None-Match'] -ne '*' -or $ContentType -ne 'application/json') { throw 'Unconditional maintenance lock.' }
                if ($mock.MaintenanceOwner) { return @{ StatusCode = 412 } }
                $mock.MaintenanceOwner = $Body | ConvertFrom-Json -AsHashtable
                return @{ StatusCode = 201 }
            }
            Get {
                if (-not $mock.MaintenanceOwner) { return @{ StatusCode = 404 } }
                return @{ StatusCode = 200; Headers = @{ ETag = '"maintenance"' }; Content = $mock.MaintenanceOwner | ConvertTo-Json -Compress }
            }
            Delete {
                if ($Headers['If-Match'] -ne '"maintenance"') { throw 'Unconditional maintenance release.' }
                $mock.MaintenanceOwner = $null
                $mock.LockReleases++
                return @{ StatusCode = 202 }
            }
        }
    }
    $runtime = "https://management.azure.com$fixtureAutomation/runtimeEnvironments/$($mock.TargetRuntime)"
    if ($Uri -like "$runtime/packages/Az.Accounts?*") {
        if (-not $mock.PackageProvisioned) { return @{ StatusCode = 404 } }
        $state = if ($mock.PackageFailed) { 'Failed' } else { 'Succeeded' }
        return @{ StatusCode = 200; Content = @{ properties = @{ version = '5.5.5'; provisioningState = $state } } | ConvertTo-Json }
    }
    if ($Uri -like "$runtime`?*") {
        if (-not $mock.RuntimeProvisioned) { return @{ StatusCode = 404 } }
        return @{ StatusCode = 200; Content = @{ properties = @{ runtime = @{ language = 'PowerShell'; version = '7.6' } } } | ConvertTo-Json -Depth 4 }
    }
    if ($Uri -notlike 'https://management.azure.com/*/runbooks/Invoke-DashboardPipeline/content?*' -or -not $Headers.Authorization -or $MaximumRedirection -ne 0) { throw 'Wrong read operation.' }
    $content = if ($mock['RunbookPublished']) { '# Synthetic runbook' + [Environment]::NewLine } else { 'verified previous runbook content' }
    @{ Content = $content }
}

function Invoke-MockRestMethod {
    param($Uri, $Method, $Headers, $ContentType, $Body, $InFile)
    if ($Uri -like 'https://graph.microsoft.com/v1.0/*') {
        if ($Method -ne 'GET') { $mock.MutationCount++; throw 'Unexpected Graph write.' }
        $mock.GraphReads++
        if ($mock.DenyGraph) { throw $mock.PrivateSetting }
        $graphId = '11111111-1111-1111-1111-111111111111'
        $roleId = '22222222-2222-2222-2222-222222222222'
        if ($Uri -like '*servicePrincipals(appId=*') {
            return [pscustomobject]@{ id = $graphId; appRoles = @([pscustomobject]@{
                id = $roleId; value = 'ThreatHunting.Read.All'; isEnabled = $true; allowedMemberTypes = @('Application')
            }) }
        }
        if ($Uri -like "*/$fixtureAutomationPrincipal/appRoleAssignments") {
            return [pscustomobject]@{ value = @(); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/next' }
        }
        if ($Uri -like '*/next') {
            return [pscustomobject]@{ value = @(@{ principalId = $fixtureAutomationPrincipal; resourceId = $graphId; appRoleId = $roleId }) }
        }
        if ($Uri -like "*/$fixtureUserPrincipal/appRoleAssignments") {
            return [pscustomobject]@{ value = @(@{ principalId = $fixtureUserPrincipal; resourceId = $fixtureUserPrincipal; appRoleId = $roleId }) }
        }
        throw 'Unexpected directory request.'
    }
    if ($mock.DownloadedPackages.Count -ne 2 -or -not $mock.TemplatesDownloaded) { throw 'Runbook write preceded backups.' }
    if (-not $Headers.Authorization) { throw 'Unauthenticated mock write.' }
    $runtime = "https://management.azure.com$fixtureAutomation/runtimeEnvironments/$($mock.TargetRuntime)"
    if ($Uri.StartsWith("$runtime/packages/Az.Accounts?") -and $Method -eq 'Put') {
        if (-not $mock.RuntimeProvisioned -or ($Body | ConvertFrom-Json).properties.contentLink.uri -notlike '*/Az.Accounts/5.5.5') { throw 'Az.Accounts import was not pinned.' }
        $mock.PackageProvisioned = $true
    }
    elseif ($Uri.StartsWith("$runtime`?") -and $Method -eq 'Put') {
        if (($Body | ConvertFrom-Json).properties.runtime.version -cne '7.6') { throw 'Wrong Automation runtime was prepared.' }
        $mock.RuntimeProvisioned = $true
    }
    elseif ($Uri -like '*/runbooks/Invoke-DashboardPipeline?*' -and $Method -eq 'Patch') {
        if (-not $mock.RunbookUploaded -or -not $mock.PackageProvisioned -or ($Body | ConvertFrom-Json).properties.runtimeEnvironment -cne $mock.TargetRuntime) {
            throw 'Runbook was switched before the runtime and draft were ready.'
        }
        $mock.Environment = $mock.TargetRuntime
    }
    elseif ($Uri -like '*/draft/content?*'  -and $Method -eq 'Put' -and $ContentType -eq 'text/powershell' -and $InFile) {
        $mock.RunbookUploaded = $true
    }
    elseif ($Uri -like '*/publish?*' -and $Method -eq 'Post' -and $ContentType -eq 'application/json' -and $Body -eq '{}' -and $mock['RunbookUploaded']) {
        $mock.RunbookPublished = $true
    }
    else { throw 'Unexpected runbook write.' }
    $mock.MutationCount++
}

function Save-MockActiveZip {
    param([string]$FunctionJson, [string]$FileName)
    $path = Join-Path $backup $FileName
    $zip = [IO.Compression.ZipFile]::Open($path, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $writer = [IO.StreamWriter]::new($zip.CreateEntry('ExportAndGenerate/run.ps1').Open())
        try { $writer.Write('# Previous synthetic code') }
        finally { $writer.Dispose() }
        if ($FunctionJson) {
            $writer = [IO.StreamWriter]::new($zip.CreateEntry('ExportAndGenerate/function.json').Open())
            try { $writer.Write($FunctionJson) }
            finally { $writer.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    $path
}

Set-Alias -Name Invoke-WebRequest -Value Invoke-MockWebRequest -Scope Script
Set-Alias -Name Invoke-RestMethod -Value Invoke-MockRestMethod -Scope Script

try {
    $fixturePlanText = (& $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf *>&1) -join "`n"
    foreach ($expected in 'report-auto', 'report-app', 'daily (enabled)', 'Timer disabled', $mock.FirstSchedule, $mock.SecondSchedule, 'reportstore', $fixtureTenant, $fixtureAutomationPrincipal, $fixtureUserPrincipal, 'Invoke-MgGraphRequest -Method POST') {
        if (-not $fixturePlanText.Contains($expected)) { throw "Plan is missing $expected. $fixturePlanText" }
    }
    foreach ($expected in 'report-auto Graph ThreatHunting.Read.All: Verified', 'report-app Graph ThreatHunting.Read.All: Missing',
        'report-app-second Graph ThreatHunting.Read.All: Unverifiable', 'Reuse Log Analytics', 'Reuse Application Insights', 'Preserve existing settings') {
        if (-not $fixturePlanText.Contains($expected)) { throw "Plan missing $expected." }
    }
    if ($mock.GraphReads -ne 4 -or $mock.MonitorReads -ne 2 -or $mock.MonitorWrites -or $fixturePlanText.Contains($mock.Connection)) { throw 'Unsafe preview.' }
    $mock.DenyGraph = $true
    $skipped = (& $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -SkipFunctionMonitoring -BackupDirectory $backup -WhatIf *>&1) -join "`n"
    if ($mock.MonitorReads -ne 2 -or $mock.MonitorWrites -or $skipped.Contains($mock.PrivateSetting) -or
        [regex]::Matches($skipped, 'Entra directory reader with Microsoft Graph Application\.Read\.All').Count -ne 1 -or
        -not $skipped.Contains('report-auto Graph ThreatHunting.Read.All: Unverifiable') -or
        -not $skipped.Contains('report-app Graph ThreatHunting.Read.All: Unverifiable')) { throw 'Graph denial or monitoring opt-out failed.' }
    if ($skipped.Contains('Connect-MgGraph')) { throw 'An unverifiable preview offered grants.' }
    $mock.DenyGraph = $false
    if ($fixturePlanText.Contains($fixtureFunctionPrincipal) -or $fixturePlanText.Contains($mock.PrivateSetting) -or $fixturePlanText.Contains($mock.ResolvedSecondSchedule) -or (Test-Path -LiteralPath $backup)) { throw 'WhatIf wrote files or logged secret settings.' }

    & {
        function Get-MockGraphModule {
            param([switch]$ListAvailable, $Name)
            if (-not $ListAvailable -or $Name -ne 'Microsoft.Graph.Authentication') { throw 'Incorrect Graph module discovery.' }
            @{ Name = $Name }
        }
        Set-Alias Get-Module Get-MockGraphModule -Scope Local
        function Connect-MgGraph {
            param($TenantId, $Scopes, $ContextScope)
            if ($TenantId -ne $fixtureTenant -or $ContextScope -ne 'Process' -or
                'AppRoleAssignment.ReadWrite.All' -notin $Scopes) { throw 'Incorrect Graph connection instructions.' }
        }
        $granted = [Collections.Generic.List[string]]::new()
        function Invoke-MgGraphRequest {
            param($Method, $Uri, $ContentType, $Body)
            if ($Uri -like '*servicePrincipals(appId=*') {
                if ($Method -ne 'GET' -or $Uri -notlike '*$select=id,appRoles') { throw 'Incorrect Graph role lookup.' }
                return @{ id = 'graph'; appRoles = @(@{
                    id = 'role'; value = 'ThreatHunting.Read.All'; isEnabled = $true; allowedMemberTypes = @('Application')
                }) }
            }
            if ($Method -eq 'POST' -and $Uri -like '*/servicePrincipals/graph/appRoleAssignedTo') {
                $assignment = ConvertFrom-Json -InputObject $Body -AsHashtable
                if ($ContentType -ne 'application/json' -or $assignment['appRoleId'] -ne 'role' -or $assignment['resourceId'] -ne 'graph') {
                    throw 'Invalid Graph role assignment.'
                }
                $granted.Add($assignment['principalId'])
                return
            }
            if ($Uri -like "*/$fixtureAutomationPrincipal/appRoleAssignments") {
                return @{ value = @(); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/next' }
            }
            if ($Uri -like '*/next') { return @{ value = @(@{ resourceId = 'graph'; appRoleId = 'role' }) } }
            if ($Uri -like "*/$fixtureUserPrincipal/appRoleAssignments") { return @{ value = @() } }
            throw 'Unexpected Graph call.'
        }
        $graphCode = ($fixturePlanText -split '----- Copy from here -----', 2)[1] -split '----- End of block -----', 2
        if ($graphCode[0].Contains($fixtureAutomationPrincipal)) { throw 'Grant block included a verified identity.' }
        & ([scriptblock]::Create($graphCode[0])) 6>$null
        if ($granted.Count -ne 1 -or $granted[0] -ne $fixtureUserPrincipal) { throw 'Incorrect grant target.' }
        # Simulate consent arriving between preview and administrator execution.
        $recheck = $graphCode[0].Replace($fixtureUserPrincipal, $fixtureAutomationPrincipal)
        & ([scriptblock]::Create($recheck)) 6>$null
        if ($granted.Count -ne 1) { throw 'Grant block ignored an existing role on a later page.' }
    }

    & {
        $azContext = [pscustomobject]@{
            Account = 'fixture'; Environment = @{ Name = 'AzureCloud' }; Tenant = @{ Id = $fixtureTenant }; Subscription = @{ Id = $fixtureSubscription }
        }
        function Get-AzContext { $azContext }
        function Select-MockAzContext { throw 'Updater should reuse the already selected subscription.' }
        Set-Alias Set-AzContext Select-MockAzContext -Scope Local
        $tokenProbe = @{ DenyArm = $false; Attempts = 0 }
        function Get-AzAccessToken {
            param($ResourceUrl, $DefaultProfile, [switch]$AsSecureString)
            if ($ResourceUrl -eq 'https://management.azure.com/' -and $tokenProbe.DenyArm) {
                $tokenProbe.Attempts++
                throw $mock.PrivateSetting
            }
            if (-not $AsSecureString -or $DefaultProfile -ne $azContext -or $ResourceUrl -notin 'https://storage.azure.com/', 'https://appservice.azure.com','https://graph.microsoft.com/','https://management.azure.com/') {
                throw 'Incorrect Az token context.'
            }
            @{ Token = [Net.NetworkCredential]::new('', 'mock-token').SecurePassword }
        }
        $runtimePatch = @{}
        function Invoke-AzRestMethod {
            [CmdletBinding(SupportsShouldProcess)]
            param($Path, $Method, $DefaultProfile, $Payload)
            if ($DefaultProfile -ne $azContext) { throw 'Incorrect ARM profile.' }
            if ($Method -eq 'POST' -and (-not $PSBoundParameters.ContainsKey('WhatIf') -or $Path -notlike '*/config/appsettings/list?*' -or
                -not $PSCmdlet.ShouldProcess($Path, $Method))) {
                throw 'App settings discovery did not permit the read-only POST during WhatIf.'
            }
            if ($Method -eq 'PATCH') {
                if ($Path -ne "$fixtureSite`?api-version=2026-03-15") { throw 'Incorrect Flex runtime PATCH endpoint.' }
                $runtimePatch['body'] = ConvertFrom-Json -InputObject $Payload -AsHashtable
                return @{ StatusCode = 202; Content = '' }
            }
            if ($Path -like '*/resourceGroups/reporting/resources?*') {
                $content = @{ value = @(az resource list --subscription $fixtureSubscription | ConvertFrom-Json -AsHashtable) } | ConvertTo-Json -Depth 10
            }
            else {
                $content = az rest --method $Method --url "https://management.azure.com$Path" --subscription $fixtureSubscription
            }
            @{ StatusCode = 200; Content = $content }
        }
        $plan = (& $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf *>&1) -join "`n"
        if ($plan -notlike "*$fixtureAutomationPrincipal*" -or $plan -notlike "*$fixtureUserPrincipal*" -or (Test-Path -LiteralPath $backup)) {
            throw 'Azure PowerShell WhatIf did not discover identities without writing files.'
        }

        # Simulate an Az session that supports ARM discovery and Graph reads,
        # but cannot issue a separate ARM bearer token for monitoring.
        $tokenProbe.DenyArm = $true
        $before = $mock.MonitorReads
        $failure = try { & $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf 6>$null 3>$null; '' }
        catch { $_.Exception.Message }
        if ($failure -notlike '*ARM token for Flex monitoring*Sign in*-SkipFunctionMonitoring*' -or $failure.Contains($mock.PrivateSetting)) {
            throw 'Missing or unsafe monitoring token guidance.'
        }
        $optOut = (& $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf -SkipFunctionMonitoring *>&1) -join "`n"
        if ($tokenProbe.Attempts -ne 1 -or $mock.MonitorReads -ne $before -or $mock.MonitorWrites -or
            -not $optOut.Contains('report-auto Graph ThreatHunting.Read.All: Verified') -or (Test-Path -LiteralPath $backup)) {
            throw 'ARM token failure changed Graph discovery or bypassed monitoring opt-out.'
        }
        $tokenProbe.DenyArm = $false
        . (Join-Path $PSScriptRoot '../azure/PublisherOperations.ps1')
        $updateAzContext = $azContext
        & {
            function Get-UpdateHuntingRole { @{} }
            function Get-UpdateHuntingGrant { 'Verified' }
            $identity = [pscustomobject]@{ Name = 'verified'; PrincipalId = $fixtureAutomationPrincipal }
            $verified = (Write-UpdateGraphPermissionGuidance -Publisher $identity -TenantId $fixtureTenant *>&1) -join "`n"
            if (-not $verified.Contains('ThreatHunting.Read.All: Verified') -or $verified.Contains('Connect-MgGraph')) {
                throw 'Verified preview should report status without a grant block.'
            }
        }
        if (-not $updateAzContext.Account) { throw 'Native transport fixture lacks an Azure account.' }
        function Invoke-TransportMockWebRequest {
            param($Uri, $Headers, $MaximumRedirection, $Method, $Authentication, $Token, $ConnectionTimeoutSeconds,
                $OperationTimeoutSeconds, [switch]$SkipHttpErrorCheck, $ContentType, $InFile)
            if ($Authentication -ne 'Bearer' -or -not $Token -or $MaximumRedirection -ne 0 -or
                -not $SkipHttpErrorCheck -or $ConnectionTimeoutSeconds -le 0 -or $OperationTimeoutSeconds -le 0) {
                throw 'Unsafe Azure transport call.'
            }
            if ($Uri -like '*comp=list*') {
                if (-not $Headers['x-ms-version']) { throw 'Storage API version is missing.' }
                $nextMarker = if ($Uri -like '*marker=') { 'page two' } else { '' }
                $blobName = if ($nextMarker) { 'folder%2Fgzip%2Btest' } else { 'root.html' }
                if (-not $nextMarker -and $Uri -notlike '*marker=page%20two') { throw 'Blob continuation was not escaped.' }
                return @{ StatusCode = 200; Content = [string][char]0xFEFF + @"
<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs><Blob><Name Encoded="true">$blobName</Name><Properties><Last-Modified>Mon, 21 Dec 2026 06:00:00 GMT</Last-Modified><Etag>0x123</Etag><Content-Encoding>gzip</Content-Encoding></Properties><Metadata><example>value</example></Metadata></Blob></Blobs><NextMarker>$nextMarker</NextMarker></EnumerationResults>
"@ }
            }
            if ($Uri -like 'https://report-app.scm.azurewebsites.net/api/publish*' -and
                $Method -eq 'Post' -and $ContentType -eq 'application/zip' -and $InFile -eq 'test.zip') {
                return @{ StatusCode = 202; Content = $fixtureLinkid }
            }
            if ($Uri -eq "https://report-app.scm.azurewebsites.net/api/deployments/$fixtureLinkid") {
                return @{ StatusCode = 200; Content = '{"status":4,"complete":true}' }
            }
            throw "Unexpected Azure PowerShell transport request $Uri."
        }
        Set-Alias Invoke-WebRequest Invoke-TransportMockWebRequest -Scope Local
        $inventory = @(Get-UpdateBlobInventory -Account reportstore -Container dashboards -Operation 'List backup fixtures')
        if ($inventory.Count -ne 2 -or $inventory[0]['name'] -cne 'folder/gzip+test' -or
            $inventory[0]['properties']['etag'] -cne '"0x123"' -or $inventory[0]['properties']['lastModified'] -cne 'Mon, 21 Dec 2026 06:00:00 GMT' -or
            $inventory[0]['properties']['contentSettings']['contentEncoding'] -cne 'gzip' -or
            $inventory[0]['metadata']['example'] -ne 'value') {
            throw 'Native backup inventory did not preserve pagination, blob names, ETags, timestamps and properties.'
        }
        Set-UpdateAzFlexRuntime -Publisher @{ Name = 'report-app'; Id = $fixtureSite } -Config @{
            runtime = @{ name = 'powershell'; version = '7.4' }
            deployment = @{ storage = @{ value = 'https://reportstore.blob.core.windows.net/app-package' } }
        }
        $config = $runtimePatch['body']['properties']['functionAppConfig']
        if ($config['runtime']['version'] -cne '7.6' -or $config['deployment']['storage']['value'] -cne 'https://reportstore.blob.core.windows.net/app-package') {
            throw 'Azure PowerShell changed the wrong Flex settings.'
        }
        Publish-UpdateFlexPackage -Publisher @{ Name = 'report-app'; Id = $fixtureSite } -Path 'test.zip'

        # Verify legacy kudu-state.json -> host-scoped kudu-state-<sha256(defaultHostName)>.json resolution and shared-container rejections.
        $kuduCase = @{ Entries = @(); DeploymentId = '33333333-3333-4333-8333-333333333333'; ExpectedStateName = ''; ExpectedStateETag = '"host"' }
        function Get-UpdateBlobInventory {
            param($Account, $Container, $Operation)
            if ($Account -cne 'store' -or $Container -cne 'app-package' -or [string]::IsNullOrWhiteSpace($Operation)) {
                throw "Unexpected Kudu inventory request: $Account/$Container ($Operation)."
            }
            $kuduCase.Entries
        }
        function Save-UpdateBlob {
            param($Account, $Container, $Name, $Path, $ETag)
            if ($Account -cne 'store' -or $Container -cne 'app-package' -or
                $Name -cne $kuduCase.ExpectedStateName -or $ETag -cne $kuduCase.ExpectedStateETag) {
                throw "Unexpected Kudu state download: $Account/$Container/$Name ($ETag)."
            }
            $doc = @{
                ActiveDeploymentId = $kuduCase.DeploymentId
                LatestDeploymentId = $kuduCase.DeploymentId
                Deployments = @{
                    $kuduCase.DeploymentId = @{
                        Id = $kuduCase.DeploymentId; Complete = $true; Status = 4
                        UploadedPackageName = "$($kuduCase.DeploymentId).zip"
                    }
                }
            }
            [IO.File]::WriteAllText($Path, ($doc | ConvertTo-Json -Depth 8))
        }
        $regionalHost = 'FA-Defender-Reporting-abc.WestUS2-01.AzureWebsites.Net'
        $regionalHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($regionalHost.ToLowerInvariant()))).ToLowerInvariant()
        $regionalBlob = "kudu-state-$regionalHash.json"
        $kuduCase.ExpectedStateName = $regionalBlob
        $otherBlob = 'kudu-state-' + ('9' * 64) + '.json'
        $kuduPublisher = @{ Name = 'fa-defender-reporting'; Package = @{ Account = 'store'; Container = 'app-package'; DefaultHostName = $regionalHost } }
        $kuduCase.Entries = @(
            @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy"'; lastModified = 'Wed, 15 Jul 2026 06:00:00 GMT' } }
            @{ name = $regionalBlob; properties = @{ etag = '"host"'; lastModified = 'Mon, 21 Dec 2026 06:00:00 GMT' } }
            @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
        )
        $resolved = Get-UpdateFunctionRevision $kuduPublisher
        if ($resolved.Name -cne "$($kuduCase.DeploymentId).zip" -or $resolved.Identity -notlike "*$regionalBlob*|legacy:`"legacy`"") {
            throw "Legacy-to-host Kudu state transition did not resolve the expected package. $($resolved.Identity)"
        }
        $kuduCase.Entries[0]['properties']['lastModified'] = 'Mon, 21 Dec 2026 06:00:00 GMT'
        if ((Get-UpdateFunctionRevision $kuduPublisher).Name -cne "$($kuduCase.DeploymentId).zip") {
            throw 'Same-second legacy-to-host Kudu state transition did not resolve.'
        }
        $rejectCases = @(
            @{ Entries = @(
                @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy"'; lastModified = 'Tue, 22 Dec 2026 06:00:00 GMT' } }
                @{ name = $regionalBlob; properties = @{ etag = '"host"'; lastModified = 'Mon, 21 Dec 2026 06:00:00 GMT' } }
                @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
            ) }
            @{ Entries = @(
                @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy"'; lastModified = 'Wed, 15 Jul 2026 06:00:00 GMT' } }
                @{ name = $otherBlob; properties = @{ etag = '"other"'; lastModified = 'Mon, 21 Dec 2026 06:00:00 GMT' } }
                @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
            ) }
            @{ Entries = @(
                @{ name = $regionalBlob; properties = @{ etag = '"host"'; lastModified = 'Mon, 21 Dec 2026 06:00:00 GMT' } }
                @{ name = $otherBlob; properties = @{ etag = '"other"'; lastModified = 'Wed, 15 Jul 2026 06:00:00 GMT' } }
                @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
            ) }
            @{ Entries = @(
                @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy"'; lastModified = 'Wed, 15 Jul 2026 06:00:00 GMT' } }
                @{ name = $regionalBlob; properties = @{ etag = '"host"'; lastModified = 'Mon, 21 Dec 2026 06:00:00 GMT' } }
                @{ name = $otherBlob; properties = @{ etag = '"other"'; lastModified = 'Wed, 15 Jul 2026 06:00:00 GMT' } }
                @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
            ) }
            @{ Entries = @(
                @{ name = 'kudu-state.json'; properties = @{ etag = '"legacy"' } }
                @{ name = $regionalBlob; properties = @{ etag = '"host"' } }
                @{ name = "$($kuduCase.DeploymentId).zip"; properties = @{ etag = '"pkg"' } }
            ) }
        )
        foreach ($rejectCase in $rejectCases) {
            $kuduCase.Entries = $rejectCase.Entries
            $rejectError = try { Get-UpdateFunctionRevision $kuduPublisher | Out-Null; '' } catch { $_.Exception.Message }
            if ($rejectError -notlike '*Multiple deployment state blobs*') {
                throw "Ambiguous Kudu state case was not rejected. $rejectError"
            }
        }
    }

    $errorText = try {
        & $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -PublisherName report-app -BackupDirectory $backup -WhatIf 6>$null
        throw 'Expected shared store scope check.'
    }
    catch { $_.Exception.Message }
    if ($errorText -notlike "*shared templates*report-auto*") { throw "Shared store check failed. $errorText" }

    $mock.IncludeLegacy = $true
    $errorText = try {
        & $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf 6>$null
        throw 'Expected legacy plan guard.'
    }
    catch { $_.Exception.Message }
    if ($errorText -notlike '*contains blocked publishers*') { throw "Legacy detection failed. $errorText" }
    & $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -PublisherName report-app,report-app-second,report-auto -BackupDirectory $backup -WhatIf 6>$null

    $mock.IncludeLegacy = $false
    $mock.DenyBackup = $true
    # A source checkout may lack Az.Accounts. Model the already packaged release instead.
    $fixture = Join-Path $backup 'fixture'
    New-Item -Path (Join-Path $fixture 'azure/function-app/Modules/Az.Accounts') -ItemType Directory -Force | Out-Null
    New-Item -Path (Join-Path $fixture 'azure/function-app/ExportAndGenerate') -ItemType Directory -Force | Out-Null
    $firstJson = '{"bindings":[{"name":"OldTimer","type":"timerTrigger","direction":"in","schedule":"0 35 8 * * Mon-Fri","useMonitor":false,"runOnStartup":false}],"previousProperty":"discard"}'
    $secondJson = '{"bindings":[{"name":"OldTimer","type":"timerTrigger","direction":"in","schedule":"%REPORT_TIMER%"}]}'
    $mock.OldZips['app-package'] = Save-MockActiveZip $firstJson first.zip
    $mock.OldZips['second-app-package'] = Save-MockActiveZip $secondJson second.zip
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../azure/function-app/host.json') -Destination (Join-Path $fixture 'azure/function-app')
    Set-Content (Join-Path $fixture 'azure/function-app/ExportAndGenerate/run.ps1') '# New synthetic code'
    Set-Content (Join-Path $fixture 'azure/function-app/ExportAndGenerate/function.json') '{"bindings":[{"name":"Timer","type":"timerTrigger","direction":"in","schedule":"0 0 2 * * *","useMonitor":true}],"releaseProperty":"keep"}'
    Set-Content (Join-Path $fixture 'azure/Invoke-DashboardPipeline.ps1') '# Synthetic runbook'
    Set-Content (Join-Path $fixture 'azure/Upload-Templates.ps1') @'
[CmdletBinding(SupportsShouldProcess)]
param($StorageAccountName, [securestring]$AccessToken)
if ($PSCmdlet.ShouldProcess($StorageAccountName, 'Mock upload')) {
    if ($mock.DeployedZips.Count -ne 2 -or -not $mock.RunbookPublished -or -not $AccessToken) {
        throw 'Template publication prerequisites are missing.'
    }
    $mock.TemplatesPublished++
}
'@
    Copy-Item -LiteralPath $updater -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../azure/FunctionMonitoring.ps1') -Destination (Join-Path $fixture 'azure')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../azure/PublisherOperations.ps1') -Destination (Join-Path $fixture 'azure')
    $errorText = try {
        & (Join-Path $fixture 'Update-AzureResources.ps1') -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory (Join-Path $backup 'rollback') -Confirm:$false 6>$null
        throw 'Expected backup failure.'
    }
    catch { $_.Exception.Message }
    if ($errorText -notlike '*List deployment blobs*Azure CLI exit 1*' -or $errorText.Contains($mock.PrivateSetting)) {
        throw "Unexpected backup failure. $errorText"
    }
    if ($mock.MutationCount) { throw 'Updater mutated Azure before backup completed.' }
    $mock.DenyBackup = $false
    $scopeArguments = @{
        SubscriptionId = $fixtureSubscription; ResourceGroupName = 'reporting'
        BackupDirectory = (Join-Path $backup 'rollback'); Confirm = $false
    }
    $mock.MaintenanceOwner = @{ id = 'other-migration' }
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*maintenance ownership*' -or $mock.MutationCount -or
        $mock.MaintenanceOwner.id -ne 'other-migration' -or $mock.LockReleases) {
        throw "Updater did not honor competing publisher maintenance. $failure"
    }
    $mock.MaintenanceOwner = $null
    $mock.TemplateDrift = $true
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*Blobs changed during backup*reportstore/templates*' -or $mock.MutationCount -or
        $mock.MaintenanceOwner -or $mock.LockReleases -ne 1) {
        throw "Updater did not guard concurrently modified templates. $failure"
    }
    $mock.TemplateDrift = $false
    $failureCases = @(
        @{ Json = ''; Error = '*must contain one ExportAndGenerate/function.json*' }
        @{ Json = '{'; Error = '*invalid function.json*' }
        @{ Json = '{"bindings":[{"type":"timerTrigger"},{"type":"timerTrigger"}]}'; Error = '*must contain one valid timer trigger*' }
        @{ Json = $firstJson.Replace('"runOnStartup":false', '"RunOnStartup":true'); Error = '*has runOnStartup enabled*' }
        @{ Json = $firstJson.Replace('0 35 8', '0 36 8'); Error = '*different timer schedule*' }
        @{ Json = $secondJson.Replace('%REPORT_TIMER%', '%UNRESOLVED%'); Error = '*without a verifiable timer schedule*' }
    )
    $goodPackage = $mock.OldZips['app-package']
    for ($i = 0; $i -lt $failureCases.Count; $i++) {
        $case = $failureCases[$i]
        $mock.OldZips['app-package'] = Save-MockActiveZip $case.Json "bad-$i.zip"
        $errorText = try {
            & (Join-Path $fixture 'Update-AzureResources.ps1') -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory (Join-Path $backup 'rollback') -Confirm:$false 6>$null
            throw 'Expected timer validation failure.'
        }
        catch { $_.Exception.Message }
        if ($errorText -notlike $case.Error -or $mock.MutationCount) {
            throw "Unexpected timer validation result. $errorText"
        }
    }
    $mock.OldZips['app-package'] = $goodPackage
    $mock.LoseSettingReply = $true
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*Flex ARM PUT failed*' -or $failure.Contains($mock.Connection) -or $mock.MonitorWrites -ne 2 -or
        $mock.SiteSettings.Contains('APPLICATIONINSIGHTS_CONNECTION_STRING') -or $mock.SiteSettings.REPORT_TIMER -cne $mock.ResolvedSecondSchedule -or
        $mock.MaintenanceOwner) { throw 'Updater did not safely recover from a lost setting response.' }
    $mock.RunbookPublished = $false
    $mock.RunbookUploaded = $false
    $mock.MutationCount = 0
    $mock.MonitorWrites = 0
    $mock.RuntimeVersion = '7.4'
    $mock.FlexRuntimeVersion = '7.4'
    $mock.DuplicateDeploymentContainer = $true
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments -WhatIf 6>$null; '' }
    catch { $_.Exception.Message }
    if ($failure -notlike '*contains blocked publishers*' -or $mock.MutationCount) {
        throw 'Automatic runtime upgrades must not bypass the shared deployment container block.'
    }
    $mock.DuplicateDeploymentContainer = $false
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments -UpgradePowerShellRuntime:$false -WhatIf 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*contains blocked publishers*') { throw 'Disallowing runtime changes must block selected 7.4 publishers.' }
    $mock.FlexRegistrationUnavailable = $true
    $plan = (& (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments -WhatIf *>&1) -join "`n"
    if ($mock.MutationCount -or $plan -notlike "*PowerShell 7.4 (pwsh-release) to $($mock.TargetRuntime)*" -or $plan -notlike '*switch Flex PowerShell 7.4 to 7.6*' -or $plan -notlike '*verified active ZIP; host registration unavailable*') { throw 'Legacy upgrade preview did not show the exact runtime change.' }
    foreach ($environment in 'PowerShell-5.1', $null) {
        $mock.Environment = $environment
        $plan = (& (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments -WhatIf *>&1) -join "`n"
        if ($mock.MutationCount -or $plan -notlike "*PowerShell 5.1 (PowerShell-5.1) to $($mock.TargetRuntime)*") {
            throw 'The preview did not include the applicable classic PowerShell 5.1 runtime upgrade.'
        }
    }
    $mock.RunbookType = 'PowerShellWorkflow'
    $mock.Environment = 'PowerShell-5.1'
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments -WhatIf 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*contains blocked publishers*' -or $mock.MutationCount) { throw 'A workflow runbook must block the update.' }
    $mock.RunbookType = 'PowerShell'
    $mock.Environment = $null
    $mock.PackageFailed = $true
    $failure = try { & (Join-Path $fixture 'Update-AzureResources.ps1') @scopeArguments 6>$null; '' } catch { $_.Exception.Message }
    if ($failure -notlike '*Az.Accounts package import ended*' -or $mock.RunbookPublished -or $mock.Environment -or $mock.MaintenanceOwner) {
        throw "Failed module import changed the active runbook or left a lock. $failure"
    }
    $mock.PackageFailed = $false
    $mock.PackageProvisioned = $false
    $mock.RuntimeProvisioned = $false
    $mock.LegacyKuduTransition = $true
    $mock.MutationCount = 0
    $result = & (Join-Path $fixture 'Update-AzureResources.ps1') -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory (Join-Path $backup 'rollback') -Confirm:$false 6>$null
    if ($result.Status -ne 'Deployed' -or $result.RefreshVerified -or $result.PublisherIds.Count -ne 3 -or
        $mock.MutationCount -ne 8 -or $mock.FlexRegistrationRetries -ne 1 -or $mock.TemplatesPublished -ne 1 -or $mock.Environment -ne $mock.TargetRuntime -or $mock.FlexRuntimeVersion -ne '7.6' -or
        -not (Test-Path -LiteralPath (Join-Path $result.BackupPath 'backup.json') -PathType Leaf)) {
        throw 'Confirmed dual update did not produce the expected receipt.'
    }
    $backupText = Get-Content (Join-Path $result.BackupPath 'backup.json') -Raw
    if ($mock.MonitorWrites -ne 1 -or $mock.SiteSettings.APPLICATIONINSIGHTS_CONNECTION_STRING -cne $mock.Connection -or
        $mock.SiteSettings.REPORT_TIMER -cne $mock.ResolvedSecondSchedule -or $mock.SiteSettings.CUSTOM -cne '2026-02-20T00:00:00Z' -or
        $backupText.Contains($mock.PrivateSetting) -or $backupText.Contains($mock.Connection) -or -not $backupText.Contains('monitoringPlan')) {
        throw 'Settings merge or redacted rollback manifest failed.'
    }
    $runbookBackup = Get-Content (Join-Path $result.BackupPath 'backup.json') -Raw | ConvertFrom-Json -AsHashtable | Where-Object { $_['id'] -eq $fixtureAutomation }
    $functionBackup = Get-Content (Join-Path $result.BackupPath 'backup.json') -Raw | ConvertFrom-Json -AsHashtable | Where-Object { $_['id'] -eq $fixtureSite }
    if ($runbookBackup.runtimeEnvironment -cne 'PowerShell-5.1' -or $runbookBackup.runtime -cne '5.1' -or $functionBackup.runtime -cne '7.4') { throw 'Rollback did not retain the original runtimes.' }
    $dataBackups = @(Get-Content (Join-Path $result.BackupPath 'backup.json') -Raw | ConvertFrom-Json -AsHashtable |
        Where-Object { $_['container'] -in 'exports','dashboards' })
    if ($dataBackups.Count -ne 2) { throw 'Missing backup data for the shared reporting store.' }
    foreach ($entry in $dataBackups) {
        if ($entry['metadata']['fixture'] -cne $entry['container'] -or $entry['contentSettings']['contentEncoding'] -cne 'gzip' -or
            (Get-FileHash -LiteralPath $entry['path']).Hash -cne $entry['sha256']) {
            throw 'Invalid data backup manifest or bytes.'
        }
    }
    if ($mock.DeployedZips['app-package'] -eq $mock.DeployedZips['second-app-package']) {
        throw 'The updater deployed the same candidate path to both Function Apps.'
    }
    foreach ($container in 'app-package','second-app-package') {
        $zip = [IO.Compression.ZipFile]::OpenRead($mock.DeployedZips[$container])
        try {
            # Inspect the actual deployment ZIP after the updater customized its timer.
            $hostEntries = @($zip.Entries | Where-Object FullName -CEQ 'host.json')
            if ($hostEntries.Count -ne 1) { throw 'Expected one host.json at the Function ZIP root.' }
            $reader = [IO.StreamReader]::new($hostEntries[0].Open())
            try { $hostConfig = $reader.ReadToEnd() | ConvertFrom-Json -AsHashtable }
            finally { $reader.Dispose() }
            $sampling = $hostConfig.logging.applicationInsights.samplingSettings
            if ($sampling.isEnabled -isnot [bool] -or -not $sampling.isEnabled -or
                $sampling.excludedTypes -cne 'Request;Exception' -or $sampling.Contains('includedTypes')) {
                throw 'Packaged host must exclude requests and exceptions from sampling and keep traces eligible.'
            }
            $reader = [IO.StreamReader]::new($zip.GetEntry('ExportAndGenerate/function.json').Open())
            try { $definition = $reader.ReadToEnd() | ConvertFrom-Json -AsHashtable }
            finally { $reader.Dispose() }
        }
        finally { $zip.Dispose() }
        $binding = $definition['bindings'][0]
        if ($definition['releaseProperty'] -cne 'keep' -or $definition.Contains('previousProperty') -or $binding['name'] -cne 'Timer') {
            throw 'Timer customization did not retain the release function definition.'
        }
        if ($container -eq 'app-package') {
            if ($binding['schedule'] -cne $mock.FirstSchedule -or $binding['useMonitor'] -ne $false -or $binding['runOnStartup'] -ne $false) {
                throw 'The first candidate lost the existing literal timer settings.'
            }
        }
        elseif ($binding['schedule'] -cne $mock.SecondSchedule -or $binding.Contains('useMonitor') -or $binding.Contains('runOnStartup')) {
            throw 'The second candidate lost the existing app-setting reference or timer defaults.'
        }
    }
    Write-Output 'Azure updater discovery, WhatIf, per-app timer preservation, packaged host sampling, legacy plan and pre-write checks passed.'
}
finally {
    if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
}
