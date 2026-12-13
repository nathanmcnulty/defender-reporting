#Requires -Version 7.6
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$updater = Join-Path $PSScriptRoot '../Update-AzureResources.ps1'
$fixtureSubscription = '19fc8f94-ab46-4529-aac2-27f01539e1bc'
$base = "/subscriptions/$fixtureSubscription/resourceGroups/reporting/providers"
$fixtureAutomation = "$base/Microsoft.Automation/automationAccounts/report-auto"
$fixtureSite = "$base/Microsoft.Web/sites/report-app"
$fixtureLegacy = "$base/Microsoft.Web/sites/report-legacy"
$fixturePlan = "$base/Microsoft.Web/serverfarms/report-plan"
$fixtureLegacyPlan = "$base/Microsoft.Web/serverfarms/legacy-plan"
$fixtureLinkid = '47c9b380-3e66-4ef8-8134-3eef8045c253'
$backup = Join-Path ([IO.Path]::GetTempPath()) ('update-mock-' + [guid]::NewGuid().ToString('N'))
$mock = @{
    IncludeLegacy = $false
    PrivateSetting = 'test-secret-must-not-be-printed'
    MutationCount = 0
    DenyBackup = $false
    Applied = $false
    Downloaded = $false
    TemplatesDownloaded = $false
    TemplatesPublished = 0
}

function az {
    $arguments = $args
    $global:LASTEXITCODE = 0
    if ($arguments[$arguments.IndexOf('--subscription') + 1] -ne $fixtureSubscription) { throw 'Wrong subscription.' }
    if ($arguments[0] -eq 'resource') {
        $data = @(
            @{ id = $fixtureAutomation; name = 'report-auto'; type = 'Microsoft.Automation/automationAccounts' }
            @{ id = $fixtureSite; name = 'report-app'; type = 'Microsoft.Web/sites'; kind = 'functionapp,linux' }
            @{ id = "$base/Microsoft.Storage/storageAccounts/reportstore"; name = 'reportstore'; type = 'Microsoft.Storage/storageAccounts' }
        )
        if ($mock.IncludeLegacy) { $data += @{ id = $fixtureLegacy; name = 'report-legacy'; type = 'Microsoft.Web/sites'; kind = 'functionapp' } }
    }
    elseif ($arguments[0..2] -join ' ' -eq 'account get-access-token --resource') {
        return 'mock-token'
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob show' -and $mock.DenyBackup) {
        $global:LASTEXITCODE = 1
        return $mock.PrivateSetting
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob show') {
        $data = @{ properties = @{ etag = '"fixture-package"' } }
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob list') {
        $data = @(@{ name = 'dashboard.html'; properties = @{ etag = '"fixture-template"'; contentSettings = @{ contentType = 'text/html' } }; metadata = @{} })
    }
    elseif ($arguments[0..2] -join ' ' -eq 'storage blob download') {
        $target = $arguments[$arguments.IndexOf('--file') + 1]
        $blobName = $arguments[$arguments.IndexOf('--name') + 1]
        if ($blobName -eq 'released-package.zip') {
            $previousZip = if ($mock.Applied) { $mock.DeployedZip } else { $mock.OldZip }
            Copy-Item -LiteralPath $previousZip -Destination $target
            $mock.Downloaded = $true
        }
        else {
            Set-Content -LiteralPath $target -Value '<html>Old dashboard</html>'
            $mock.TemplatesDownloaded = $true
        }
        return
    }
    elseif ($arguments[0..2] -join ' ' -eq 'functionapp deployment source') {
        if (-not $mock.Downloaded -or -not $mock.TemplatesDownloaded -or -not $mock.RunbookPublished) {
            throw 'Function deployment started out of order.'
        }
        $mock.DeployedZip = $arguments[$arguments.IndexOf('--src') + 1]
        $mock.Applied = $true
        $mock.MutationCount++
        return
    }
    elseif ($arguments[0] -eq 'rest') {
        $url = [uri]$arguments[$arguments.IndexOf('--url') + 1]
        $data = switch -Exact ($url.AbsolutePath) {
            "$fixtureAutomation/runbooks" { @{ value = @(@{ name = 'Invoke-DashboardPipeline' }) } }
            "$fixtureAutomation/runbooks/Invoke-DashboardPipeline" { @{ properties = @{ state = 'Published'; runtimeEnvironment = 'pwsh-release' } } }
            "$fixtureAutomation/runtimeEnvironments/pwsh-release" { @{ properties = @{ runtime = @{ language = 'PowerShell'; version = '7.6' } } } }
            "$fixtureAutomation/variables" { @{ value = @(@{ name = 'StorageAccountName'; properties = @{ isEncrypted = $false; value = '"reportstore"' } }) } }
            "$fixtureAutomation/jobSchedules" { @{ value = @(@{ properties = @{ runbook = @{ name = 'Invoke-DashboardPipeline' }; schedule = @{ name = 'daily' }; jobScheduleId = $fixtureLinkid } }) } }
            "$fixtureAutomation/jobSchedules/$fixtureLinkid" { @{ properties = @{ parameters = @{ StorageAccountName = 'reportstore' } } } }
            "$fixtureAutomation/schedules/daily" { @{ properties = @{ isEnabled = $true } } }
            "$fixtureSite/functions" { @{ value = @(@{ name = 'report-app/ExportAndGenerate' }) } }
            "$fixtureLegacy/functions" { @{ value = @(@{ name = 'report-legacy/ExportAndGenerate' }) } }
            $fixtureSite { @{ kind = 'functionapp,linux'; properties = @{ state = 'Running'; serverFarmId = $fixturePlan; functionAppConfig = @{
                runtime = @{ name = 'powershell'; version = '7.6' }
                deployment = @{ storage = @{ value = 'https://reportstore.blob.core.windows.net/app-package' } }
            } } } }
            $fixtureLegacy { @{ kind = 'functionapp'; properties = @{ state = 'Running'; serverFarmId = $fixtureLegacyPlan } } }
            "$fixtureSite/config/appsettings/list" { @{ properties = @{ STORAGE_ACCOUNT_NAME = 'reportstore'; DASHBOARD_DELIVERY_MODE = 'Dual'; 'AzureWebJobs.ExportAndGenerate.Disabled' = 'true'; ClientSecret = $mock.PrivateSetting } } }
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
    param($Uri, $Headers, $MaximumRedirection)
    if ($Uri -notlike 'https://management.azure.com/*/runbooks/Invoke-DashboardPipeline/content?*' -or -not $Headers.Authorization -or $MaximumRedirection -ne 0) { throw 'Wrong read operation.' }
    $content = if ($mock['RunbookPublished']) { '# Synthetic runbook' + [Environment]::NewLine } else { 'verified previous runbook content' }
    @{ Content = $content }
}

function Invoke-MockRestMethod {
    param($Uri, $Method, $Headers, $ContentType, $Body, $InFile)
    if (-not $mock.Downloaded -or -not $mock.TemplatesDownloaded) { throw 'Runbook write preceded backups.' }
    if (-not $Headers.Authorization) { throw 'Unauthenticated mock write.' }
    if ($Uri -like '*/draft/content?*' -and $Method -eq 'Put' -and $ContentType -eq 'text/powershell' -and $InFile) {
        $mock.RunbookUploaded = $true
    }
    elseif ($Uri -like '*/publish?*' -and $Method -eq 'Post' -and $ContentType -eq 'application/json' -and $Body -eq '{}' -and $mock['RunbookUploaded']) {
        $mock.RunbookPublished = $true
    }
    else { throw 'Unexpected runbook write.' }
    $mock.MutationCount++
}

Set-Alias -Name Invoke-WebRequest -Value Invoke-MockWebRequest -Scope Script
Set-Alias -Name Invoke-RestMethod -Value Invoke-MockRestMethod -Scope Script

try {
    $fixturePlanText = (& $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory $backup -WhatIf *>&1) -join "`n"
    foreach ($expected in 'report-auto', 'report-app', 'daily (enabled)', 'Timer disabled', 'reportstore') {
        if (-not $fixturePlanText.Contains($expected)) { throw "Plan is missing $expected. $fixturePlanText" }
    }
    if ($fixturePlanText.Contains($mock.PrivateSetting) -or (Test-Path -LiteralPath $backup)) { throw 'WhatIf wrote files or logged secret settings.' }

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
    & $updater -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -PublisherName report-app,report-auto -BackupDirectory $backup -WhatIf 6>$null

    $mock.IncludeLegacy = $false
    $mock.DenyBackup = $true
    # A source checkout may lack Az.Accounts. Model the already packaged release instead.
    $fixture = Join-Path $backup 'fixture'
    New-Item -Path (Join-Path $fixture 'azure/function-app/Modules/Az.Accounts') -ItemType Directory -Force | Out-Null
    New-Item -Path (Join-Path $fixture 'azure/function-app/ExportAndGenerate') -ItemType Directory -Force | Out-Null
    Set-Content (Join-Path $fixture 'azure/function-app/ExportAndGenerate/run.ps1') '# Previous synthetic code'
    Set-Content (Join-Path $fixture 'azure/function-app/ExportAndGenerate/function.json') '{}'
    $mock.OldZip = Join-Path $backup 'old.zip'
    Compress-Archive -Path (Join-Path $fixture 'azure/function-app/*') -DestinationPath $mock.OldZip
    Set-Content (Join-Path $fixture 'azure/function-app/ExportAndGenerate/run.ps1') '# New synthetic code'
    Set-Content (Join-Path $fixture 'azure/Invoke-DashboardPipeline.ps1') '# Synthetic runbook'
    Set-Content (Join-Path $fixture 'azure/Upload-Templates.ps1') @'
[CmdletBinding(SupportsShouldProcess)]
param($StorageAccountName, [securestring]$AccessToken)
if ($PSCmdlet.ShouldProcess($StorageAccountName, 'Mock upload')) {
    if (-not $mock.Applied -or -not $mock.RunbookPublished -or -not $AccessToken) {
        throw 'Template publication prerequisites are missing.'
    }
    $mock.TemplatesPublished++
}
'@
    Copy-Item -LiteralPath $updater -Destination $fixture
    $errorText = try {
        & (Join-Path $fixture 'Update-AzureResources.ps1') -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory (Join-Path $backup 'rollback') -Confirm:$false 6>$null
        throw 'Expected backup failure.'
    }
    catch { $_.Exception.Message }
    if ($errorText -notlike '*Read active package*Azure CLI exit 1*' -or $errorText.Contains($mock.PrivateSetting)) {
        throw "Unexpected backup failure. $errorText"
    }
    if ($mock.MutationCount) { throw 'Updater mutated Azure before backup completed.' }
    $mock.DenyBackup = $false
    $result = & (Join-Path $fixture 'Update-AzureResources.ps1') -SubscriptionId $fixtureSubscription -ResourceGroupName reporting -BackupDirectory (Join-Path $backup 'rollback') -Confirm:$false 6>$null
    if ($result.Status -ne 'Deployed' -or $result.RefreshVerified -or $result.PublisherIds.Count -ne 2 -or
        $mock.MutationCount -ne 3 -or $mock.TemplatesPublished -ne 1 -or
        -not (Test-Path -LiteralPath (Join-Path $result.BackupPath 'backup.json') -PathType Leaf)) {
        throw 'Confirmed dual update did not produce the expected receipt.'
    }
    Write-Output 'Azure updater discovery, dual-publisher update, WhatIf, legacy plan and backup failure checks passed.'
}
finally {
    if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
}
