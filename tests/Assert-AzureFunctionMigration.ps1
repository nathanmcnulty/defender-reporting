#Requires -Version 7.6
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$fixture = @{
    Subscription = '19fc8f94-ab46-4529-aac2-27f01539e1bc'
    Group = 'reporting'
    Schedule = '0 7 4 * * *'
    Changes = [Collections.Generic.List[string]]::new()
    Drift = $false
    Locked = $false
    Lock = $null
    PayloadName = ('VulnerabilityDashboard.Hosted.assets/generations/' + ('d' * 32) + '/data/payload.json.gz')
    RootHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('root bytes'))).ToLowerInvariant()
    ChangeWhenFlexStops = $false
    RaceLegacyStop = $false
    ActiveDeployment = '2818d61a-c3b5-43d8-bf6f-2971371f6666'
    KuduStateBlob = ('kudu-state-' + ('1' * 64) + '.json')
    AmbiguousDeployment = $false
    ForeignPackagePath = $false
    ArtifactVerifications = 0
    OldPublicationFinishesNextRead = $false
}
$fixture.Base = "/subscriptions/$($fixture.Subscription)/resourceGroups/reporting/providers"
$fixture.Root = Join-Path ([IO.Path]::GetTempPath()) ('reporting-migration-' + [guid]::NewGuid().ToString('N'))
$fixture.Apps = @{
    'old-report' = @{ Store = 'reportstore'; Host = 'oldhost'; Disabled = $false; State = 'Running'; Sku = 'Y1'; Schedule = '%UTC_SCHEDULE%' }
    'new-report' = @{ Store = 'stagestore'; Host = 'newhost'; Disabled = $true; State = 'Running'; Sku = 'FC1'; Schedule = '0 0 2 * * *' }
}
$fixture.Databases = @{}
foreach ($fixtureStore in 'reportstore','stagestore') {
    $fixture.Databases[$fixtureStore] = @{
        runId = ('a' * 32); updatedOnUtc = [datetimeoffset]::UtcNow.AddHours(-1).ToString('o')
        artifactSha256 = @{
            'VulnerabilityDashboard.html' = $fixture.RootHash
            'VulnerabilityDashboard.Hosted.html' = $fixture.RootHash
            $fixture.PayloadName = $fixture.RootHash
        }
        startedOnUtc = [datetimeoffset]::UtcNow.AddHours(-1).ToString('o')
        status = 'succeeded'; stage = 'Completed'; publicationOutcome = 'DashboardPublished'
        dashboardDeliveryMode = 'Dual'; functionAppName = 'old-report'; useExistingExportsOnly = $true; includeAdvancedHunting = $true
    }
}

function az {
    $a = $args
    $global:LASTEXITCODE = 0
    if ($a[$a.IndexOf('--subscription') + 1] -ne $fixture.Subscription) { throw 'Azure call escaped its subscription.' }
    switch ($a[0]) {
        account { return 'fixture-token' }
        storage {
            $data = switch ($a[1]) {
                account { @(@{ name = 'reportstore'; id = "$($fixture.Base)/Microsoft.Storage/storageAccounts/reportstore" }) }
                blob {
                    switch ($a[2]) {
                        list {
                            if ('--num-results=*' -notin $a) { throw 'Azure CLI wildcard escaped the option argument.' }
                            if ($a[$a.IndexOf('--container-name') + 1] -eq 'app-package') {
                                $items = @(
                                    @{ name = "$($fixture.ActiveDeployment).zip"; properties = @{ etag = '"deployed"' } }
                                    @{ name = $fixture.KuduStateBlob; properties = @{ etag = '"state"' } }
                                )
                                if ($fixture.AmbiguousDeployment) { $items += @{ name = 'kudu-state.json'; properties = @{ etag = '"other"' } } }
                                $items
                            } else { @('dashboard.html') }
                        }
                        download {
                            $target = $a[$a.IndexOf('--file') + 1]
                            $blobName = $a[$a.IndexOf('--name') + 1]
                            $etag = $a[$a.IndexOf('--if-match') + 1]
                            if ($blobName -eq $fixture.KuduStateBlob -and $etag -eq '"state"') {
                                $packageName = if ($fixture.ForeignPackagePath) { 'someone-elses-container/package.zip' } else { "$($fixture.ActiveDeployment).zip" }
                                $deployment = @{ ActiveDeploymentId = $fixture.ActiveDeployment; LatestDeploymentId = $fixture.ActiveDeployment
                                    Deployments = @{ $fixture.ActiveDeployment = @{
                                        Id = $fixture.ActiveDeployment; Complete = $true; Status = 4; UploadedPackageName = $packageName
                                    } } }
                                [IO.File]::WriteAllText($target, ($deployment | ConvertTo-Json -Depth 8))
                            }
                            elseif ($blobName -eq "$($fixture.ActiveDeployment).zip" -and $etag -eq '"deployed"') {
                                Copy-Item -LiteralPath $fixture.Deployed -Destination $target
                            }
                            else { throw 'Desktop fixture observed an unpinned or unrelated package download.' }
                            return
                        }
                        default { throw 'Unexpected blob operation.' }
                    }
                    if ($a[2] -eq 'download') { return }
                }
                default { throw 'Unexpected storage operation.' }
            }
        }
        role {
            if ('--all' -in $a -or '--scope' -notin $a -or '--include-inherited' -notin $a) {
                throw 'Scope-specific inherited RBAC inventory must not use the all-scopes switch.'
            }
            $data = @(@{ roleDefinitionName = 'Storage Blob Data Contributor' })
        }
        resource { $data = @() }
        rest {
            $url = [uri]$a[$a.IndexOf('--url') + 1]
            $suffix = ($url.AbsolutePath -split '/Microsoft.Web/')[1]
            $parts = $suffix.Split('/')
            $name = $parts[1]
            $app = $fixture.Apps[$name]
            if ($parts[0] -eq 'serverfarms') { $data = @{ sku = @{ name = $app.Sku } } }
            elseif ($parts.Count -eq 2) {
                $properties = @{ state = $app.State; serverFarmId = "$($fixture.Base)/Microsoft.Web/serverfarms/$name" }
                if ($app.Sku -eq 'FC1') {
                    $properties.functionAppConfig = @{
                        runtime = @{ name = 'powershell'; version = '7.6' }
                        deployment = @{ storage = @{ value = 'https://newhost.blob.core.windows.net/app-package' } }
                    }
                }
                $data = @{ kind = 'functionapp,linux'; properties = $properties; identity = @{ principalId = "principal-$name" } }
            }
            elseif ($parts[2] -eq 'functions') {
                if ($app.State -eq 'Stopped') { throw 'Stopped app discovery should use settings only.' }
                $data = @{ value = @(@{ name = "$name/ExportAndGenerate"; properties = @{
                    isDisabled = $app.Disabled; config = @{ bindings = @(@{ type = 'timerTrigger'; name = 'Timer'; direction = 'in'; schedule = $app.Schedule; useMonitor = $true }) }
                } }) }
            }
            else {
                $data = @{ properties = @{ STORAGE_ACCOUNT_NAME = $app.Store; AzureWebJobsStorage__accountName = $app.Host
                    DASHBOARD_DELIVERY_MODE = 'Dual'; 'AzureWebJobs.ExportAndGenerate.Disabled' = $app.Disabled.ToString().ToLowerInvariant()
                    USE_EXISTING_EXPORTS_ONLY = 'true'; INCLUDE_ADVANCED_HUNTING = 'true'
                    UTC_SCHEDULE = $fixture.Schedule; UnrelatedSecret = 'private-setting-must-not-leave-process'
                } }
            }
        }
        functionapp {
            $name = $a[$a.IndexOf('--name') + 1]
            $app = $fixture.Apps[$name]
            if ($a[1] -eq 'deployment') {
                if (-not $app.Disabled -or $app.Store -ne 'stagestore') { throw 'Stage attempted to deploy an active or shared publisher.' }
                Copy-Item -LiteralPath $a[$a.IndexOf('--src') + 1] -Destination $fixture.Deployed
                $archive = [IO.Compression.ZipFile]::OpenRead($fixture.Deployed)
                try { $binding = Read-UpdateFunctionDefinition -Zip $archive -Description 'Fixture ZIP' }
                finally { $archive.Dispose() }
                $app.Schedule = $binding['bindings'][0]['schedule']
                $fixture.Changes.Add("deploy:$name")
            }
            elseif ($a[1] -eq 'config') {
                foreach ($setting in $a[($a.IndexOf('--settings') + 1)..($a.IndexOf('--subscription') - 1)]) {
                    $key, $value = $setting -split '=',2
                    if ($key -eq 'AzureWebJobs.ExportAndGenerate.Disabled') {
                        if ($value -eq 'false' -and $fixture.Apps.Values.Count -ne 2) { throw 'Unexpected fixture state.' }
                        $other = @($fixture.Apps.Keys | Where-Object { $_ -ne $name })[0]
                        if ($value -eq 'false' -and -not $fixture.Apps[$other].Disabled) { throw 'Overlapping timers.' }
                        $app.Disabled = $value -eq 'true'
                        $fixture.Changes.Add("timer:${name}:$value")
                    }
                    elseif ($key -eq 'STORAGE_ACCOUNT_NAME') { $app.Store = $value }
                }
            }
            else {
                $app.State = if ($a[1] -eq 'stop') { 'Stopped' } else { 'Running' }
                $fixture.Changes.Add("$($a[1]):$name")
                if ($name -eq 'old-report' -and $a[1] -eq 'stop' -and $fixture.RaceLegacyStop) {
                    $fixture.PublishedRun = $fixture.Databases.reportstore.runId
                    $fixture.Databases.reportstore.runId = 'e' * 32
                    $fixture.Databases.reportstore.status = 'running'
                    $fixture.Databases.reportstore.Remove('artifactSha256')
                }
                if ($name -eq 'new-report' -and $a[1] -eq 'stop' -and $fixture.ChangeWhenFlexStops) {
                    $fixture.Databases.reportstore.updatedOnUtc = [datetimeoffset]::UtcNow.AddMinutes(-2).ToString('o')
                }
            }
            return
        }
        default { throw 'Unexpected mock Azure CLI call.' }
    }
    ConvertTo-Json -InputObject $data -Depth 16 -Compress
}

function Invoke-FixtureMigrationHttp {
    [CmdletBinding()]
    param($Uri, $Method, $Headers, $Authentication, $Token, $ConnectionTimeoutSeconds, $OperationTimeoutSeconds,
        $MaximumRedirection, [switch]$SkipHttpErrorCheck, $Body, $ContentType, $OutFile, [switch]$PassThru)
    if ($Authentication -ne 'Bearer' -or -not $Token -or $ConnectionTimeoutSeconds -ne 10 -or
        $OperationTimeoutSeconds -ne 10 -or $MaximumRedirection -ne 0 -or -not $SkipHttpErrorCheck) {
        throw 'Migration requests must use bounded, scoped authentication.'
    }
    $address = [uri]$Uri
    $store = $address.Host.Split('.')[0]
    $status = $fixture.Databases[$store]
    switch ($address.AbsolutePath) {
        '/templates/dashboard.html' {
            if (-not $OutFile -or -not $PassThru) { throw 'Template verification must download to scratch.' }
            $bytes = if ($fixture.Drift -and $store -eq 'stagestore') { 'changed' } else { 'template bytes' }
            [IO.File]::WriteAllText($OutFile, $bytes)
            return @{ StatusCode = 200; Headers = @{} }
        }
        '/dashboards/_publication/legacy-flex-migration.lock' {
            if ($Method -eq 'Put') {
                if ($Headers['If-None-Match'] -ne '*' -or $ContentType -ne 'application/json') { throw 'Missing create condition.' }
                if ($fixture.Lock) { return @{ StatusCode = 412 } }
                $fixture.Lock = $Body
                $fixture.Changes.Add('lock')
                return @{ StatusCode = 201 }
            }
            if ($Method -eq 'Delete') {
                if ($Headers['If-Match'] -ne '"owner"') { throw 'Unconditional ownership release.' }
                $fixture.Lock = $null
                $fixture.Changes.Add('unlock')
                return @{ StatusCode = 202 }
            }
            if (-not $fixture.Lock) { return @{ StatusCode = 404 } }
            return @{ StatusCode = 200; Headers = @{ ETag = '"owner"' }; Content = $fixture.Lock }
        }
        '/dashboards/_diagnostics/ExportAndGenerate.status.json' {
            $content = $status | ConvertTo-Json -Depth 8
            if ($store -eq 'reportstore' -and $fixture.OldPublicationFinishesNextRead) {
                $status.status = 'succeeded'
                $fixture.OldPublicationFinishesNextRead = $false
            }
            return @{ StatusCode = 200; Headers = @{}; Content = $content }
        }
        '/dashboards/_publication/dashboard.receipts.json' {
            return @{ StatusCode = 200; Headers = @{}; Content = @{ receipts = @(@{ runId = $(if ($fixture['PublishedRun']) { $fixture.PublishedRun } else { $status.runId }); artifactSha256 = $fixture['PublishedArtifacts']; rootSha256 = @{
                'VulnerabilityDashboard.html' = $fixture.RootHash; 'VulnerabilityDashboard.Hosted.html' = $fixture.RootHash
            } }) } | ConvertTo-Json -Depth 8 }
        }
        default {
            if ($OutFile) { [IO.File]::WriteAllText($OutFile, 'root bytes') }
            $lease = if ($fixture.Locked) { 'locked' } else { 'unlocked' }
            return @{ StatusCode = 200; Headers = @{ 'x-ms-lease-status' = $lease; 'x-ms-meta-sha256' = $fixture.RootHash; ETag = '"root"' } }
        }
    }
}

function Assert-FixtureRejection {
    param([string]$Operation, [string]$Expected, [switch]$Recovery)
    $count = $fixture.Changes.Count
    $message = try {
        & $entry @baseArguments -Action $Operation -RecoverStalledFlex:$Recovery -Confirm:$false 6>$null
        ''
    }
    catch { $_.Exception.Message }
    if ($message -notlike "*$Expected*" -or $fixture.Changes.Count -ne $count) { throw "Unexpected rejection for $Operation. $message" }
}

Set-Alias -Name Invoke-WebRequest -Value Invoke-FixtureMigrationHttp -Scope Script
try {
    $repoRoot = Split-Path $PSScriptRoot -Parent
    $entry = Join-Path $fixture.Root 'Move-AzureReportingToFlex.ps1'
    $fixture.Deployed = Join-Path $fixture.Root 'deployed.zip'
    New-Item -ItemType Directory -Path (Join-Path $fixture.Root 'azure/function-app/ExportAndGenerate') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $repoRoot 'Move-AzureReportingToFlex.ps1') -Destination $entry
    Copy-Item -LiteralPath (Join-Path $repoRoot 'azure/PublisherOperations.ps1') -Destination (Join-Path $fixture.Root 'azure')
    Copy-Item -LiteralPath (Join-Path $repoRoot 'azure/function-app/ExportAndGenerate/function.json') -Destination (Join-Path $fixture.Root 'azure/function-app/ExportAndGenerate')
    Set-Content -LiteralPath (Join-Path $fixture.Root 'azure/function-app/ExportAndGenerate/run.ps1') '# Synthetic'
    Set-Content -LiteralPath (Join-Path $fixture.Root 'Setup-AzureResources.ps1') @'
[CmdletBinding(SupportsShouldProcess)]
param($SubscriptionId, $ComputeType, [switch]$VerifyDashboardOnly, $StorageAccountName, $DashboardDeliveryMode, $ValidationNotBefore)
if (-not $VerifyDashboardOnly -or -not $ValidationNotBefore -or $WhatIfPreference) { throw 'Unexpected verifier invocation.' }
$fixture.ArtifactVerifications++
'@
    $journal = Join-Path $fixture.Root 'migration.json'
    $baseArguments = @{
        SubscriptionId = $fixture.Subscription; ResourceGroupName = $fixture.Group
        LegacyApp = 'old-report'; FlexApp = 'new-report'; StatePath = $journal
    }
    $preview = (& $entry @baseArguments -Action Stage -WhatIf *>&1) -join "`n"
    if ($preview -notlike "*$($fixture.Schedule)*" -or $preview -like '*private-setting*' -or
        (Test-Path -LiteralPath $journal) -or $fixture.Changes.Count) { throw 'Stage WhatIf changed state or hid the schedule.' }
    $stage = & $entry @baseArguments -Action Stage -Confirm:$false 6>$null
    if ($stage.Status -ne 'Staged' -or $fixture.Apps['new-report'].Schedule -ne $fixture.Schedule -or
        -not $fixture.Apps['new-report'].Disabled -or $fixture.Changes.Count -ne 1) { throw 'Stage lost the existing schedule or timer fence.' }
    $fixture.AmbiguousDeployment = $true
    Assert-FixtureRejection Cutover 'Multiple deployment state blobs'
    $fixture.AmbiguousDeployment = $false
    $fixture.ForeignPackagePath = $true
    Assert-FixtureRejection Cutover 'unsupported package name'
    $fixture.ForeignPackagePath = $false
    Assert-FixtureRejection Cutover 'No current, successful dashboard publication'
    $fixture.Databases.stagestore.functionAppName = 'new-report'
    $runtimeHash = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).StagedRuntimeSha256
    $fixture.Databases.stagestore.functionRuntimeSha256 = 'a' * 64
    Assert-FixtureRejection Cutover 'No current, successful dashboard publication'
    $fixture.Databases.stagestore.functionRuntimeSha256 = $runtimeHash
    $fixture.Databases.stagestore.startedOnUtc = [datetimeoffset]::UtcNow.AddSeconds(1).ToString('o')
    $fixture.Drift = $true
    Assert-FixtureRejection Cutover 'differs between source and staging'
    $fixture.Drift = $false
    $fixture.Databases.stagestore.includeAdvancedHunting = $false
    Assert-FixtureRejection Cutover 'No current, successful dashboard publication'
    $fixture.Databases.stagestore.includeAdvancedHunting = $true
    $fixture.Locked = $true
    Assert-FixtureRejection Cutover 'lease state is unavailable or active'
    $fixture.Locked = $false
    $priorVerifications = $fixture.ArtifactVerifications
    $fixture.Databases.reportstore.status = 'running'
    $fixture.OldPublicationFinishesNextRead = $true
    & $entry @baseArguments -Action Cutover -WhatIf 6>$null
    if ($fixture.ArtifactVerifications -ne ($priorVerifications + 1) -or $fixture.Changes.Count -ne 1) {
        throw 'Cutover preview did not exercise local artifact verification safely.'
    }
    $fixture.RaceLegacyStop = $true
    $interrupted = try { & $entry @baseArguments -Action Cutover -Confirm:$false 6>$null; '' } catch { $_.Exception.Message }
    if ($interrupted -notlike '*no successful terminal status*' -or -not $fixture.Apps['new-report'].Disabled -or
        $fixture.Apps['old-report'].State -ne 'Stopped' -or -not $fixture.Apps['old-report'].Disabled) {
        throw "Cutover did not stop safely when the legacy timer fired during shutdown. $interrupted"
    }
    $fixture.RaceLegacyStop = $false
    $switched = & $entry @baseArguments -Action Cutover -RecoverStalledSource -Confirm:$false 6>$null
    if ($switched.Status -ne 'Active' -or -not $fixture.Apps['old-report'].Disabled -or $fixture.Apps['old-report'].State -ne 'Stopped' -or
        $fixture.Apps['new-report'].Disabled -or $fixture.Apps['new-report'].Store -ne 'reportstore' -or
        ($fixture.Changes -join ',') -ne 'deploy:new-report,lock,stop:old-report,timer:old-report:true,timer:new-report:true,timer:new-report:false') {
        throw 'Cutover did not preserve exclusive publishing and expected operation order.'
    }
    Assert-FixtureRejection Verify 'No current, successful dashboard publication'
    $fixture.Remove('PublishedRun')
    $fixture.Databases.reportstore.status = 'succeeded'
    $fixture.Databases.reportstore.functionAppName = 'new-report'
    $fixture.Databases.reportstore.functionRuntimeSha256 = $runtimeHash
    $fixture.Databases.reportstore.startedOnUtc = [datetimeoffset]::UtcNow.AddSeconds(1).ToString('o')
    $verified = & $entry @baseArguments -Action Verify 6>$null
    if ($verified.Status -ne 'Verified') { throw 'The completed Flex report did not verify.' }
    $fixture.Locked = $true
    Assert-FixtureRejection Rollback 'lease state is unavailable or active'
    $fixture.Locked = $false
    # The next Flex invocation fails before replacing the last committed publication.
    $fixture.PublishedRun = $fixture.Databases.reportstore.runId
    $fixture.PublishedArtifacts = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json -AsHashtable).LegacyArtifactHashes
    $fixture.Databases.reportstore.runId = 'b' * 32
    $fixture.Databases.reportstore.status = 'failed'
    $fixture.Databases.reportstore.Remove('artifactSha256')
    Assert-FixtureRejection Rollback 'no successful terminal status'
    $fixture.ChangeWhenFlexStops = $true
    $unchanged = $fixture.Databases.reportstore.updatedOnUtc
    $failure = try {
        & $entry @baseArguments -Action Rollback -RecoverStalledFlex -Confirm:$false 6>$null
        ''
    }
    catch { $_.Exception.Message }
    if ($failure -notlike '*Publication changed during Flex shutdown*' -or -not $fixture.Apps['old-report'].Disabled) {
        throw "Rollback did not detect a post-stop write. $failure"
    }
    Assert-FixtureRejection Rollback 'Publication changed after rollback started'
    $fixture.ChangeWhenFlexStops = $false
    $fixture.Databases.reportstore.updatedOnUtc = $unchanged
    $rolled = & $entry @baseArguments -Action Rollback -Confirm:$false 6>$null
    if ($rolled.Status -ne 'RolledBack' -or $fixture.Apps['old-report'].Disabled -or $fixture.Apps['old-report'].State -ne 'Running' -or
        -not $fixture.Apps['new-report'].Disabled -or $fixture.Apps['new-report'].State -ne 'Stopped' -or $fixture.Lock) {
        throw 'Rollback did not restore exclusive legacy publishing and release the lock.'
    }
    Write-Output 'Azure migration Stage, Cutover, Verify, failed-run recovery, interrupted rollback, WhatIf and pre-write guards passed.'
}
finally {
    if (Test-Path -LiteralPath $fixture.Root) { Remove-Item -LiteralPath $fixture.Root -Recurse -Force }
}
