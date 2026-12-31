#Requires -Version 7.6
# Shared by setup and in-place updates. Never put ARM response bodies, app
# settings or connection strings in the plan, CLI arguments or rollback files.
function Invoke-FlexArm {
    param([securestring]$Token, [string]$Path, [string]$Method = 'GET', [string]$Payload,
        [switch]$AllowMissing, [switch]$CreateOnly)

    if ($Method -eq 'PUT' -and $WhatIfPreference) { throw 'Cannot write during monitoring preview.' }
    $request = @{
        Uri = "https://management.azure.com$Path"
        Authentication = 'Bearer'
        Token = $Token
        Method = $Method
        MaximumRedirection = 0
        ConnectionTimeoutSeconds = 15
        OperationTimeoutSeconds = 120
        SkipHttpErrorCheck = $true
        ErrorAction = 'Stop'
        Verbose = $false
        Debug = $false
    }
    if ($Payload) { $request.Body = $Payload; $request.ContentType = 'application/json' }
    if ($CreateOnly) { $request.Headers = @{ 'If-None-Match' = '*' } }
    try { $response = Invoke-WebRequest @request }
    catch { throw "Flex ARM $Method failed for $Path. Check access and resource state before retrying." }
    if ($AllowMissing -and $response.StatusCode -eq 404) { return }
    if ($response.StatusCode -notin 200, 201, 202, 204) {
        throw "Flex ARM $Method failed for $Path (HTTP $($response.StatusCode))."
    }
    if ($Method -eq 'PUT') { return }
    try {
        $result = ConvertFrom-Json -InputObject $response.Content -AsHashtable -DateKind String
        if ($result['properties'] -isnot [Collections.IDictionary]) { throw 'Invalid ARM response.' }
        # ARM providers vary property casing. Preserve the original case of app setting names.
        if ($Method -eq 'GET') {
            $result['properties'] = [hashtable]::new($result['properties'], [StringComparer]::OrdinalIgnoreCase)
        }
        return $result
    }
    catch { throw "Invalid Flex ARM response for $Path." }
}

function Get-FlexAppSettingMap {
    param([string]$SiteId, [securestring]$Token)
    $result = Invoke-FlexArm -Token $Token -Path "$SiteId/config/appsettings/list?api-version=2024-04-01" -Method POST
    $settings = $result['properties']
    foreach ($value in $settings.psbase.Values) {
        if ($value -isnot [string]) { throw 'Incomplete Function app settings. Refusing to replace them.' }
    }
    return $settings
}

function Test-FlexMonitoringConfigured {
    param([Collections.IDictionary]$Settings)
    # Include legacy instrumentation and Key Vault references. Never overwrite
    # an operator-owned setting, even an empty one.
    foreach ($key in 'APPLICATIONINSIGHTS_CONNECTION_STRING', 'APPINSIGHTS_INSTRUMENTATIONKEY', 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING') {
        if ($Settings.psbase.Keys -contains $key) { return $true }
    }
    return $false
}

function Get-FlexMonitoringPlan {
    param([string]$SiteId, [string]$Location, [securestring]$Token, [bool]$Configured, [switch]$Skip)
    $name = ($SiteId -split '/')[-1]
    if ($Skip -or $Configured) {
        $action = if ($Skip) { 'Skipped' } else { 'Preserve existing settings' }
        Write-Host "$name monitoring: $action"
        return
    }
    if (-not $Location -or $SiteId -notmatch '\A(/subscriptions/[^/]+/resourceGroups/[^/]+/providers)/Microsoft\.Web/sites/[a-z0-9-]{2,60}\z') {
        throw 'Cannot determine the Function app scope and location for monitoring.'
    }
    $providers = $Matches[1]
    $workspaceId = "$providers/Microsoft.OperationalInsights/workspaces/$name-la"
    $componentId = "$providers/Microsoft.Insights/components/$name-ai"
    $workspacePath = "${workspaceId}?api-version=2023-09-01"
    $componentPath = "${componentId}?api-version=2020-02-02"
    $workspace = Invoke-FlexArm -Token $Token -Path $workspacePath -AllowMissing
    $component = Invoke-FlexArm -Token $Token -Path $componentPath -AllowMissing
    if ($workspace -and ($workspace['id'] -ne $workspaceId -or $workspace.properties['provisioningState'] -ne 'Succeeded')) {
        throw "Check workspace $name-la before configuring monitoring."
    }
    if ($component -and (-not $workspace -or $component['id'] -ne $componentId -or
        $component.properties['WorkspaceResourceId'] -ne $workspaceId -or $component.properties['DisableLocalAuth'] -or
        [string]::IsNullOrWhiteSpace($component.properties['ConnectionString']))) {
        throw "Incompatible Application Insights component $name-ai. Configure monitoring manually or use -SkipFunctionMonitoring."
    }
    $workspaceAction = if ($workspace) { 'Reuse' } else { 'Create' }
    $componentAction = if ($component) { 'Reuse' } else { 'Create' }
    Write-Host "$name monitoring ($Location): $workspaceAction Log Analytics $name-la, $componentAction Application Insights $name-ai, add APPLICATIONINSIGHTS_CONNECTION_STRING. Ingestion and retention can incur charges."
    @{
        SiteId = $SiteId
        Location = $Location
        WorkspaceId = $workspaceId
        WorkspacePath = $workspacePath
        ComponentPath = $componentPath
        CreateWorkspace = -not $workspace
        CreateComponent = -not $component
        AddSetting = 'APPLICATIONINSIGHTS_CONNECTION_STRING'
    }
}

function Initialize-FlexMonitoringResource {
    param([string]$Path, [securestring]$Token, [bool]$Create, [hashtable]$Body)
    $id = $Path.Split('?')[0]
    # Components API 2020-02-02 rejects If-None-Match. Keep the last
    # absence check adjacent to the single PUT and verify the result below.
    $isComponent = $id -match '/providers/Microsoft\.Insights/components/[^/]+$'
    $resource = Invoke-FlexArm -Token $Token -Path $Path -AllowMissing
    if ($Create -ne ($null -eq $resource)) { throw "Monitoring plan changed for $Path. Rerun discovery." }
    if ($Create) {
        Invoke-FlexArm -Token $Token -Path $Path -Method PUT -Payload ($Body | ConvertTo-Json -Depth 6) -CreateOnly:(-not $isComponent)
    }
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ($Create) { $resource = Invoke-FlexArm -Token $Token -Path $Path -AllowMissing }
        if ($resource) {
            $state = $resource.properties['provisioningState']
            if ($resource['id'] -ne $id -or $state -in 'Failed','Canceled','Deleting') { break }
            if ($Body['kind'] -eq 'web') {
                if (-not [string]::IsNullOrWhiteSpace($resource.properties['ConnectionString']) -and $resource.properties['WorkspaceResourceId'] -eq $Body.properties.WorkspaceResourceId -and
                    -not $resource.properties['DisableLocalAuth']) { return $resource }
            }
            elseif ($state -eq 'Succeeded') { return $resource }
        }
        if (-not $Create) { break }
        Start-Sleep -Seconds 5
    }
    throw "Could not verify monitoring resource $id."
}

function Write-FlexAppSettingMap {
    param([string]$SiteId, [securestring]$Token, [Collections.IDictionary]$Settings)
    $payload = @{ properties = $Settings } | ConvertTo-Json -Depth 4 -Compress
    Invoke-FlexArm -Token $Token -Path "$SiteId/config/appsettings?api-version=2024-04-01" -Method PUT -Payload $payload
    $actual = Get-FlexAppSettingMap -SiteId $SiteId -Token $Token
    foreach ($key in $Settings.psbase.Keys) {
        if (-not $actual.Contains($key) -or $actual[$key] -cne $Settings[$key]) {
            throw 'Function app settings did not verify. Inspect the app before retrying.'
        }
    }
    if ($actual.psbase.Count -ne $Settings.psbase.Count) { throw 'Unexpected Function app settings after monitoring change.' }
}

function Enable-FlexMonitoring {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Both entry points confirm the plan before applying it.')]
    [CmdletBinding()]
    param([hashtable]$Plan, [securestring]$Token, [Collections.Generic.List[object]]$Changes)
    $before = Get-FlexAppSettingMap -SiteId $Plan.SiteId -Token $Token
    if (-not $before['STORAGE_ACCOUNT_NAME'] -or (Test-FlexMonitoringConfigured $before)) {
        throw 'Function monitoring or reporting settings changed. Rerun discovery.'
    }
    $tags = @{ workload = 'defender-reporting' }
    $null = Initialize-FlexMonitoringResource -Token $Token -Path $Plan.WorkspacePath -Create $Plan.CreateWorkspace -Body @{
        location = $Plan.Location; tags = $tags; properties = @{ sku = @{ name = 'PerGB2018' } }
    }
    $component = Initialize-FlexMonitoringResource -Token $Token -Path $Plan.ComponentPath -Create $Plan.CreateComponent -Body @{
        location = $Plan.Location; tags = $tags; kind = 'web'
        properties = @{ Application_Type = 'web'; WorkspaceResourceId = $Plan.WorkspaceId }
    }
    # ARM replaces the entire dictionary. Merge against a fresh read, then
    # verify every setting. Record intent before PUT in case its reply is lost.
    $settings = Get-FlexAppSettingMap -SiteId $Plan.SiteId -Token $Token
    if ($settings['STORAGE_ACCOUNT_NAME'] -cne $before['STORAGE_ACCOUNT_NAME'] -or (Test-FlexMonitoringConfigured $settings)) {
        throw 'Function monitoring or reporting settings changed. Rerun discovery.'
    }
    $connection = $component.properties['ConnectionString']
    $settings[$Plan.AddSetting] = $connection
    $Changes.Add(@{ SiteId = $Plan.SiteId; Key = $Plan.AddSetting; Value = $connection })
    Write-FlexAppSettingMap -SiteId $Plan.SiteId -Token $Token -Settings $settings
}

function Undo-FlexMonitoring {
    param([object[]]$Changes, [securestring]$Token)
    foreach ($change in $Changes) {
        try {
            $settings = Get-FlexAppSettingMap -SiteId $change.SiteId -Token $Token
            if (-not $settings.Contains($change.Key)) { continue }
            if ($settings[$change.Key] -cne $change.Value) { throw 'Monitoring changed.' }
            $settings.Remove($change.Key)
            Write-FlexAppSettingMap -SiteId $change.SiteId -Token $Token -Settings $settings
            Write-Host "Removed the added monitoring setting from $($change.SiteId)."
        }
        catch { Write-Warning "Could not safely undo monitoring for $($change.SiteId). Inspect the setting manually." }
    }
    Write-Warning 'Monitoring resources are retained. Review newly created resources before deleting anything.'
}
