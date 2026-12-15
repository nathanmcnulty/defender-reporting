#Requires -Version 7.6

[CmdletBinding(DefaultParameterSetName = 'ExistingAzContext')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'GitHubOidc')]
    [ValidateNotNullOrEmpty()]
    [string]$AzureClientId,

    [Parameter(Mandatory = $true, ParameterSetName = 'GitHubOidc')]
    [ValidateNotNullOrEmpty()]
    [string]$AzureTenantId,

    [Parameter(Mandatory = $true, ParameterSetName = 'ExistingAzContext')]
    [switch]$UseExistingAzContext,

    [Parameter(Mandatory = $false)]
    [string]$ExportsPath,

    [Parameter(Mandatory = $false)]
    [string]$DashboardPath,

    [Parameter(Mandatory = $false)]
    [string]$ValidationOutputPath,

    [Parameter(Mandatory = $false)]
    [string]$ManifestOutputPath,

    [Parameter(Mandatory = $false)]
    [switch]$UseRepositoryOutputPaths,

    [Parameter(Mandatory = $false)]
    [switch]$SkipAdvancedHunting
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$defaultOutputRoot = Join-Path $repoRoot '.local\local-reports\live-dashboard-dry-run'

function Resolve-RepoPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    return [System.IO.Path]::GetFullPath((Join-Path $repoRoot $Path))
}

if ($UseRepositoryOutputPaths) {
    if (-not $PSBoundParameters.ContainsKey('ExportsPath')) {
        $ExportsPath = Join-Path $repoRoot 'exports'
    }

    if (-not $PSBoundParameters.ContainsKey('DashboardPath')) {
        $DashboardPath = Join-Path $repoRoot 'VulnerabilityDashboard.html'
    }

    if (-not $PSBoundParameters.ContainsKey('ValidationOutputPath')) {
        $ValidationOutputPath = Join-Path $repoRoot 'dashboard-audit.json'
    }

    if (-not $PSBoundParameters.ContainsKey('ManifestOutputPath')) {
        $ManifestOutputPath = Join-Path $repoRoot 'dashboard-live-run-manifest.json'
    }
}
else {
    if (-not $PSBoundParameters.ContainsKey('ExportsPath')) {
        $ExportsPath = Join-Path $defaultOutputRoot 'exports'
    }

    if (-not $PSBoundParameters.ContainsKey('DashboardPath')) {
        $DashboardPath = Join-Path $defaultOutputRoot 'VulnerabilityDashboard.html'
    }

    if (-not $PSBoundParameters.ContainsKey('ValidationOutputPath')) {
        $ValidationOutputPath = Join-Path $defaultOutputRoot 'dashboard-audit.json'
    }

    if (-not $PSBoundParameters.ContainsKey('ManifestOutputPath')) {
        $ManifestOutputPath = Join-Path $defaultOutputRoot 'dashboard-live-run-manifest.json'
    }
}

$ExportsPath = Resolve-RepoPath -Path $ExportsPath
$DashboardPath = Resolve-RepoPath -Path $DashboardPath
$ValidationOutputPath = Resolve-RepoPath -Path $ValidationOutputPath
$ManifestOutputPath = Resolve-RepoPath -Path $ManifestOutputPath

function Initialize-ParentDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $parentPath = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrWhiteSpace($parentPath) -and -not (Test-Path -LiteralPath $parentPath -PathType Container)) {
        New-Item -Path $parentPath -ItemType Directory -Force | Out-Null
    }
}

function Resolve-AzureTenantId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$TenantIdentifier
    )

    $tenantGuid = [guid]::Empty
    if ([guid]::TryParse($TenantIdentifier, [ref]$tenantGuid)) {
        return $tenantGuid.Guid
    }

    $openidConfigUri = "https://login.microsoftonline.com/$TenantIdentifier/v2.0/.well-known/openid-configuration"
    $openidConfig = Invoke-RestMethod -Uri $openidConfigUri -ErrorAction Stop
    $issuer = [string]$openidConfig.issuer
    $issuerMatch = [regex]::Match($issuer, 'https://login\.microsoftonline\.com/(?<tenantId>[0-9a-fA-F-]{36})/v2\.0/?$')
    if (-not $issuerMatch.Success) {
        throw "Unable to resolve tenant identifier '$TenantIdentifier' to a tenant id from issuer '$issuer'."
    }

    return $issuerMatch.Groups['tenantId'].Value
}

function Test-LastExitCodeFailed {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $exitCode = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction Ignore
    return ($null -ne $exitCode -and [int]$exitCode.Value -ne 0)
}

function Reset-LastExitCode {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal helper only resets the session LASTEXITCODE used by wrapper checks.')]
    [CmdletBinding()]
    param()

    Set-Variable -Name LASTEXITCODE -Scope Global -Value 0
}

function Connect-GitHubActionsFederatedAzAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ClientId,

        [Parameter(Mandatory = $true)]
        [string]$TenantId
    )

    if (-not (Get-Command -Name Connect-AzAccount -ErrorAction Ignore)) {
        throw 'Connect-AzAccount is not available. Install Az.Accounts before running this script.'
    }

    if ([string]::IsNullOrWhiteSpace($env:ACTIONS_ID_TOKEN_REQUEST_TOKEN) -or [string]::IsNullOrWhiteSpace($env:ACTIONS_ID_TOKEN_REQUEST_URL)) {
        throw 'GitHub Actions OIDC environment variables are not available.'
    }

    Write-Output 'Connecting to Azure using GitHub Actions federated credentials...'
    $resolvedTenantId = Resolve-AzureTenantId -TenantIdentifier $TenantId
    $tokenResponse = Invoke-RestMethod -Uri ($env:ACTIONS_ID_TOKEN_REQUEST_URL + '&audience=api://AzureADTokenExchange') -Headers @{ Authorization = "Bearer $($env:ACTIONS_ID_TOKEN_REQUEST_TOKEN)" }
    Connect-AzAccount -ServicePrincipal -ApplicationId $ClientId -Tenant $resolvedTenantId -FederatedToken $tokenResponse.value | Out-Null
}

function Assert-AzContextAvailable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ExpectedTenantId
    )

    if (-not (Get-Command -Name Get-AzContext -ErrorAction Ignore)) {
        throw 'Get-AzContext is not available. Install Az.Accounts before running this script.'
    }

    $context = Get-AzContext
    if ($null -eq $context -or $null -eq $context.Account) {
        throw 'No Azure context is available. Run Connect-AzAccount first or use the GitHub OIDC parameter set.'
    }

    if ($ExpectedTenantId -and [string]$context.Tenant.Id -ine $ExpectedTenantId) {
        throw 'The Azure context does not match the configured owner demo tenant.'
    }
}

function Get-OwnerDemoTenantId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$Repository,
        [string]$AuthenticationMode,
        [string]$TenantId
    )

    if ($Repository -cne 'nathanmcnulty/defender-reporting') { return $null }
    $tenantGuid = [guid]::Empty
    if ($AuthenticationMode -ne 'GitHubOidc' -or
        -not [guid]::TryParse($TenantId, [ref]$tenantGuid) -or $tenantGuid -eq [guid]::Empty) {
        throw 'Owner demo runs require GitHub OIDC and an explicit configured tenant GUID.'
    }
    return $tenantGuid.Guid
}

function Get-DefenderApiAccessToken {
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$ResourceUrl = 'https://api.securitycenter.microsoft.com')

    Write-Verbose "Getting access token for $ResourceUrl..."

    $tokenParameters = @{ ResourceUrl = $ResourceUrl; AsSecureString = $true; ErrorAction = 'Stop' }
    if ($Script:RequiredDefenderTenantId) {
        Assert-AzContextAvailable -ExpectedTenantId $Script:RequiredDefenderTenantId
        $tokenParameters.TenantId = $Script:RequiredDefenderTenantId
    }

    if (Get-Command -Name Get-AzAccessToken -ErrorAction Ignore) {
        try {
            $tokenResponse = Get-AzAccessToken @tokenParameters
            if ($Script:RequiredDefenderTenantId -and
                ([string]$tokenResponse.TenantId -ine $Script:RequiredDefenderTenantId -or $tokenResponse.Token.Length -eq 0)) {
                throw 'The API token tenant is unproven or mismatched.'
            }
            $secureStringPointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($tokenResponse.Token)
            try {
                return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($secureStringPointer)
            }
            finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secureStringPointer)
            }
        }
        catch {
            if ($Script:RequiredDefenderTenantId) {
                throw "Owner demo token acquisition failed for $ResourceUrl. Azure CLI fallback is disabled."
            }
            Write-Warning ("Get-AzAccessToken failed for {0}. Trying Azure CLI if available. {1}" -f $ResourceUrl, $_.Exception.Message)
        }
    }

    if ($Script:RequiredDefenderTenantId) {
        throw 'Owner demo runs require a tenant-bound Az token; Azure CLI fallback is disabled.'
    }

    $azCommand = Get-Command -Name 'az' -ErrorAction Ignore
    if ($null -eq $azCommand) {
        throw "Could not acquire a token for $ResourceUrl through Az PowerShell or Azure CLI."
    }

    $token = & $azCommand.Source account get-access-token --resource $ResourceUrl --query accessToken --output tsv --only-show-errors
    $token = [string]$token
    if ($null -ne $token) {
        $token = $token.Trim()
    }

    if ([string]::IsNullOrWhiteSpace($token)) {
        throw "Azure CLI did not return a token for $ResourceUrl."
    }

    return $token
}

function Get-OutputFileDetail {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }

    $item = Get-Item -LiteralPath $Path
    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    return [PSCustomObject]@{
        path = $item.FullName
        length = [int64]$item.Length
        sha256 = $hash.Hash
        lastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('o')
    }
}

$Script:RequiredDefenderTenantId = Get-OwnerDemoTenantId -Repository $env:GITHUB_REPOSITORY -AuthenticationMode $PSCmdlet.ParameterSetName -TenantId $AzureTenantId

Initialize-ParentDirectory -Path (Join-Path $ExportsPath 'placeholder.txt')
Initialize-ParentDirectory -Path $DashboardPath
Initialize-ParentDirectory -Path $ValidationOutputPath
Initialize-ParentDirectory -Path $ManifestOutputPath

switch ($PSCmdlet.ParameterSetName) {
    'GitHubOidc' {
        Connect-GitHubActionsFederatedAzAccount -ClientId $AzureClientId -TenantId $AzureTenantId
    }
    'ExistingAzContext' {
        $null = $UseExistingAzContext
        Assert-AzContextAvailable
    }
}

$accessToken = Get-DefenderApiAccessToken
$hunting = @{}
if (-not $SkipAdvancedHunting) {
    $hunting.GraphAccessToken = Get-DefenderApiAccessToken -ResourceUrl 'https://graph.microsoft.com'
    $hunting.IncludeAdvancedHunting = $true
}

Write-Output 'Refreshing Defender exports...'
Reset-LastExitCode
& (Join-Path $repoRoot 'Invoke-VulnerabilityExport.ps1') -AccessToken $accessToken -OutputPath $ExportsPath @hunting
if (Test-LastExitCodeFailed) {
    throw 'Invoke-VulnerabilityExport.ps1 failed.'
}

Write-Output 'Generating and validating dashboard output...'
Reset-LastExitCode
& (Join-Path $repoRoot 'Generate-VulnerabilityDashboard.ps1') -DirectoryPath $ExportsPath -OutputPath $DashboardPath -ExportMachineData:$false -Validate -ValidationOutputPath $ValidationOutputPath
if (Test-LastExitCodeFailed) {
    throw 'Generate-VulnerabilityDashboard.ps1 failed.'
}

if (-not (Test-Path -LiteralPath $DashboardPath -PathType Leaf)) {
    throw "Dashboard output was not created at '$DashboardPath'."
}

if (-not (Test-Path -LiteralPath $ValidationOutputPath -PathType Leaf)) {
    throw "Validation audit was not created at '$ValidationOutputPath'."
}

$exportFiles = @(
    Get-ChildItem -Path $ExportsPath -File -ErrorAction Stop |
        Sort-Object Name |
        ForEach-Object {
            Get-OutputFileDetail -Path $_.FullName
        }
)

$manifest = [ordered]@{
    generatedAtUtc = [datetime]::UtcNow.ToString('o')
    authenticationMode = $PSCmdlet.ParameterSetName
    includeAdvancedHunting = (-not $SkipAdvancedHunting)
    exportsPath = (Get-Item -LiteralPath $ExportsPath).FullName
    dashboardPath = $DashboardPath
    validationOutputPath = $ValidationOutputPath
    files = [ordered]@{
        dashboard = Get-OutputFileDetail -Path $DashboardPath
        validationAudit = Get-OutputFileDetail -Path $ValidationOutputPath
        exports = $exportFiles
    }
}

[System.IO.File]::WriteAllText(
    $ManifestOutputPath,
    ($manifest | ConvertTo-Json -Depth 8),
    [System.Text.UTF8Encoding]::new($true)
)

Write-Output "Live dashboard dry run completed successfully. Manifest written to $ManifestOutputPath"
