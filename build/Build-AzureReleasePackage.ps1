#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [string]$ReleaseVersion
)

. (Join-Path -Path $PSScriptRoot -ChildPath 'private\AzureArtifactBuildTools.ps1')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$buildRoot = $PSScriptRoot
$repoRoot = Split-Path -Path $buildRoot -Parent
$azureBuildContext = Get-AzureArtifactBuildContext -BuildScriptRoot (Join-Path $buildRoot 'azure')
$azureProvisioningSourcePath = Join-Path $repoRoot 'src\powershell\Provisioning\Azure\AzureProvisioning.ps1'
$templatePublisherPath = Join-Path $repoRoot 'azure\Upload-Templates.ps1'

if (-not $PSBoundParameters.ContainsKey('OutputPath')) {
    $defaultName = 'Azure-' + ([datetime]::UtcNow).ToString('yyMMdd') + '.zip'
    $OutputPath = Join-Path $repoRoot ('.local\local-reports\azure-release-package\' + $defaultName)
}

Write-Output 'Building Azure runbook artifact...'
& (Join-Path $buildRoot 'azure\Build-Runbook.ps1')

Write-Output 'Building Azure Function App artifact...'
$functionAppArtifactState = Initialize-AzureFunctionAppArtifactState -BuildContext $azureBuildContext

Write-Output 'Building Azure template publisher artifact...'
& (Join-Path $buildRoot 'azure\Build-TemplatePublisher.ps1')

$guides = 'azure-update.md', 'azure-setup.md', 'export-generation-publication.md'
$requiredLeafPaths = @(
    Join-Path $repoRoot 'Setup-AzureResources.ps1'
    Join-Path $repoRoot 'Update-AzureResources.ps1'
    Join-Path $repoRoot 'Move-AzureReportingToFlex.ps1'
    foreach ($guide in $guides) { Join-Path $repoRoot "docs/$guide" }
    Join-Path $repoRoot 'azure\Invoke-DashboardPipeline.ps1'
    $templatePublisherPath
    Join-Path $repoRoot 'azure\function-app\ExportAndGenerate\run.ps1'
    $azureProvisioningSourcePath
)

foreach ($path in $requiredLeafPaths) {
    Assert-BuildPath -Path $path -PathType Leaf
}

$requiredContainerPaths = @(
    Join-Path $repoRoot 'templates'
    Join-Path $repoRoot 'azure'
    Join-Path $repoRoot 'azure\function-app\Modules\Az.Accounts'
)

foreach ($path in $requiredContainerPaths) {
    Assert-BuildPath -Path $path -PathType Container
}

$sharedHelpersFingerprint = Read-PowerShellArtifactEmbeddedFingerprint -Path $azureBuildContext.SharedHelpersPath
if ([string]::IsNullOrWhiteSpace($sharedHelpersFingerprint)) {
    throw "Generated shared helpers '$($azureBuildContext.SharedHelpersPath)' are missing fingerprint metadata."
}
$runbookFingerprintState = Assert-AzureArtifactFingerprint -ArtifactPath $azureBuildContext.RunbookOutputPath -ExpectedFingerprint $sharedHelpersFingerprint -ArtifactDescription 'Azure Automation runbook artifact'
$functionAppEntryPointPath = $functionAppArtifactState.EntryPointPath
$functionAppFingerprintState = $functionAppArtifactState.EntryPointFingerprintState
$stagedModuleSummary = $functionAppArtifactState.ModuleSummary
$templatePublisherFingerprint = Read-PowerShellArtifactEmbeddedFingerprint -Path $templatePublisherPath
if ([string]::IsNullOrWhiteSpace($templatePublisherFingerprint)) {
    throw "Generated Azure template publisher '$templatePublisherPath' is missing fingerprint metadata."
}

Initialize-ParentDirectory -Path $OutputPath
if (Test-Path -LiteralPath $OutputPath -PathType Leaf) {
    Remove-Item -LiteralPath $OutputPath -Force
}

$packageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('azure-release-package-' + [guid]::NewGuid().ToString('N'))
$stagingRoot = Join-Path $packageRoot 'payload'

try {
    New-Item -Path $stagingRoot -ItemType Directory -Force | Out-Null
    foreach ($entryPoint in 'Setup-AzureResources.ps1', 'Update-AzureResources.ps1', 'Move-AzureReportingToFlex.ps1') {
        Copy-Item -LiteralPath (Join-Path $repoRoot $entryPoint) -Destination $stagingRoot -Force
    }
    $stagedDocs = Join-Path $stagingRoot 'docs'
    New-Item -ItemType Directory -Path $stagedDocs | Out-Null
    foreach ($guide in $guides) {
        Copy-Item -LiteralPath (Join-Path $repoRoot "docs/$guide") -Destination $stagedDocs
    }
    Copy-Item -Path (Join-Path $repoRoot 'templates') -Destination $stagingRoot -Recurse -Force
    Copy-Item -Path (Join-Path $repoRoot 'azure') -Destination $stagingRoot -Recurse -Force

    if ($ReleaseVersion) {
        Set-Content -LiteralPath (Join-Path $stagingRoot 'azure/release-version.txt') -Value $ReleaseVersion -Encoding utf8
    }

    $stagedProvisioningHelperPath = Join-Path $stagingRoot 'azure\AzureProvisioning.ps1'
    Copy-Item -Path $azureProvisioningSourcePath -Destination $stagedProvisioningHelperPath -Force
    Assert-BuildPath -Path $stagedProvisioningHelperPath -PathType Leaf
    Copy-Item -LiteralPath $azureBuildContext.SharedHelpersPath -Destination (Join-Path $stagingRoot 'azure\shared-helpers.ps1') -Force

    $stagedTemplatePublisherPath = Join-Path $stagingRoot 'azure\Upload-Templates.ps1'
    Assert-BuildPath -Path $stagedTemplatePublisherPath -PathType Leaf
    Write-Output 'Smoke-testing the staged Azure template publisher...'
    & $stagedTemplatePublisherPath -StorageAccountName 'validationstorageaccount' -WhatIf

    Compress-Archive -Path (Join-Path $stagingRoot '*') -DestinationPath $OutputPath -Force
}
finally {
    if (Test-Path -LiteralPath $packageRoot) {
        Remove-Item -LiteralPath $packageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$outputItem = Get-Item -LiteralPath $OutputPath
$manifestPath = Get-AzurePackageManifestPath -PackagePath $OutputPath
$packageManifest = [PSCustomObject]@{
    generatedOnUtc = [datetime]::UtcNow.ToString('o')
    releaseVersion = $ReleaseVersion
    packagePath = $outputItem.FullName
    packageSha256 = Get-FileContentSha256Hex -Path $outputItem.FullName
    packageSizeBytes = $outputItem.Length
    sharedHelpersFingerprint = $sharedHelpersFingerprint
    runbookFingerprint = $runbookFingerprintState.Fingerprint
    functionAppFingerprint = $functionAppFingerprintState.Fingerprint
    templatePublisherFingerprint = $templatePublisherFingerprint
    stagedAzAccountsModule = [PSCustomObject]@{
        version = $stagedModuleSummary.ModuleVersion
        bundledVersions = @($stagedModuleSummary.BundledVersions)
        fileCount = $stagedModuleSummary.FileCount
        manifestPath = $stagedModuleSummary.ManifestDisplayPath
        manifestPaths = @($stagedModuleSummary.BundledManifestPaths)
    }
    payloadFiles = @(
        [PSCustomObject]@{
            path = 'Move-AzureReportingToFlex.ps1'
            sha256 = Get-FileContentSha256Hex -Path (Join-Path $repoRoot 'Move-AzureReportingToFlex.ps1')
        }
        [PSCustomObject]@{
            path = 'Update-AzureResources.ps1'
            sha256 = Get-FileContentSha256Hex -Path (Join-Path $repoRoot 'Update-AzureResources.ps1')
        }
        [PSCustomObject]@{
            path = 'Setup-AzureResources.ps1'
            sha256 = Get-FileContentSha256Hex -Path (Join-Path $repoRoot 'Setup-AzureResources.ps1')
        }
        [PSCustomObject]@{
            path = 'azure/Invoke-DashboardPipeline.ps1'
            sha256 = Get-FileContentSha256Hex -Path $azureBuildContext.RunbookOutputPath
        }
        [PSCustomObject]@{
            path = 'azure/Upload-Templates.ps1'
            sha256 = Get-FileContentSha256Hex -Path $templatePublisherPath
        }
        [PSCustomObject]@{
            path = 'azure/function-app/ExportAndGenerate/run.ps1'
            sha256 = Get-FileContentSha256Hex -Path $functionAppEntryPointPath
        }
        [PSCustomObject]@{
            path = 'azure/AzureProvisioning.ps1'
            sha256 = Get-FileContentSha256Hex -Path $azureProvisioningSourcePath
        }
        [PSCustomObject]@{
            path = 'azure/shared-helpers.ps1'
            sha256 = Get-FileContentSha256Hex -Path $azureBuildContext.SharedHelpersPath
        }
    )
}
Write-Utf8BomFile -Path $manifestPath -Content (($packageManifest | ConvertTo-Json -Depth 10) + [Environment]::NewLine)
Write-Output ("Created Azure release package: {0}" -f $outputItem.FullName)
Write-Output ("Package size: {0:N2} MB" -f ($outputItem.Length / 1MB))
Write-Output ("Shared helper fingerprint: {0}" -f $sharedHelpersFingerprint)
Write-Output ("Template publisher fingerprint: {0}" -f $templatePublisherFingerprint)
Write-Output ("Staged Az.Accounts module: v{0} ({1} files)" -f $stagedModuleSummary.ModuleVersion, $stagedModuleSummary.FileCount)
Write-Output ("Azure package manifest: {0}" -f $manifestPath)
