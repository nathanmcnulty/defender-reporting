<#
.SYNOPSIS
    Generates the self-contained Azure Automation runbook script.

.DESCRIPTION
    Assembles build/azure/runbook-source.ps1 with the canonical shared helper block
    from the manifest-driven shared helper source tree via build/Build-SharedHelpers.ps1 and writes the public,
    copy/paste-ready azure/Invoke-DashboardPipeline.ps1 artifact.

.EXAMPLE
    .\build\azure\Build-Runbook.ps1
#>

#Requires -Version 7.6

[CmdletBinding()]
param()

. (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'private\AzureArtifactBuildTools.ps1')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$buildContext = Get-AzureArtifactBuildContext -BuildScriptRoot $PSScriptRoot
$marker = @'
# =============================================================================
# SHARED HELPERS INSERTED BY build/azure/Build-Runbook.ps1
# =============================================================================
'@

$assemblyInput = Get-AzureSharedAssemblyInput -BuildContext $buildContext -Marker $marker

if (-not $assemblyInput.RunbookSource.Contains($assemblyInput.NormalizedMarker)) {
    throw 'Runbook source is missing the shared helper marker.'
}

$assembled = $assemblyInput.RunbookSource.Replace($assemblyInput.NormalizedMarker, $assemblyInput.NormalizedSharedHelpers + $assemblyInput.LineEnding + $assemblyInput.LineEnding)
# Only Automation has the 1 MiB cap. Keep the canonical bundle and Function intact.
$omit = @(
    # NVD collection. The pipeline still reads and joins existing NVD data.
    'Resolve-NvdApiKey', 'Get-NvdApiHeader', 'Format-NvdApiDate', 'Invoke-NvdApiRequest',
    'Get-NvdTargetCveIdSet', 'Get-NvdEnglishDescription', 'Get-NvdWeaknessList',
    'Get-NvdObjectPropertyValue', 'Get-NvdPreferredMetric', 'Convert-NvdVulnerabilityToRecord',
    'Read-NvdCacheDocument', 'Write-NvdCacheDocument', 'Invoke-NvdTargetedBackfill',
    'Get-NvdMissingTargetCveIdList', 'Invoke-NvdCatalogBootstrap', 'Invoke-NvdDeltaSync',
    # Offline inspection. Keep the publication metadata reader and row counter.
    'Write-DecodedBase64TextToStream', 'Write-EmbeddedDashboardPayloadGzipFile',
    'Get-DashboardHtmlPrefixContent', 'Resolve-DashboardEmbeddedPayloadSource',
    'Get-DashboardEmbeddedPayloadTempPath', 'Get-DashboardEmbeddedPayloadInspection',
    'Get-EmbeddedDashboardPayloadVulnCount', 'Get-DashboardPayloadGzipSha256'
)
$assembled = Select-RunbookContent -Content $assembled -Exclude $omit
$assembled = ConvertTo-CompactPowerShellIndentation -Content $assembled -TrimRunbook

# Azure Automation rejects runbook content above 1 MiB (measured as UTF-8 without the BOM).
$azureAutomationRunbookContentLimitBytes = 1048576
$assembledBytes = [System.Text.UTF8Encoding]::new($false).GetByteCount($assembled)
if ($assembledBytes -gt $azureAutomationRunbookContentLimitBytes) {
    throw "Generated runbook is $assembledBytes bytes, above the Azure Automation runbook content limit of $azureAutomationRunbookContentLimitBytes bytes."
}

Write-Utf8BomFile -Path $buildContext.RunbookOutputPath -Content $assembled

$runbookFingerprintState = Assert-AzureArtifactFingerprint -ArtifactPath $buildContext.RunbookOutputPath -ExpectedFingerprint $assemblyInput.SharedHelpersFingerprint -ArtifactDescription 'Azure Automation runbook artifact'

Write-Output "Generated runbook: $($buildContext.RunbookOutputPath)"
Write-Output "Runbook shared-helper fingerprint: $($runbookFingerprintState.Fingerprint)"
