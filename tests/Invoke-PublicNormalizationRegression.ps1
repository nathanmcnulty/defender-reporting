#Requires -Version 7.6
[CmdletBinding()]
param([int[]]$TemplateCounts = @(10001, 10000, 9999))

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
. "$repo/build/Import-SharedHelpers.ps1"
. "$PSScriptRoot/SharedHelperRegression.Support.ps1"
$generator = "$repo/Generate-VulnerabilityDashboard.ps1"

function Invoke-LocalGenerator {
    param([string]$Root, [string]$Mode)
    [array]$options = switch ($Mode) {
        NormalizeOnly { '-NormalizeOnly', '-NormalizedPayloadOutputPath', "$Root/result.json.gz" }
        Hosted { '-SplitAssets' }
        Dual { '-DualPackage', '-HostedOutputPath', "$Root/hosted.html" }
    }
    $log = & pwsh -NoProfile -File $generator '-ExportMachineData:$false' -DirectoryPath $Root -SkipObservedWindowMerge -OutputPath "$Root/report.html" -DiagnosticPhaseLogPath "$Root/log.tsv" @options 2>&1 | Out-String
    if ($LASTEXITCODE) { throw $log }
    $peaks = [regex]::Matches((Get-Content "$Root/log.tsv" -Raw), '"process_peak_working_set_bytes":(\d+)')
    $peak = ($peaks | ForEach-Object { [long]$_.Groups[1].Value } | Measure-Object -Maximum).Maximum
    Write-Host "$Mode peak working set through last checkpoint $([math]::Round($peak / 1MB, 1)) MiB"
    return $log
}

function Initialize-OfflineLibraries {
    param([string]$Root)
    # Inert JS in the export-local library cache. Only packaging and payload bytes are tested.
    $cache = Get-DashboardCacheDirectory -BasePath $Root -ChildPath libraries -Create
    $libraries = [regex]::Matches((Get-Content $generator -Raw), 'Url = "([^"]+)"\s+Name = "([^"]+)"')
    Assert-True ($libraries.Count -eq 5) 'Update offline library fixtures for the current generator.'
    foreach ($library in $libraries) {
        $hash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($library.Groups[1].Value))).Substring(0,16)
        Set-Content "$cache/$($library.Groups[2].Value)-$hash.js" 'window.fixture = true;'
    }
}

function Test-InventoryRefresh {
    param([string]$WorkPath)
    $root = (New-Item "$WorkPath/inventory" -ItemType Directory).FullName
    $rows = foreach ($id in 'device-001','device-002') {
        $row = Get-TestVulnRow -Id $id -CveId 'CVE-2026-0001' -SnapshotDate '2026-05-01' -Version '1'
        $row.DeviceId = $id
        $row
    }
    Write-NdjsonRecordsFile -Path (Get-VulnCurrentPath $root) -Records $rows
    Publish-VulnContentStoreUnlocked -BasePath $root
    $source = "$WorkPath/original"
    Copy-Item $root $source -Recurse
    foreach ($phase in 'initial','add','change','remove') {
        $inventory = @{}
        foreach ($row in $rows) {
            $id = $row.DeviceId
            if ($phase -eq 'remove' -or ($phase -eq 'initial' -and $id -eq 'device-002')) { continue }
            $inventory[$id] = [pscustomobject]@{
                DeviceId = $id
                SoftwareVendor = 'contoso'
                SoftwareName = 'Legacy Agent'
                SoftwareVersion = '1'
                ProductCodeCpe = "cpe:/a:contoso:agent:$id-$phase"
                EndOfSupportStatus = if ($phase -eq 'change') { 'unsupported' } else { 'supported' }
                EndOfSupportDate = '2027-01-01'
            }
        }
        $cold = "$WorkPath/cold-$phase"
        Copy-Item $source $cold -Recurse
        foreach ($path in $root,$cold) {
            if ($inventory.Count) {
                Write-NdjsonRecordsFile -Path (Get-AdvancedHuntingCurrentPath $path) -Records @($inventory.Values)
            }
            elseif ($path -eq $root) { Remove-Item (Get-AdvancedHuntingCurrentPath $root) }
            $log = Invoke-LocalGenerator $path NormalizeOnly
            if ($phase -ne 'initial' -and $path -eq $root) {
                Assert-True ($log -match 'Refreshed cached inventory column' -and $log -notmatch 'falling back') "Expected column refresh on $phase."
            }
            $data = Read-GzipTextFile "$path/result.json.gz" | ConvertFrom-Json -DateKind String
            Assert-True ($data.lookups.inventory.Count -eq $inventory.Count -and $data.vulns.d.Count -eq 2) "Wrong inventory count on $phase."
            foreach ($i in 0,1) {
                $id = $data.lookups.devices[$data.vulns.d[$i]].id
                $index = $data.vulns.iv[$i]
                if (!$inventory.ContainsKey($id)) {
                    Assert-True ($index -eq -1) "Unexpected inventory for $id on $phase."
                    continue
                }
                $item = $data.lookups.inventory[$index]
                $expected = $inventory[$id]
                Assert-True ($index -ge 0 -and $item.cpe -eq $expected.ProductCodeCpe -and $item.eos -eq $expected.EndOfSupportStatus -and $item.eod -eq $expected.EndOfSupportDate) "Wrong inventory for $id on $phase."
            }
        }
        Assert-True ((Read-GzipTextFile "$root/result.json.gz") -ceq (Read-GzipTextFile "$cold/result.json.gz")) "Cold and refreshed payloads differ on $phase."
    }
}

$work = [IO.Directory]::CreateTempSubdirectory().FullName
try {
    Test-InventoryRefresh $work
    foreach ($count in $TemplateCounts) {
        $source = (New-Item "$work/source$count" -ItemType Directory).FullName
        $row = Get-TestVulnRow -Id 'row-INDEX' -CveId 'CVE-2026-INDEX' -SnapshotDate '2026-05-01' -Version '1'
        $json = ConvertTo-Json $row -Compress
        $lines = foreach ($i in 1..$count) { $json.Replace('INDEX', $i.ToString('D5')) }
        Write-GzipTextFile -Path (Get-VulnCurrentPath $source) -Content ($lines -join "`n")
        Publish-VulnContentStoreUnlocked -BasePath $source
        Assert-True ((Get-NormalizationExecutionPlan -Path $source).ContentTemplateCount -eq $count) 'Unexpected fixture cardinality.'
        foreach ($mode in 'NormalizeOnly','SelfContained','Hosted','Dual') {
            Write-Host "Testing $count templates, $mode"
            $root = "$work/$count-$mode"
            Copy-Item $source $root -Recurse
            Initialize-OfflineLibraries $root
            $cold = Invoke-LocalGenerator $root $mode
            Assert-True ($cold -notmatch 'Reusing cached normalized') 'Expected cold generation.'
            $entry = Get-NormalizedPayloadCacheEntry -BasePath $root -SkipObservedWindowMerge
            Assert-True ($entry.Manifest.VulnCount -eq $count -and $entry.Manifest.CveCount -eq $count -and $entry.Manifest.DeviceCount -eq 1) 'Unexpected manifest counts.'
            $columns = Get-NormalizedVulnColumnCacheEntry -BasePath $root -SkipObservedWindowMerge
            Assert-True (($null -ne $columns) -eq ($count -le 10000)) 'Wrong column cache behavior.'
            $hash = Get-FileSha256Hex $entry.PayloadPath
            if ($mode -eq 'NormalizeOnly') {
                Assert-True ((Get-FileSha256Hex "$root/result.json.gz") -eq $hash) 'Materialized payload differs.'
            }
            else {
                $files = @("$root/report.html")
                if ($mode -eq 'Dual') { $files += "$root/hosted.html" }
                foreach ($file in $files) {
                    $inspection = Get-DashboardEmbeddedPayloadInspection -Path $file
                    Assert-True ($inspection.PayloadRowCount -eq $count -and $inspection.PayloadSha256 -eq $hash) "Payload mismatch in $file"
                }
            }
            $warm = Invoke-LocalGenerator $root NormalizeOnly
            Assert-True ($warm -match 'Reusing cached normalized payload' -and (Get-FileSha256Hex "$root/result.json.gz") -eq $hash) 'Failed warm payload reuse.'
        }
    }
}
finally { Remove-Item $work -Recurse -Force }
