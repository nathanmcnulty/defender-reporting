#Requires -Version 7.6
[CmdletBinding()]
param(
    [string]$JqPath = $env:DASHBOARD_SYNC_JQ,
    [string]$BashPath = $env:DASHBOARD_SYNC_BASH,
    [string]$RunbookSourcePath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build/azure/runbook-source.ps1')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
if (-not $JqPath) {
    $jqCommand = Microsoft.PowerShell.Core\Get-Command jq -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($jqCommand) { $JqPath = $jqCommand.Source }
}
if (-not $BashPath) {
    if ($IsWindows) {
        $gitCommand = Microsoft.PowerShell.Core\Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($gitCommand) {
            $gitBash = Join-Path (Split-Path $gitCommand.Source -Parent) '../bin/bash.exe'
            if (Test-Path -LiteralPath $gitBash -PathType Leaf) { $BashPath = (Resolve-Path -LiteralPath $gitBash).Path }
        }
    }
    if (-not $BashPath) {
        $bashCommand = Microsoft.PowerShell.Core\Get-Command bash -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($bashCommand) { $BashPath = $bashCommand.Source }
    }
}
if (-not $JqPath -or -not (Test-Path -LiteralPath $JqPath -PathType Leaf)) {
    throw 'Real jq is required: install jq on PATH (Ubuntu: sudo apt-get install jq; Windows: winget install --id jqlang.jq --exact), or pass -JqPath / set DASHBOARD_SYNC_JQ. No dependency is downloaded or test skipped.'
}
if (-not $BashPath -or -not (Test-Path -LiteralPath $BashPath -PathType Leaf)) {
    throw 'Bash is required: install bash on PATH (Git Bash on Windows), or pass -BashPath / set DASHBOARD_SYNC_BASH.'
}
$JqPath = (Resolve-Path -LiteralPath $JqPath).Path
$BashPath = (Resolve-Path -LiteralPath $BashPath).Path
& $JqPath --version
if ($LASTEXITCODE -ne 0) { throw 'The configured jq executable could not run.' }
. (Join-Path $repoRoot 'build/Import-SharedHelpers.ps1')
. (Join-Path $repoRoot 'src/powershell/Provisioning/Azure/AzureProvisioning.ps1')
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($RunbookSourcePath, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$hostSetup = @($ast.EndBlock.Statements | Where-Object {
    $_ -is [Management.Automation.Language.AssignmentStatementAst] -and
    $_.Left.Extent.Text -in '$Script:PipelineExecutionHostDescriptor', '$Script:PipelineExecutionHost', '$Script:PipelineFunctionRuntimeSha256'
})
if ($hostSetup.Count -ne 3 -or $hostSetup[-1].Left.Extent.Text -cne '$Script:PipelineFunctionRuntimeSha256') {
    throw 'Runtime hashing must follow pipeline host detection on a fresh worker.'
}
foreach ($name in @('Export-ToBlobStorage', 'Register-DashboardPublicationAttempt', 'Write-DashboardPublicationReceipt', 'Get-DashboardBlobContentType', 'Compress-GzipFile',
    'Write-PipelineExecutionStatus', 'Get-BlobErrorStatusCode', 'Get-PipelineMemorySnapshot', 'Add-PipelineMemorySample', 'Get-PipelineMemorySummary', 'Resolve-PipelineExecutionHostDescriptor')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
if (-not $ast.Extent.Text.Contains('-AssetGeneration $Script:PipelineRunId')) { throw 'Runbook does not opt into immutable generation paths.' }
$statusFailureDefinition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -eq '-not $finalStatusUploaded' }, $true)
if (-not $statusFailureDefinition) { throw 'Final status upload is not checked.' }
$statusFailureCheck = [scriptblock]::Create($statusFailureDefinition.Extent.Text)
$script:BoundedMetadataReader = ${function:Get-DashboardReferenceHtmlFromPath}
$script:BoundedMetadataReads = 0
function Get-DashboardReferenceHtmlFromPath {
    param([string]$Path)
    $script:BoundedMetadataReads++
    & $script:BoundedMetadataReader -Path $Path
}
$readerParameter = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'UseBoundedPublicationMetadataReader' }
if ($readerParameter) {
    if ($readerParameter.DefaultValue.Extent.Text -ne '$true') { throw 'Runbook bounded metadata reader must default to true.' }
}
elseif (-not $ast.Extent.Text.Contains('$UseBoundedPublicationMetadataReader = $true')) { throw 'Function bounded metadata reader must be fixed true.' }
$publisherDefinition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Export-ToBlobStorage' }, $true)
$publisherParameter = $publisherDefinition.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'UseBoundedPublicationMetadataReader' }
if ($publisherParameter.DefaultValue.Extent.Text -ne '$true') { throw 'Publisher bounded metadata reader must default to true.' }
$readerBranches = @($publisherDefinition.Body.FindAll({ param($node) $node -is [System.Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -eq '$UseBoundedPublicationMetadataReader' }, $true))
if ($readerBranches.Count -ne 3) { throw 'All three publication metadata reads must be gated.' }
foreach ($branch in $readerBranches) {
    if ($branch.Clauses[0].Item2.Extent.Text -notlike '*Get-DashboardReferenceHtmlFromPath -Path*' -or $branch.ElseClause.Extent.Text -notlike '*Get-Content -LiteralPath* -Raw*') { throw 'Metadata reader branch must keep the bounded reader with a legacy whole-HTML opt-out.' }
}
$publisherCalls = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Export-ToBlobStorage' }, $true))
if ($publisherCalls.Count -ne 1 -or @($publisherCalls | Where-Object { $_.Extent.Text -notlike '*-UseBoundedPublicationMetadataReader $UseBoundedPublicationMetadataReader*' }).Count) { throw 'Pipeline export calls must forward the reader flag.' }
$Script:BlobContainers = @{ Exports = 'exports'; Dashboards = 'dashboards' }
$Script:BlobAccessTiers = @{ Exports = 'Hot'; Dashboards = 'Hot' }
$Script:DashboardBlobName = 'VulnerabilityDashboard.html'
$Script:HostedDashboardBlobName = 'VulnerabilityDashboard.Hosted.html'
$Script:DashboardTrackedBlobNames = @($Script:DashboardBlobName, $Script:HostedDashboardBlobName)
$Script:DashboardTrackedAssetDirectories = @('VulnerabilityDashboard.assets', 'VulnerabilityDashboard.Hosted.assets')
& {
    foreach ($name in 'Get-BlobHeader', 'Get-PipelineStatusSnapshot', 'Set-BlobContent', 'Invoke-DashboardPublicationLease', 'Remove-Blob') {
        $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $Script:BlobApiVersion = '2020-10-02'
    $requests = [System.Collections.Generic.List[object]]::new()
    function Invoke-PublicationWebRequestMock {
        [CmdletBinding()]
        param($Uri, $Headers, $Method, $ConnectionTimeoutSeconds, $OperationTimeoutSeconds, $InFile, $ContentType)
        if ($ConnectionTimeoutSeconds -ne 10 -or $OperationTimeoutSeconds -ne 10) {
            throw 'Publication cleanup HTTP timeout budget changed.'
        }
        $requests.Add(@{ Uri = $Uri; Method = $Method; Headers = $Headers })
        if ($Uri -like '*/missing') { throw '404 Not Found' }
        if ($Uri -like '*/stale-generation') { throw [TimeoutException]::new('Connection timed out') }
        if ($Uri -like '*/fixture-status.json') {
            if ($Method -eq 'Get') {
                return @{ Headers = @{ ETag = 'previous'; 'x-ms-meta-sha256' = 'hash' }; Content = '{"status":"running"}' }
            }
            if (-not $InFile -or $ContentType -ne 'application/json') { throw 'Status PUT lost its request body or media type.' }
        }
    }
    Set-Alias -Name Invoke-WebRequest -Value Invoke-PublicationWebRequestMock -Scope Local
    Invoke-DashboardPublicationLease -AccountName fixture -StorageToken fixture -BlobName root -LeaseId fixture-lease -Action renew
    Invoke-DashboardPublicationLease -AccountName fixture -StorageToken fixture -BlobName root -LeaseId fixture-lease -Action release
    Remove-Blob -AccountName fixture -Container dashboards -BlobName missing -StorageToken fixture
    $deleteTimedOut = $false
    try { Remove-Blob -AccountName fixture -Container dashboards -BlobName stale-generation -StorageToken fixture }
    catch { $deleteTimedOut = $_.Exception.Message -like "Failed to delete blob 'stale-generation'*Connection timed out*" }
    if (-not $deleteTimedOut -or $requests.Count -ne 4 -or
        $requests[0].Method -ne 'Put' -or $requests[0].Headers['x-ms-lease-action'] -ne 'renew' -or
        $requests[1].Method -ne 'Put' -or $requests[1].Headers['x-ms-lease-action'] -ne 'release' -or
        $requests[0].Headers['x-ms-lease-id'] -ne 'fixture-lease' -or $requests[1].Headers['x-ms-lease-id'] -ne 'fixture-lease' -or
        $requests[2].Method -ne 'Delete' -or $requests[3].Method -ne 'Delete') {
        throw 'Publication cleanup must use bounded, owned lease requests and one delete attempt per blob.'
    }
    $Script:PipelineStatusBlobName = 'fixture-status.json'
    $status = Get-PipelineStatusSnapshot -AccountName fixture -StorageToken fixture
    if ($status.ETag -ne 'previous' -or $status.Sha256 -ne 'hash') { throw 'Status snapshot lost metadata.' }
    Set-BlobContent -AccountName fixture -Container dashboards -BlobName $Script:PipelineStatusBlobName -SourcePath $PSCommandPath -StorageToken fixture -ContentType 'application/json' -BoundedStatusRequest -Conditions @{ 'If-Match' = 'previous' }
    if ($requests.Count -ne 6 -or $requests[4].Method -ne 'Get' -or $requests[5].Method -ne 'Put' -or
        $requests[5].Headers['If-Match'] -ne 'previous' -or -not $requests[5].Headers['x-ms-meta-sha256']) {
        throw 'Status transport must remain bounded and preserve the ETag and content hash.'
    }
}
$script:Blobs = @{}
$script:Uploads = [System.Collections.Generic.List[string]]::new()
$script:FailUpload = 0
$script:CorruptRead = $false
$script:FailPrune = $false
$script:FailPostCommitRenew = $false
$script:LockHeld = $false
$script:HeartbeatFailed = $false
$script:CommitThenFail = $false
$script:RestoreFails = $false

function Start-DashboardPublicationLock {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory lease mock.')]
    param($AccountName, $StorageToken, $RootNames)
    if ($script:LockHeld) { throw '409 lease already held' }
    $script:LockHeld = $true
    foreach ($name in $RootNames) { if (-not $script:Blobs.ContainsKey($name)) { $script:Blobs[$name] = [byte[]]::new(0) } }
    return @{ LeaseId = 'fixture-lease'; AccountName = $AccountName; StorageToken = $StorageToken }
}
function Assert-DashboardPublicationLock {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mock preserves production lock signature.')]
    param($Lock)
    if (-not $script:LockHeld -or $script:HeartbeatFailed) { throw 'Lease ownership lost' }
    if ($script:FailPostCommitRenew -and $script:Blobs.ContainsKey('_publication/dashboard.receipts.json')) {
        throw [TimeoutException]::new('Connection timed out')
    }
}
function Stop-DashboardPublicationLock {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory lease mock.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mock preserves production lock signature.')]
    param($Lock)
    $script:LockHeld = $false
}
function Get-DashboardRootETag {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mock preserves production root metadata signature.')]
    param($AccountName, $StorageToken, $BlobName)
    return Get-BlobHash $script:Blobs[$BlobName]
}

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$script:ReadExportSnapshot = [pscustomobject]@{ ETag = $null; Manifest = $null }
$script:ExportTransactionCalls = 0
function Publish-ExportGeneration {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The dedicated atomic-export regression exercises the real protocol; this suite isolates dashboard publication.')]
    param($AccountName, $StorageToken, $ExportsPath, $Snapshot, $UseGzip, $VulnerabilitySnapshotDate)
    if ($PublicationRunId) { Assert-True ($VulnerabilitySnapshotDate -ceq '2026-08-02') 'Publication lost the snapshot date.' }
    Assert-True ([object]::ReferenceEquals($Snapshot, $script:ReadExportSnapshot)) 'Dashboard publication must forward the snapshot captured before export input reads.'
    $script:ExportTransactionCalls++
    return ('a' * 32)
}
$script:ActiveExportGeneration = 'a' * 32
$script:ActiveCoverage = '2026-08-02'
$script:FailReceipt = $false
$script:StatusTransportFailure = ''
function Get-ExportPublicationSnapshot {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Publication pointer mock.')]
    param([string]$AccountName, [string]$StorageToken)
    return [pscustomobject]@{ Manifest = [pscustomobject]@{ Generation = $script:ActiveExportGeneration; VulnerabilitySnapshotDate = $script:ActiveCoverage } }
}
function Get-PipelineStatusSnapshot {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'In-memory status snapshot.')]
    param([string]$AccountName, [string]$StorageToken)
    $bytes = $script:Blobs[$Script:PipelineStatusBlobName]
    if (-not $bytes) { return @{ ETag = $null; Status = $null } }
    return @{
        ETag = Get-BlobHash $bytes
        Sha256 = (Get-BlobHash $bytes).ToLowerInvariant()
        Status = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
    }
}
function Get-BlobList {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Scoped mock uses the production Blob signature.')]
    param($AccountName, $Container, $StorageToken)
    if ($Container -eq 'dashboards') { return @($script:Blobs.Keys) }
    return @('_fixture')
}
function Get-BlobContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Scoped mock uses the production Blob signature.')]
    param($AccountName, $Container, $BlobName, $DestinationPath, $StorageToken)
    if (-not $script:Blobs.ContainsKey($BlobName)) { throw "Missing mock blob $BlobName" }
    [void](New-Item -Path (Split-Path $DestinationPath -Parent) -ItemType Directory -Force)
    $bytes = $script:Blobs[$BlobName]
    if ($script:CorruptRead -and $BlobName -like '*.assets/*') { $bytes = [byte[]]@(1,2,3) }
    [System.IO.File]::WriteAllBytes($DestinationPath, $bytes)
}
function Set-BlobContent {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory regression mock.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Scoped mock uses the production Blob signature.')]
    param($AccountName, $Container, $BlobName, $SourcePath, $StorageToken, $ContentType, $AccessTier, $Conditions = @{}, [switch]$BoundedStatusRequest)
    if ($Container -ne 'dashboards') { return }
    if ($Conditions['If-None-Match'] -eq '*' -and $script:Blobs.ContainsKey($BlobName)) { throw '412 immutable blob exists' }
    if ($BlobName -like '_publication/dashboard.*.json' -and $Conditions.ContainsKey('If-Match') -and
        $Conditions['If-Match'] -cne (Get-BlobHash $script:Blobs[$BlobName])) { throw '412 stale publication record ETag' }
    if ($script:FailReceipt -and $BlobName -eq '_publication/dashboard.receipts.json') { throw 'Injected receipt upload failure' }
    if ($BlobName -in $Script:DashboardTrackedBlobNames) {
        if ($Conditions['x-ms-lease-id'] -ne 'fixture-lease' -or -not $script:LockHeld) { throw '412 stale root lease' }
        if ($Conditions['If-Match'] -ne (Get-BlobHash $script:Blobs[$BlobName])) { throw '412 stale root ETag' }
        if ($script:RestoreFails -and $script:CommitThenFail) { throw 'Injected restoration failure' }
    }
    $script:Uploads.Add($BlobName)
    if ($script:Uploads.Count -eq $script:FailUpload) { throw 'Injected upload failure.' }
    if ($BoundedStatusRequest -and $script:StatusTransportFailure -eq 'before') { throw [TimeoutException]::new('Injected status timeout before commit') }
    $script:Blobs[$BlobName] = [System.IO.File]::ReadAllBytes($SourcePath)
    if ($BoundedStatusRequest -and $script:StatusTransportFailure -eq 'after') { throw [TimeoutException]::new('Injected status timeout after commit') }
    if ($script:CommitThenFail -and $BlobName -in $Script:DashboardTrackedBlobNames) { $script:RestoreFails = $true; throw 'Injected response loss after root commit' }
}
function Remove-Blob {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory regression mock.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Scoped mock uses the production Blob signature.')]
    param($AccountName, $Container, $BlobName, $StorageToken)
    if ($script:FailPrune) { throw 'Injected retention failure.' }
    $script:Blobs.Remove($BlobName)
}
function Get-BlobHash([byte[]]$Bytes) { return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Bytes)) }
function Assert-PriorUnchanged($Prior) {
    foreach ($name in $Prior.Keys) {
        Assert-True ($script:Blobs.ContainsKey($name) -and (Get-BlobHash $script:Blobs[$name]) -eq (Get-BlobHash $Prior[$name])) "Prior blob changed or disappeared: $name"
    }
}

function Invoke-ServingFixture {
    param([string]$FirstRoot, [string]$NextRoot, [string]$FixturePath, [string]$RootName, [switch]$Embedded)
    $bash = $BashPath
    [void](New-Item -ItemType Directory -Path "$FixturePath/bin", "$FixturePath/data", "$FixturePath/remote" -Force)
    $mockCurl = @'
#!/bin/sh
out=
headers=
url=
head_request=0
if_none_match=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output) out=$2; shift 2 ;;
        --dump-header) headers=$2; shift 2 ;;
        --head) head_request=1; shift ;;
        --write-out) shift 2 ;;
        --header)
            case "$2" in 'If-None-Match: '*) if_none_match=${2#If-None-Match: } ;; esac
            shift 2 ;;
        http*) url=$1; shift ;;
        *) shift ;;
    esac
done
case "$url" in
    http://identity/*) printf '{"access_token":"fixture"}'; exit 0 ;;
    https://fixture.blob.core.windows.net/dashboards/*) name=${url#https://fixture.blob.core.windows.net/dashboards/} ;;
    *) echo 'Unexpected remote URI' >&2; exit 97 ;;
esac
if [ "$head_request" = 1 ]; then
    [ -f "$FIXTURE_REMOTE/$name" ] || exit 22
    etag=$(printf '"%s"' "$(sha256sum "$FIXTURE_REMOTE/$name" | cut -d' ' -f1)")""
    if [ "$if_none_match" = "$etag" ]; then printf 304; else printf 200; fi
    exit 0
fi
printf '%s\n' "$name" >> "$FIXTURE_LOG"
[ "$name" != "${FAIL_BLOB:-}" ] || exit 22
cp "$FIXTURE_REMOTE/$name" "$out" || exit 22
if [ -n "$headers" ]; then
    digest=$(sha256sum "$out" | cut -d' ' -f1)
    printf 'ETag: "%s"\r\nx-ms-meta-sha256: %s\r\n' "$digest" "$digest" > "$headers"
fi
'@
    Write-Utf8File -Path "$FixturePath/bin/curl" -Content ($mockCurl -replace "`r`n", "`n")
    $scriptPath = "$FixturePath/startup.sh"
    $startup = (Get-DashboardContainerSyncScript -AccountName fixture -HtmlBlobName $RootName) -replace "`r`n", "`n"
    Write-Utf8File -Path $scriptPath -Content $startup
    $productionCall = $startup.Substring(0, $startup.LastIndexOf("`nmkdir -p " + '"$DATA_ROOT"')) + @'

mkdir -p "$DATA_ROOT" || exit 1
for attempt in 1; do
    sync_dashboard || echo 'Dashboard sync failed; retaining the previous local generation.' >&2
done
'@
    Write-Utf8File -Path "$FixturePath/production-call.sh" -Content $productionCall
    Write-Utf8File -Path "$FixturePath/bin/tr" -Content @'
#!/bin/sh
[ "${FAIL_TR:-0}" != 1 ] || exit 91
exec "$SERVE_REAL_TR" "$@"
'@
    Write-Utf8File -Path "$FixturePath/bin/mv" -Content @'
#!/bin/sh
if [ "${FAIL_INDEX_RENAME:-0}" = 1 ] && [ "$2" = "$DATA_ROOT/index.html" ]; then exit 92; fi
exec "$SERVE_REAL_MV" "$@"
'@
    $env:SERVE_JQ = $JqPath
    $env:SERVE_FIXTURE = $FixturePath
    $env:SERVE_WINDOWS = [int]$IsWindows
    $invoke = @'
set -eu
if [ "$SERVE_WINDOWS" = 1 ]; then
    fixture=$(cygpath -u "$SERVE_FIXTURE")
    jqpath=$(cygpath -u "$SERVE_JQ")
else
    fixture=$SERVE_FIXTURE
    jqpath=$SERVE_JQ
fi
jqdir=$(dirname "$jqpath")
export SERVE_REAL_TR=$(command -v tr) SERVE_REAL_MV=$(command -v mv)
export PATH="$fixture/bin:$jqdir:$PATH"
chmod +x "$fixture/bin/curl" "$fixture/bin/tr" "$fixture/bin/mv"
export DATA_ROOT="$fixture/data" FIXTURE_REMOTE="$fixture/remote" FIXTURE_LOG="$fixture/requests.txt" IDENTITY_HEADER=fixture IDENTITY_ENDPOINT=http://identity/token SYNC_ONCE=1
sh "$fixture/startup.sh"
'@
    Copy-Item -Path "$FirstRoot/*" -Destination "$FixturePath/remote" -Recurse -Force
    Assert-True (-not (Test-Path "$FixturePath/data/index.html")) 'Fresh sync fixture already has a stale index.'
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -eq 0) 'Generated container shell rejected the complete generation.'
    $oldIndexHash = (Get-FileHash "$FixturePath/data/index.html").Hash
    Assert-True ($oldIndexHash -eq (Get-FileHash "$FirstRoot/$RootName").Hash) 'Fresh sync did not publish the exact candidate HTML.'
    $downloadCount = @(Get-Content "$FixturePath/requests.txt").Count
    foreach ($poll in 1..60) {
        & $bash -c $invoke
        Assert-True ($LASTEXITCODE -eq 0) 'Conditional polling rejected the unchanged verified dashboard.'
    }
    Assert-True (@(Get-Content "$FixturePath/requests.txt").Count -eq $downloadCount) 'Sixty unchanged polls downloaded the root or a dependency body.'
    if (-not $Embedded) {
        $repairName = @(Get-DashboardRequiredAssetName -Html (Get-Content "$FirstRoot/$RootName" -Raw) -HtmlBlobName $RootName)[0]
        Write-Utf8File -Path "$FixturePath/data/$repairName" -Content 'corrupt local dependency'
        & $bash -c $invoke
        Assert-True ($LASTEXITCODE -eq 0) 'Corrupt local dependency was not repaired.'
        Assert-True ((Get-FileHash "$FixturePath/data/$repairName").Hash -eq (Get-FileHash "$FirstRoot/$repairName").Hash) 'Repaired dependency does not match the verified generation.'
    }
    $oldFiles = @(Get-ChildItem "$FixturePath/data" -Recurse -File)
    $oldHashes = @{}
    foreach ($file in $oldFiles) { $oldHashes[$file.FullName] = (Get-FileHash $file.FullName).Hash }
    Copy-Item -Path "$NextRoot/*" -Destination "$FixturePath/remote" -Recurse -Force
    $html = Get-Content (Join-Path $NextRoot $RootName) -Raw
    if ((Get-FileHash "$FixturePath/remote/$RootName").Hash -eq $oldIndexHash) {
        $html += '<!-- next fixture publication -->'
        Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content $html
    }
    $required = @(Get-DashboardRequiredAssetName -Html $html -HtmlBlobName $RootName)
    Assert-True ($required.Count -eq $(if ($Embedded) { 0 } else { 8 })) 'Shell fixture dependency count is incorrect.'
    $productionInvoke = $invoke.Replace('sh "$fixture/startup.sh"', 'sh "$fixture/production-call.sh"')
    foreach ($fault in @('FAIL_TR', 'FAIL_INDEX_RENAME')) {
        [Environment]::SetEnvironmentVariable($fault, '1')
        try { $result = @(& $bash -c $productionInvoke 2>&1) } finally { [Environment]::SetEnvironmentVariable($fault, $null) }
        Assert-True ($LASTEXITCODE -eq 0) 'Production failure handler did not allow the serving loop to continue.'
        Assert-True (($result -join "`n").Contains('Dashboard sync failed; retaining the previous local generation.')) "Production caller did not observe $fault sync failure."
        Assert-True ((Get-FileHash "$FixturePath/data/index.html").Hash -eq $oldIndexHash) "$fault exposed candidate HTML."
        foreach ($path in $oldHashes.Keys) { Assert-True ((Get-FileHash $path).Hash -eq $oldHashes[$path]) "$fault changed prior dependencies." }
        Assert-True (@(Get-ChildItem "$FixturePath/data" -Force -Directory -Filter '.sync.*').Count -eq 0) "$fault leaked staging files."
    }
    $configJson = Get-DashboardHtmlScriptContent -Html $html -ScriptId dashboardConfig
    $invalidRoots = @($html.Replace($configJson, '{invalid'), [regex]::Replace($html, '(?is)<script\b[^>]*\bid="dashboardConfig"[^>]*>.*?</script>', ''))
    $missingPdfConfig = $configJson | ConvertFrom-Json
    $missingPdfConfig | Add-Member -NotePropertyName pdfExportRuntimeMode -NotePropertyValue external -Force
    $missingPdfConfig.PSObject.Properties.Remove('pdfExportRuntimeUrl')
    $invalidRoots += $html.Replace($configJson, ($missingPdfConfig | ConvertTo-Json -Compress))
    if (-not $Embedded) {
        $missingHostedConfig = $configJson | ConvertFrom-Json
        $missingHostedConfig.PSObject.Properties.Remove('payloadUrl')
        $invalidRoots += $html.Replace($configJson, ($missingHostedConfig | ConvertTo-Json -Compress))
    }
    foreach ($invalidHtml in $invalidRoots) {
        Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content $invalidHtml
        & $bash -c $invoke
        Assert-True ($LASTEXITCODE -ne 0) 'Malformed or missing required config was accepted by the shell.'
        Assert-True ((Get-FileHash "$FixturePath/data/index.html").Hash -eq $oldIndexHash) 'Invalid config exposed candidate HTML.'
        foreach ($path in $oldHashes.Keys) { Assert-True ((Get-FileHash $path).Hash -eq $oldHashes[$path]) 'Invalid config changed prior dependencies.' }
    }
    Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content $html
    foreach ($name in $required) {
        $env:FAIL_BLOB = $name
        & $bash -c $invoke
        Assert-True ($LASTEXITCODE -ne 0) "Failed download was accepted: $name"
        Assert-True ((Get-FileHash "$FixturePath/data/index.html").Hash -eq $oldIndexHash) 'Failed rollover changed local index.'
        foreach ($path in $oldHashes.Keys) { Assert-True ((Get-FileHash $path).Hash -eq $oldHashes[$path]) 'Failed rollover changed prior dependencies.' }
    }
    $env:FAIL_BLOB = ''
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -eq 0) 'Complete rollover was rejected.'
    if ($Embedded) {
        Assert-True ((Get-FileHash "$FixturePath/data/index.html").Hash -eq (Get-FileHash "$FixturePath/remote/$RootName").Hash) 'Embedded rollover bytes mismatch.'
        Write-Output 'Generated container shell: fresh embedded zero-dependency sync, rollover, production-context tr/index-rename failures and invalid config rejection passed.'
        return
    }
    foreach ($name in $required) { Assert-True ((Get-FileHash "$FixturePath/data/$name").Hash -eq (Get-FileHash "$NextRoot/$name").Hash) 'Serving dependency bytes mismatch.' }
    $prefix = Get-DashboardPublishedAssetPrefix -Html $html -HtmlBlobName $RootName
    $firstHtml = Get-Content -LiteralPath (Join-Path $FirstRoot $RootName) -Raw
    $previousPrefix = Get-DashboardPublishedAssetPrefix -Html $firstHtml -HtmlBlobName $RootName
    $generationRoot = Join-Path "$FixturePath/data" (Split-Path $prefix.TrimEnd('/') -Parent)
    $oldHealth = [datetime]::UtcNow.AddDays(-2)
    $expiredGeneration = Join-Path $generationRoot ('d' * 32)
    $recentGeneration = Join-Path $generationRoot ('e' * 32)
    $unrelatedDirectory = Join-Path $generationRoot 'operator-notes'
    [void](New-Item -ItemType Directory -Path $expiredGeneration, $recentGeneration, $unrelatedDirectory)
    foreach ($directory in @($expiredGeneration, $unrelatedDirectory, (Join-Path "$FixturePath/data" $prefix), (Join-Path "$FixturePath/data" $previousPrefix))) {
        [System.IO.Directory]::SetLastWriteTimeUtc($directory, $oldHealth)
    }
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -eq 0) 'Pruning old local generations failed.'
    Assert-True (-not (Test-Path $expiredGeneration)) 'Expired local generation remained.'
    foreach ($directory in @($recentGeneration, $unrelatedDirectory, (Join-Path "$FixturePath/data" $prefix), (Join-Path "$FixturePath/data" $previousPrefix))) {
        Assert-True (Test-Path $directory -PathType Container) 'Local cleanup removed protected, recent or unrelated data.'
    }
    $legacyPrefix = [System.IO.Path]::GetFileNameWithoutExtension($RootName) + '.assets/'
    foreach ($name in $required) {
        $legacyName = $name.Replace($prefix, $legacyPrefix)
        [void](New-Item -Path (Split-Path "$FixturePath/remote/$legacyName" -Parent) -ItemType Directory -Force)
        Copy-Item "$NextRoot/$name" "$FixturePath/remote/$legacyName" -Force
    }
    $legacyHtml = $html.Replace($prefix, $legacyPrefix)
    $mixedHtml = $html
    $mixedConfig = Get-DashboardHtmlScriptContent -Html $html -ScriptId dashboardConfig | ConvertFrom-Json
    foreach ($property in @('pdfExportRuntimeUrl', 'pdfExportBundleUrl')) {
        $name = [string]$mixedConfig.$property
        $mixedHtml = $mixedHtml.Replace($name, $name.Replace($prefix, $legacyPrefix))
    }
    Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content $mixedHtml
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -eq 0) 'Mixed versioned payload and legacy PDF dependencies were rejected.'
    $mixedLocal = Get-Content "$FixturePath/data/index.html" -Raw
    Assert-True ($mixedLocal.Contains($prefix + 'data/payload.json.gz') -and $mixedLocal.Contains('/local-generations/')) 'Mixed legacy rewriting changed versioned references.'
    Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content $legacyHtml
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -eq 0) 'Legacy eight-dependency root was rejected.'
    $legacyLocalHtml = Get-Content "$FixturePath/data/index.html" -Raw
    Assert-True ($legacyLocalHtml.Contains('/local-generations/')) 'Legacy dependencies were not made locally immutable.'
    $legacyIndexHash = (Get-FileHash "$FixturePath/data/index.html").Hash
    $legacyFiles = @(Get-ChildItem "$FixturePath/data" -Recurse -File)
    $legacyHashes = @{}
    foreach ($file in $legacyFiles) { $legacyHashes[$file.FullName] = (Get-FileHash $file.FullName).Hash }
    $env:FAIL_BLOB = $required[0].Replace($prefix, $legacyPrefix)
    Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content ($legacyHtml + '<!-- rollover -->')
    & $bash -c $invoke
    $env:FAIL_BLOB = ''
    Assert-True ($LASTEXITCODE -ne 0 -and (Get-FileHash "$FixturePath/data/index.html").Hash -eq $legacyIndexHash) 'Legacy failed rollover replaced the index.'
    foreach ($path in $legacyHashes.Keys) { Assert-True ((Get-FileHash $path).Hash -eq $legacyHashes[$path]) 'Legacy failed rollover changed old bytes.' }
    Write-Utf8File -Path "$FixturePath/remote/$RootName" -Content ($legacyHtml.Replace(($legacyPrefix + 'vendor/chart.js'), 'https://attacker.invalid/script.js'))
    $beforeRequests = @(Get-Content "$FixturePath/requests.txt").Count
    & $bash -c $invoke
    Assert-True ($LASTEXITCODE -ne 0) 'Unsafe configured URI was accepted by the container shell.'
    $newRequests = @(Get-Content "$FixturePath/requests.txt") | Select-Object -Skip $beforeRequests
    Assert-True (@($newRequests | Where-Object { $_ -ne $RootName }).Count -eq 0) 'Unsafe root triggered dependency downloads.'
    Write-Output 'Generated container shell: generation and legacy eight-dependency roots, nine failed download rollovers, production-context tr/index-rename failures, exact bytes, invalid config and unsafe URI rejection passed.'
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('atomic-dashboard-' + [guid]::NewGuid().ToString('N'))
$servingEnvironment = @{}
foreach ($name in @('SERVE_JQ', 'SERVE_FIXTURE', 'SERVE_WINDOWS', 'FAIL_BLOB', 'FAIL_TR', 'FAIL_INDEX_RENAME')) {
    $servingEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
}
try {
    [void](New-Item -Path $tempRoot -ItemType Directory -Force)
    $hostProbe = Join-Path $tempRoot 'fresh-function-host.ps1'
    $hostDescriptor = $ast.Find({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-PipelineExecutionHostDescriptor'
    }, $true)
    @($hostDescriptor.Extent.Text) + @($hostSetup.Extent.Text) + @('$Script:PipelineFunctionRuntimeSha256') |
        Set-Content -LiteralPath $hostProbe
    $previousSite = $env:WEBSITE_SITE_NAME
    try {
        $env:WEBSITE_SITE_NAME = 'fixture-function-app'
        $workerHash = & $hostProbe
        $expectedWorkerHash = (Get-FileHash -LiteralPath $hostProbe).Hash.ToLowerInvariant()
        Assert-True ($workerHash -ceq $expectedWorkerHash) 'Fresh Function host did not hash its executing script.'
    }
    finally { $env:WEBSITE_SITE_NAME = $previousSite }
    foreach ($name in @('FAIL_BLOB', 'FAIL_TR', 'FAIL_INDEX_RENAME')) { [Environment]::SetEnvironmentVariable($name, $null) }
    $exports = Join-Path $tempRoot 'exports'
    [void](New-Item -Path $exports -ItemType Directory -Force)
    & (Join-Path $PSScriptRoot 'Generate-SyntheticLargeExports.ps1') -SourcePath $tempRoot -OutputPath $exports -TargetDeviceCount 2 -TargetTotalVulnRows 2 -SnapshotCount 1 -ContentTemplateCount 2 -MinimumAvailableMemoryGB 0.5 -MinimumFreeDiskGB 1 | Out-Null
    $library = Join-Path $tempRoot 'library.js'
    [System.IO.File]::WriteAllText($library, 'window.fixture = true;')
    $payload = Join-Path $tempRoot 'payload.json.gz'
    Write-GzipTextFile -Path $payload -Content '{"vulnsFormat":"rows-v1","lookups":{},"vulns":[[0]]}'
    $compressedLibrary = Join-Path $tempRoot 'library.js.gz'
    Write-GzipTextFile -Path $compressedLibrary -Content 'window.fixture = true;'
    $template = Get-Content -LiteralPath (Join-Path $repoRoot 'templates/dashboard.html') -Raw
    $bundle = @{
        TemplateHtml = $template; TemplateCss = 'body { color: black; }'; TemplateJs = 'window.fixture = true;'
        PakoLibraryPath = $library; ChartJsLibraryPath = $library; PdfExportBundleSourcePath = $library
        ChartJsBundlePath = $compressedLibrary; PdfExportBundlePath = $compressedLibrary; PayloadPath = $payload
        TemplateJsModules = [ordered]@{ 'dashboard/00-test.js' = 'window.fixture = true;'; 'dashboard/90-pdf-export.js' = 'window.pdfFixture = true;' }
    }
    foreach ($mode in @('SelfContained', 'Hosted', 'Dual')) {
        $script:Blobs = @{}
        $versions = @()
        foreach ($versionNumber in 1..3) {
            $root = Join-Path $tempRoot "$mode-$versionNumber"
            [void](New-Item -Path $root -ItemType Directory -Force)
            $generation = [guid]::NewGuid().ToString('N')
            if ($mode -in @('SelfContained', 'Dual')) {
                $null = Write-DashboardArtifactBundle @bundle -OutputPath (Join-Path $root $Script:DashboardBlobName)
            }
            if ($mode -in @('Hosted', 'Dual')) {
                $hostedName = if ($mode -eq 'Dual') { $Script:HostedDashboardBlobName } else { $Script:DashboardBlobName }
                $null = Write-DashboardArtifactBundle @bundle -OutputPath (Join-Path $root $hostedName) -SplitAssets $true -AssetGeneration $generation
                $html = Get-Content -LiteralPath (Join-Path $root $hostedName) -Raw
                $prefix = Get-DashboardPublishedAssetPrefix -Html $html -HtmlBlobName $hostedName
                Assert-True ($prefix -like "*/generations/$generation/") 'Generator emitted a mutable prefix.'
                foreach ($asset in @(Get-DashboardHostedAssetLayout).Values) {
                    Assert-True ($html.Contains("$prefix$asset")) "HTML/config does not reference $asset"
                    Assert-True (Test-Path -LiteralPath (Join-Path $root "$prefix$asset")) "Generation asset missing: $asset"
                }
            }
            $versions += [pscustomobject]@{ Root = $root; Generation = $generation }
        }
        $publish = {
            param($Root, [bool]$ExplicitRoot = $true, [bool]$UseBoundedPublicationMetadataReader = $true, [string]$RunId, [datetime]$StartedOnUtc)
            $rootParameter = @{}
            if ($RunId) {
                $rootParameter.PublicationSourceHealth = @{ collection = 'fresh-mde'; vulnerabilitySnapshotDate = '2026-08-02'; advancedHuntingRefresh = 'degraded-retained'; advancedHuntingHttpStatus = 403 }
                $rootParameter.PublicationRunId = $RunId
                $rootParameter.PublicationStartedOnUtc = $StartedOnUtc
            }
            if ($ExplicitRoot) { $rootParameter.DashboardRootPath = $Root }
            # Omit the flag for the default (bounded) reader; pass false only to exercise the legacy opt-out.
            if (-not $UseBoundedPublicationMetadataReader) { $rootParameter.UseBoundedPublicationMetadataReader = $false }
            $script:BoundedMetadataReads = 0
            $script:ExportTransactionCalls = 0
            Export-ToBlobStorage -AccountName fixture -StorageToken fixture -ExportsPath $exports -ExportSnapshot $script:ReadExportSnapshot -DashboardPath (Join-Path $Root $Script:DashboardBlobName) @rootParameter | Out-Null
            Assert-True ($script:ExportTransactionCalls -eq 1) 'Expected exactly one independent export-generation transaction.'
            Assert-True (($script:BoundedMetadataReads -gt 0) -eq $UseBoundedPublicationMetadataReader) 'Publisher selected the wrong metadata reader.'
        }
        $script:Uploads.Clear()
        & $publish $versions[0].Root $false $false
        $untouchedReferences = @()
        if ($mode -eq 'Hosted') {
            $otherRoot = Join-Path $tempRoot 'untouched-root'
            [void](New-Item -Path $otherRoot -ItemType Directory -Force)
            $otherPath = Join-Path $otherRoot $Script:HostedDashboardBlobName
            $null = Write-DashboardArtifactBundle @bundle -OutputPath $otherPath
            $otherHtml = Get-Content $otherPath -Raw
            $otherConfigJson = Get-DashboardHtmlScriptContent -Html $otherHtml -ScriptId dashboardConfig
            $otherConfig = $otherConfigJson | ConvertFrom-Json
            foreach ($dependency in @('pdfExportRuntime', 'pdfExportBundle')) {
                $name = 'VulnerabilityDashboard.Hosted.assets/generations/' + ('f' * 32) + "/optional/$dependency.js"
                $otherConfig | Add-Member -NotePropertyName ($dependency + 'Mode') -NotePropertyValue external -Force
                $otherConfig | Add-Member -NotePropertyName ($dependency + 'Url') -NotePropertyValue $name -Force
                $script:Blobs[$name] = [System.IO.File]::ReadAllBytes($library)
                $untouchedReferences += $name
            }
            $script:Blobs[$Script:HostedDashboardBlobName] = [Text.Encoding]::UTF8.GetBytes($otherHtml.Replace($otherConfigJson, ($otherConfig | ConvertTo-Json -Compress)))
            $legacyName = 'VulnerabilityDashboard.Hosted.assets/optional/legacy.js'
            $script:Blobs[$legacyName] = [System.IO.File]::ReadAllBytes($library)
            $untouchedReferences += $legacyName
        }
        $prior = $script:Blobs.Clone()
        $metadataRoot = if ($mode -eq 'Dual') { $Script:HostedDashboardBlobName } else { $Script:DashboardBlobName }
        $pdfPrefix = [System.IO.Path]::GetFileNameWithoutExtension($metadataRoot) + '.assets/generations/' + ('e' * 32) + '/'
        $pdfNames = @(($pdfPrefix + 'runtime/pdf.js'), ($pdfPrefix + 'data/pdf.json.gz'), ($pdfPrefix + 'optional/unreferenced.js'))
        $pdfConfig = [ordered]@{ pdfExportRuntimeMode = 'external'; pdfExportRuntimeUrl = $pdfNames[0]; pdfExportBundleMode = 'external'; pdfExportBundleUrl = $pdfNames[1] } | ConvertTo-Json -Compress
        $pdfHtml = '<script id="dataFormat">compressed</script><script id="dashboardConfig" type="application/json">' + $pdfConfig + '</script><script src="' + $pdfNames[0] + '"></script><link href="' + $pdfNames[1] + '">'
        $validPriorVariants = @(
            ('<script data-note='' id="dashboardConfig"''>{}</script>' + $pdfHtml),
            ('<!-- user''s <script id="dashboardConfig">{}</script><link href="fake.js"> -->' + $pdfHtml),
            ('<!---->' + $pdfHtml),
            ('<!-- user''s normal note -->' + $pdfHtml),
            ('<!DOCTYPE html><script>const text="</script >' + $pdfHtml),
            ('<script>const text="</ScRiPt' + "`t>" + $pdfHtml)
        )
        foreach ($variant in $validPriorVariants) {
            $script:Blobs = $prior.Clone()
            $script:Blobs[$metadataRoot] = [Text.Encoding]::UTF8.GetBytes($variant)
            foreach ($name in $pdfNames) { $script:Blobs[$name] = [System.IO.File]::ReadAllBytes($library) }
            $pdfPrior = $script:Blobs.Clone()
            $script:Uploads.Clear()
            & $publish $versions[1].Root $true $true
            Assert-True (-not $script:LockHeld) 'Valid metadata publication leaked the lease.'
            foreach ($name in $pdfNames) {
                Assert-True ($script:Blobs.ContainsKey($name) -and (Get-BlobHash $script:Blobs[$name]) -ceq (Get-BlobHash $pdfPrior[$name])) "Previous PDF generation lost bytes: $name"
            }
        }
        $invalidPriorVariants = @(
            ('<script id="dataFormat">compressed</script><!-->' + $pdfHtml.Replace('<script id="dataFormat">compressed</script>', '') + '<!-- end -->'),
            ('<script id="dataFormat">compressed</script><!--->' + $pdfHtml.Replace('<script id="dataFormat">compressed</script>', '') + '<!-- end -->'),
            ('<script id="dataFormat">compressed</script><!-- note --!>' + $pdfHtml.Replace('<script id="dataFormat">compressed</script>', '') + '<!-- end -->'),
            ('<!--<!-->' + $pdfHtml + '<!-- end -->'),
            ($pdfHtml + '<script id="dashboardConfig">{}</script>'),
            $pdfHtml.Replace('id="dashboardConfig"', 'type="application/json" id=''dashboardConfig'''),
            ($pdfHtml + '<script>const phantom='' <link href="fake.js">'';</script>'),
            ('<!-- user''s unfinished note' + $pdfHtml),
            ('<!--' + (' ' * 1MB) + '-->' + $pdfHtml),
            ('<script id="dashboardConfig">' + (' ' * 1MB) + '{}</script>'),
            ('<![CDATA[ignored]]>' + $pdfHtml)
        )
        foreach ($variant in $invalidPriorVariants) {
            $script:Blobs = $prior.Clone()
            $script:Blobs[$metadataRoot] = [Text.Encoding]::UTF8.GetBytes($variant)
            foreach ($name in $pdfNames) { $script:Blobs[$name] = [System.IO.File]::ReadAllBytes($library) }
            $pdfPrior = $script:Blobs.Clone()
            $script:Uploads.Clear()
            $failed = $false
            try { & $publish $versions[1].Root $true $true } catch { $failed = $true }
            Assert-True ($script:BoundedMetadataReads -gt 0) 'Parser rejection did not select the opted-in bounded reader.'
            Assert-True $failed 'Ambiguous or unsupported prior metadata was accepted.'
            Assert-PriorUnchanged $pdfPrior
            Assert-True (-not $script:LockHeld) 'Rejected prior metadata leaked the lease.'
            Assert-True (@($script:Uploads | Where-Object { $_ -notlike '_publication/recovery/*' }).Count -eq 0) 'Rejected prior metadata wrote candidate blobs.'
        }
        $script:Blobs = $prior.Clone()
        $script:Uploads.Clear()
        Write-Output "$mode metadata publisher: $($validPriorVariants.Count) valid PDF retention and $($invalidPriorVariants.Count) fail-closed whole-generation/lease checks passed."
        $uploadCount = 1 + @(Get-ChildItem -LiteralPath $versions[1].Root -File -Recurse).Count + 2 * @($prior.Keys | Where-Object { $_ -in $Script:DashboardTrackedBlobNames -and $prior[$_].Length -gt 0 }).Count
        foreach ($failurePosition in 1..$uploadCount) {
            $script:Blobs = $prior.Clone()
            $script:Uploads.Clear()
            $script:FailUpload = $failurePosition
            $failed = $false
            try { & $publish $versions[1].Root } catch { $failed = $true }
            Assert-True $failed "Expected failure at upload $failurePosition in $mode"
            Assert-PriorUnchanged $prior
        }
        $script:FailUpload = 0
        if ($mode -ne 'SelfContained') {
            $candidateHtmlPath = Join-Path $versions[1].Root $(if ($mode -eq 'Dual') { $Script:HostedDashboardBlobName } else { $Script:DashboardBlobName })
            $references = @(Get-DashboardRequiredAssetName -Html (Get-Content $candidateHtmlPath -Raw) -HtmlBlobName ([System.IO.Path]::GetFileName($candidateHtmlPath)))
            foreach ($reference in $references) {
                $path = Join-Path $versions[1].Root $reference
                Move-Item -LiteralPath $path -Destination "$path.absent"
                $script:Blobs = $prior.Clone()
                $failed = $false
                try { & $publish $versions[1].Root } catch { $failed = $_.Exception.Message -like '*Missing required dashboard dependency*' }
                Move-Item -LiteralPath "$path.absent" -Destination $path
                Assert-True $failed "Missing required dependency was accepted: $reference"
                Assert-PriorUnchanged $prior
            }
        }
        $script:Blobs = $prior.Clone()
        $script:HeartbeatFailed = $true
        $failed = $false
        try { & $publish $versions[1].Root } catch { $failed = $true }
        $script:HeartbeatFailed = $false
        Assert-True $failed 'Heartbeat failure was accepted.'
        Assert-PriorUnchanged $prior
        $rootName = if ($mode -eq 'Dual') { $Script:HostedDashboardBlobName } else { $Script:DashboardBlobName }
        $script:LockHeld = $false
        $failed = $false
        try { Set-BlobContent -AccountName fixture -Container dashboards -BlobName $rootName -SourcePath (Join-Path $versions[1].Root $rootName) -StorageToken fixture -Conditions @{'x-ms-lease-id' = 'fixture-lease'; 'If-Match' = (Get-BlobHash $script:Blobs[$rootName])} } catch { $failed = $_.Exception.Message -like '*stale root lease*' }
        Assert-True $failed 'Lost lease committed a root.'
        $script:LockHeld = $true
        $failed = $false
        try { Set-BlobContent -AccountName fixture -Container dashboards -BlobName $rootName -SourcePath (Join-Path $versions[1].Root $rootName) -StorageToken fixture -Conditions @{'x-ms-lease-id' = 'fixture-lease'; 'If-Match' = 'stale-etag'} } catch { $failed = $_.Exception.Message -like '*stale root ETag*' }
        $script:LockHeld = $false
        Assert-True $failed 'Stale ETag committed a root.'
        Assert-PriorUnchanged $prior
        Assert-True (-not $script:LockHeld) 'Failure leaked the publication lease.'
        $script:Blobs = $prior.Clone()
        $script:LockHeld = $true
        $beforeUploads = $script:Uploads.Count
        $failed = $false
        try { & $publish $versions[1].Root } catch { $failed = $true }
        $script:LockHeld = $false
        Assert-True ($failed -and $script:Uploads.Count -eq $beforeUploads) 'Contending publisher staged files.'
        Assert-PriorUnchanged $prior
        if ($mode -ne 'SelfContained') {
            $script:Blobs = $prior.Clone()
            $script:CorruptRead = $true
            $failed = $false
            try { & $publish $versions[1].Root } catch { $failed = $true }
            $script:CorruptRead = $false
            Assert-True $failed 'Hash corruption was accepted.'
            Assert-PriorUnchanged $prior
        }
        $script:Blobs = $prior.Clone()
        $script:Uploads.Clear()
        $script:CommitThenFail = $true
        $failed = $false
        try { & $publish $versions[1].Root } catch { $failed = $_.Exception.Message -like '*DashboardPublicationIndeterminate*' }
        $script:CommitThenFail = $false
        $script:RestoreFails = $false
        Assert-True $failed 'Commit/restore response failures did not report an indeterminate outcome.'
        Assert-True (@($script:Blobs.Keys | Where-Object { $_ -like '_publication/recovery/*.identity.json' }).Count -gt 0) 'Durable recovery identities were deleted.'
        foreach ($name in ($prior.Keys | Where-Object { $_ -like '*.assets/*' })) { Assert-True ($script:Blobs.ContainsKey($name)) 'Uncertain publication deleted old assets.' }
        $script:Blobs = $prior.Clone()
        $script:Uploads.Clear()
        & $publish $versions[1].Root
        foreach ($file in (Get-ChildItem -LiteralPath $versions[1].Root -File -Recurse)) {
            $name = [System.IO.Path]::GetRelativePath($versions[1].Root, $file.FullName).Replace('\', '/')
            Assert-True ((Get-BlobHash $script:Blobs[$name]) -eq (Get-FileHash -LiteralPath $file.FullName).Hash) "Candidate blob mismatch: $name"
        }
        foreach ($name in ($prior.Keys | Where-Object { $_ -like '*.assets/*' })) { Assert-True ((Get-BlobHash $prior[$name]) -eq (Get-BlobHash $script:Blobs[$name])) 'Previous generation was pruned.' }
        if ($mode -eq 'Dual') { Assert-True ($script:Uploads[-1] -eq $Script:HostedDashboardBlobName) 'Hosted commit was not last.' }
        $second = $script:Blobs.Clone()
        $script:FailPrune = $true
        & $publish $versions[2].Root
        $script:FailPrune = $false
        $script:Blobs = $second.Clone()
        & $publish $versions[2].Root
        if ($mode -ne 'SelfContained') {
            Assert-True (@($script:Blobs.Keys | Where-Object { $_ -like "*/generations/$($versions[0].Generation)/*" }).Count -eq 0) 'Old generation was not pruned.'
            Assert-True (@($script:Blobs.Keys | Where-Object { $_ -like "*/generations/$($versions[1].Generation)/*" }).Count -eq 8) 'Previous complete generation was not retained.'
        }
        foreach ($reference in $untouchedReferences) { Assert-True ($script:Blobs.ContainsKey($reference)) 'Untouched compressed root PDF or conservative legacy dependency was pruned.' }
        # The embedded fixture has no generation-specific assets, so give the competing roots distinct bytes.
        Add-Content -LiteralPath (Join-Path $versions[1].Root $rootName) -Value '<!-- alternate publication fixture -->'
        # Replay an older candidate against both a changed export generation and the same one.
        $script:Blobs = $prior.Clone()
        $started = [datetime]'2026-08-02T00:00:00Z'
        $script:FailPostCommitRenew = $true
        try { $warnings = @(& $publish $versions[2].Root $true $true ('3' * 32) $started 3>&1) }
        finally { $script:FailPostCommitRenew = $false }
        Assert-True (@($warnings | Where-Object { $_.Message -eq 'Dashboard published; retention cleanup failed: Connection timed out' }).Count -eq 1) 'Expected the post-commit renew timeout to warn once.'
        Assert-True (-not $script:LockHeld) 'Post-commit timeout skipped lease release.'
        foreach ($name in ($prior.Keys | Where-Object { $_ -notin $Script:DashboardTrackedBlobNames })) {
            Assert-True ((Get-BlobHash $script:Blobs[$name]) -ceq (Get-BlobHash $prior[$name])) "Post-commit timeout altered prior dependency: $name"
        }
        Assert-True ($Script:DashboardPublicationOutcome -eq 'DashboardPublished') 'Qualified publication did not succeed.'
        $recordName = '_publication/dashboard.receipts.json'
        $record = [Text.Encoding]::UTF8.GetString($script:Blobs[$recordName]) | ConvertFrom-Json
        Assert-True ($record.receipts.Count -eq 1 -and $record.receipts[0].runId -ceq ('3' * 32)) 'Successful run did not get a durable receipt.'
        Assert-True ($record.receipts[0].sourceHealth.vulnerabilitySnapshotDate -ceq '2026-08-02') 'Receipt lost snapshot coverage.'
        Assert-True ($record.receipts[0].sourceHealth.advancedHuntingRefresh -eq 'degraded-retained' -and $record.receipts[0].sourceHealth.advancedHuntingHttpStatus -eq 403) 'Receipt lost degraded hunting status.'
        $expectedRoot = Get-BlobHash $script:Blobs[$rootName]
        foreach ($name in $record.receipts[0].rootSha256.PSObject.Properties.Name) {
            Assert-True ($record.receipts[0].rootSha256.$name -eq (Get-BlobHash $script:Blobs[$name])) "Receipt does not identify the verified root: $name"
        }
        Assert-True ($record.receipts[0].rootSha256.$rootName -eq $expectedRoot) 'Receipt does not identify the primary root.'
        $artifactChecksums = @($record.receipts[0].artifactSha256.PSObject.Properties)
        Assert-True ($artifactChecksums.Count -ge @($record.receipts[0].rootSha256.PSObject.Properties).Count) 'Receipt omitted artifact verification.'
        foreach ($entry in $artifactChecksums) {
            Assert-True ($entry.Value -eq (Get-BlobHash $script:Blobs[$entry.Name])) "Receipt checksum does not match '$($entry.Name)'."
        }
        foreach ($race in 'generation','coverage','older-invocation') {
            $script:ActiveExportGeneration = if ($race -eq 'generation') { 'b' * 32 } else { 'a' * 32 }
            $script:ActiveCoverage = if ($race -eq 'coverage') { '2026-08-03' } else { '2026-08-02' }
            $candidateStart = if ($race -eq 'older-invocation') { $started.AddDays(-1) } else { $started.AddDays(1) }
            $script:Uploads.Clear()
            $failed = $false
            try { & $publish $versions[1].Root $true $true ('2' * 32) $candidateStart }
            catch { $failed = $_.Exception.Message -like '*superseded*' }
            Assert-True ($failed -and $Script:DashboardPublicationOutcome -eq 'DashboardPublicationSuperseded') 'Older writer was not fenced.'
            Assert-True (@($script:Uploads | Where-Object { $_ -in $Script:DashboardTrackedBlobNames }).Count -eq 0) 'Older writer attempted to upload a root.'
            Assert-True ((Get-BlobHash $script:Blobs[$rootName]) -ceq $expectedRoot) 'Older writer changed the committed root.'
            # Rewind staged assets to reproduce each race independently.
            $script:Blobs = $script:Blobs.Clone()
            foreach ($name in @($script:Blobs.Keys | Where-Object { $_ -like "*/generations/$($versions[1].Generation)/*" })) {
                $script:Blobs.Remove($name)
            }
        }
        $script:FailReceipt = $true
        & $publish $versions[1].Root $true $true ('4' * 32) $started.AddDays(1)
        $script:FailReceipt = $false
        Assert-True ($Script:DashboardPublicationOutcome -eq 'DashboardPublishedReceiptFailed') 'Receipt failure was mislabeled.'
        Assert-True ((Get-BlobHash $script:Blobs[$rootName]) -ne $expectedRoot) 'Receipt failure restored the prior verified root.'
        # Exercise the production status writer against the existing latest path.
        foreach ($statement in $ast.EndBlock.Statements) {
            if ($statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -like '$Script:Pipeline*') {
                . ([scriptblock]::Create($statement.Extent.Text))
                if ($statement.Left.Extent.Text -eq '$Script:PipelineCompiledMemoryTelemetry') { break }
            }
        }
        $script:PSPrivateMetadata = [pscustomobject]@{ JobId = 'runtime-id' }
        $script:Export = 'BlobStorage'
        $script:DashboardDeliveryMode = $mode
        $script:IncludeAdvancedHunting = $true
        $script:UseExistingExportsOnly = $false
        $Script:PipelineHuntingHealth = @{ advancedHuntingRefresh = 'degraded-retained'; advancedHuntingHttpStatus = 403 }
        foreach ($state in 'succeeded','failed') {
            if ($state -eq 'failed') { $Script:DashboardPublicationOutcome = 'DashboardPublishedStatusFailed' }
            $written = Write-PipelineExecutionStatus -AccountName fixture -StorageToken fixture -Status $state
            Assert-True $written 'Could not publish mocked terminal status.'
            $status = [Text.Encoding]::UTF8.GetString($script:Blobs['_diagnostics/ExportAndGenerate.status.json']) | ConvertFrom-Json
            Assert-True ($status.advancedHuntingRefresh -eq 'degraded-retained' -and $status.advancedHuntingHttpStatus -eq 403) 'Diagnostic lost degraded hunting status.'
            Assert-True ($status.version -eq 2 -and $status.runId -ceq $Script:PipelineRunId -and $status.automationJobId -ceq 'runtime-id') 'Latest status identity changed.'
            Assert-True ($status.exportGeneration -ceq ('a' * 32) -and $status.publicationOutcome -ceq $Script:DashboardPublicationOutcome) 'Terminal status lost a committed generation or dashboard outcome.'
        }
        $script:StatusTransportFailure = 'after'
        Assert-True (Write-PipelineExecutionStatus -AccountName fixture -StorageToken fixture -Status succeeded) 'A lost response hid verified committed status.'
        $newerStatus = Get-BlobHash $script:Blobs[$Script:PipelineStatusBlobName]
        $script:StatusTransportFailure = 'before'
        Assert-True (-not (Write-PipelineExecutionStatus -AccountName fixture -StorageToken fixture -Status failed)) 'An uncommitted status timeout was accepted.'
        Assert-True ((Get-BlobHash $script:Blobs[$Script:PipelineStatusBlobName]) -ceq $newerStatus) 'Uncommitted status timeout altered prior status.'
        $script:StatusTransportFailure = ''
        $Script:PipelineStartedOnUtc = $Script:PipelineStartedOnUtc.AddMinutes(-1)
        Assert-True (Write-PipelineExecutionStatus -AccountName fixture -StorageToken fixture -Status 'failed') 'Superseded status was not handled.'
        Assert-True ((Get-BlobHash $script:Blobs[$Script:PipelineStatusBlobName]) -ceq $newerStatus) 'Older status replaced the latest run.'
        foreach ($finalStatusUploaded in @($true, $false)) {
            $Script:DashboardPublicationOutcome = 'DashboardPublished'
            $failed = $false
            try { & $statusFailureCheck } catch { $failed = $_.Exception.Message -like '*DashboardPublishedStatusFailed*' }
            Assert-True ($failed -eq (-not $finalStatusUploaded)) 'Final status failure outcome was not explicit.'
            if (-not $finalStatusUploaded) { Assert-True ($Script:DashboardPublicationOutcome -eq 'DashboardPublishedStatusFailed') 'Published status failure was mislabeled.' }
        }
        Write-Output "$mode publication: $uploadCount upload failures, success, readback and retention checks passed."
        Invoke-ServingFixture -FirstRoot $versions[0].Root -NextRoot $versions[1].Root -FixturePath (Join-Path $tempRoot "serving-$mode") -RootName $rootName -Embedded:($mode -eq 'SelfContained')
    }
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($name in $servingEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $servingEnvironment[$name]) }
}
