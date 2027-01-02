. (Join-Path -Path $PSScriptRoot -ChildPath 'ArtifactManifestTools.ps1')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-AzureArtifactBuildContext {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BuildScriptRoot
    )

    $buildRoot = Split-Path -Path $BuildScriptRoot -Parent
    $repoRoot = Split-Path -Path $buildRoot -Parent

    return [PSCustomObject]@{
        BuildRoot = $buildRoot
        RepoRoot = $repoRoot
        BuildSharedHelpersPath = Join-Path -Path $buildRoot -ChildPath 'Build-SharedHelpers.ps1'
        SharedHelpersPath = Join-Path -Path $buildRoot -ChildPath 'generated\shared-helpers.ps1'
        RunbookSourcePath = Join-Path -Path $BuildScriptRoot -ChildPath 'runbook-source.ps1'
        RunbookOutputPath = Join-Path -Path $repoRoot -ChildPath 'azure\Invoke-DashboardPipeline.ps1'
        FunctionAppRoot = Join-Path -Path $repoRoot -ChildPath 'azure\function-app'
    }
}

function Assert-BuildPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Leaf', 'Container')]
        [string]$PathType
    )

    if (-not (Test-Path -LiteralPath $Path -PathType $PathType)) {
        throw "Required path not found: $Path"
    }
}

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

function Get-AzurePackageManifestPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PackagePath
    )

    $packageDirectory = Split-Path -Path $PackagePath -Parent
    $packageBaseName = [System.IO.Path]::GetFileNameWithoutExtension($PackagePath)
    if ([string]::IsNullOrWhiteSpace($packageDirectory) -or [string]::IsNullOrWhiteSpace($packageBaseName)) {
        throw "Could not derive a package manifest path from '$PackagePath'."
    }

    return Join-Path -Path $packageDirectory -ChildPath ($packageBaseName + '.manifest.json')
}

function Get-AzureFunctionAppPackageDefaultOutputPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    return Join-Path -Path $RepoRoot -ChildPath '.local\local-reports\function-app-package\defender-reporting-function-app.zip'
}

function Get-AzureSharedAssemblyInput {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$BuildContext,

        [Parameter(Mandatory = $true)]
        [string]$Marker
    )

    Assert-BuildPath -Path $BuildContext.BuildSharedHelpersPath -PathType Leaf
    Assert-BuildPath -Path $BuildContext.RunbookSourcePath -PathType Leaf

    & $BuildContext.BuildSharedHelpersPath

    Assert-BuildPath -Path $BuildContext.SharedHelpersPath -PathType Leaf
    $sharedHelpersFingerprint = Read-PowerShellArtifactEmbeddedFingerprint -Path $BuildContext.SharedHelpersPath
    if ([string]::IsNullOrWhiteSpace($sharedHelpersFingerprint)) {
        throw "Generated shared helpers '$($BuildContext.SharedHelpersPath)' are missing fingerprint metadata. Re-run '$($BuildContext.BuildSharedHelpersPath)'."
    }

    $runbookSource = Get-Content -Path $BuildContext.RunbookSourcePath -Raw
    $sharedHelpers = Get-Content -Path $BuildContext.SharedHelpersPath -Raw
    $lineEnding = if ($runbookSource.Contains("`r`n")) { "`r`n" } else { "`n" }
    $normalizedMarker = $Marker -replace "`r?`n", $lineEnding
    $sharedHelpersText = if ($sharedHelpers -is [System.Array]) {
        @($sharedHelpers) -join $lineEnding
    }
    else {
        [string]$sharedHelpers
    }

    return [PSCustomObject]@{
        RunbookSource = $runbookSource
        LineEnding = $lineEnding
        NormalizedMarker = $normalizedMarker
        NormalizedSharedHelpers = ($sharedHelpersText -replace "`r?`n", $lineEnding).TrimEnd()
        SharedHelpersFingerprint = $sharedHelpersFingerprint
    }
}

function Assert-AzureArtifactFingerprint {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ArtifactPath,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedFingerprint,

        [Parameter(Mandatory = $true)]
        [string]$ArtifactDescription
    )

    Assert-BuildPath -Path $ArtifactPath -PathType Leaf
    $artifactContent = Get-Content -LiteralPath $ArtifactPath -Raw -ErrorAction Stop
    $embeddedFingerprint = $null
    $fingerprintMatches = [System.Text.RegularExpressions.Regex]::Matches($artifactContent, '(?m)^# ArtifactFingerprint:\s*([0-9a-f]{64})\s*$')
    if ($fingerprintMatches.Count -gt 0) {
        $embeddedFingerprint = $fingerprintMatches[$fingerprintMatches.Count - 1].Groups[1].Value.ToLowerInvariant()
    }
    if ([string]::IsNullOrWhiteSpace($embeddedFingerprint)) {
        throw "$ArtifactDescription '$ArtifactPath' is missing embedded fingerprint metadata."
    }

    if ($embeddedFingerprint -ne $ExpectedFingerprint) {
        throw "$ArtifactDescription '$ArtifactPath' does not match the expected source fingerprint. Expected '$ExpectedFingerprint' but found '$embeddedFingerprint'."
    }

    return [PSCustomObject]@{
        ArtifactPath = $ArtifactPath
        Fingerprint = $embeddedFingerprint
    }
}

function Get-AzAccountsModuleStagingSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ModuleRoot,

        [Parameter(Mandatory = $false)]
        [string]$RepoRoot
    )

    Assert-BuildPath -Path $ModuleRoot -PathType Container
    $manifestCandidates = @(
        Get-ChildItem -LiteralPath $ModuleRoot -Filter 'Az.Accounts.psd1' -Recurse -File -ErrorAction Stop
    )
    if ($manifestCandidates.Count -eq 0) {
        throw "No Az.Accounts module manifest was found under '$ModuleRoot'."
    }

    $manifestValidationFailures = [System.Collections.Generic.List[object]]::new()
    $validManifests = foreach ($manifestCandidate in $manifestCandidates) {
        $manifestDisplayPath = if (-not [string]::IsNullOrWhiteSpace($RepoRoot) -and (Test-ArtifactPathWithinRoot -Path $manifestCandidate.FullName -Root $RepoRoot)) {
            Get-RepoRelativeDisplayPath -Path $manifestCandidate.FullName -RepoRoot $RepoRoot
        }
        else {
            $manifestCandidate.FullName
        }

        try {
            $moduleManifest = Test-ModuleManifest -Path $manifestCandidate.FullName -ErrorAction Stop
            [PSCustomObject]@{
                Path = $manifestCandidate.FullName
                DisplayPath = $manifestDisplayPath
                ModuleVersion = [version]$moduleManifest.Version
            }
        }
        catch {
            $validationMessage = if ($_.Exception -and -not [string]::IsNullOrWhiteSpace([string]$_.Exception.Message)) {
                [string]$_.Exception.Message
            }
            else {
                [string]$_
            }

            $manifestValidationFailures.Add([PSCustomObject]@{
                    Path = $manifestCandidate.FullName
                    DisplayPath = $manifestDisplayPath
                    Error = (($validationMessage -replace '\s+', ' ').Trim())
                }) | Out-Null
            continue
        }
    }

    $orderedValidManifests = @($validManifests | Sort-Object -Property ModuleVersion -Descending)
    $selectedManifest = $orderedValidManifests | Select-Object -First 1
    if ($null -eq $selectedManifest) {
        $failurePreview = @(
            $manifestValidationFailures |
                Select-Object -First 5 |
                ForEach-Object { "'$($_.DisplayPath)': $($_.Error)" }
        )
        $failureSuffix = if ($failurePreview.Count -gt 0) {
            " Validation failures: {0}{1}" -f ($failurePreview -join '; '), $(if ($manifestValidationFailures.Count -gt $failurePreview.Count) { '; ...' } else { '' })
        }
        else {
            ''
        }

        throw "Az.Accounts staging under '$ModuleRoot' does not contain a valid module manifest after checking $($manifestCandidates.Count) candidate(s).$failureSuffix"
    }

    $fileCount = @(Get-ChildItem -LiteralPath $ModuleRoot -Recurse -File -ErrorAction Stop).Count
    if ($fileCount -lt 5) {
        throw "Az.Accounts staging under '$ModuleRoot' is incomplete (found $fileCount file(s))."
    }

    $manifestDisplayPath = [string]$selectedManifest.DisplayPath
    $bundledVersions = @(
        $orderedValidManifests |
            Sort-Object -Property ModuleVersion -Descending -Unique |
            ForEach-Object { $_.ModuleVersion.ToString() }
    )
    $bundledManifestPaths = @(
        $orderedValidManifests |
            ForEach-Object { [string]$_.DisplayPath }
    )

    return [PSCustomObject]@{
        ModuleRoot = $ModuleRoot
        ManifestPath = $selectedManifest.Path
        ManifestDisplayPath = $manifestDisplayPath
        ModuleVersion = $selectedManifest.ModuleVersion.ToString()
        BundledVersions = $bundledVersions
        BundledManifestPaths = $bundledManifestPaths
        FileCount = $fileCount
        InvalidManifestCandidateCount = $manifestValidationFailures.Count
    }
}

function Initialize-AzureFunctionAppArtifactState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$BuildContext
    )

    $buildScriptPath = Join-Path -Path $BuildContext.BuildRoot -ChildPath 'azure\Build-FunctionApp.ps1'
    $entryPointPath = Join-Path -Path $BuildContext.FunctionAppRoot -ChildPath 'ExportAndGenerate\run.ps1'
    $moduleRoot = Join-Path -Path $BuildContext.FunctionAppRoot -ChildPath 'Modules\Az.Accounts'

    if (Test-Path -LiteralPath $buildScriptPath -PathType Leaf) {
        & $buildScriptPath | ForEach-Object { Write-Host $_ }
    }
    elseif ((Test-Path -LiteralPath $entryPointPath -PathType Leaf) -and (Test-Path -LiteralPath $moduleRoot -PathType Container)) {
        # Prebuilt release-package flow: the generated entry point and staged modules
        # are already present even though the source build script is not shipped.
    }
    else {
        throw "Function App build script not found at $buildScriptPath and prebuilt artifacts are incomplete. Expected '$entryPointPath' and '$moduleRoot'."
    }

    $sharedHelpersFingerprint = Read-PowerShellArtifactEmbeddedFingerprint -Path $BuildContext.SharedHelpersPath
    if ([string]::IsNullOrWhiteSpace($sharedHelpersFingerprint)) {
        throw "Generated shared helpers '$($BuildContext.SharedHelpersPath)' are missing fingerprint metadata."
    }

    $entryPointFingerprintState = Assert-AzureArtifactFingerprint -ArtifactPath $entryPointPath -ExpectedFingerprint $sharedHelpersFingerprint -ArtifactDescription 'Azure Function App entry point artifact'
    $moduleSummary = Get-AzAccountsModuleStagingSummary -ModuleRoot $moduleRoot -RepoRoot $BuildContext.RepoRoot

    return [PSCustomObject]@{
        BuildScriptPath = $buildScriptPath
        EntryPointPath = $entryPointPath
        ModuleRoot = $moduleRoot
        SharedHelpersFingerprint = $sharedHelpersFingerprint
        EntryPointFingerprintState = $entryPointFingerprintState
        ModuleSummary = $moduleSummary
    }
}

function Select-RunbookContent {
    param([string]$Content, [string[]]$Exclude)
    if (-not $Exclude) { return $Content }

    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Content, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count) { throw "Cannot select runbook helpers: $($parseErrors[0].Message)" }

    $definitions = @{}
    foreach ($statement in $ast.EndBlock.Statements) {
        if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $statement.Name -in $Exclude) {
            $definitions.Add($statement.Name, $statement.Extent)
        }
    }
    if ($definitions.Count -ne $Exclude.Count) { throw 'Runbook helper exclusions no longer match the top-level definitions.' }

    # Work backwards so the original parser offsets remain valid.
    $result = [System.Text.StringBuilder]::new($Content)
    foreach ($span in ($definitions.Values | Sort-Object StartOffset -Descending)) {
        [void]$result.Remove($span.StartOffset, $span.EndOffset - $span.StartOffset)
    }
    $remaining = $result.ToString()
    # Include literal names in strings (e.g. callbacks) as well as direct calls.
    $pattern = ($Exclude | ForEach-Object { [regex]::Escape($_) }) -join '|'
    if ($remaining -match "\b($pattern)\b") { throw "Runbook still references excluded helper $($Matches[0])." }
    return $remaining
}

function ConvertTo-CompactPowerShellIndentation {
    <#
    .SYNOPSIS
        Rewrites leading four-space indentation of PowerShell code lines as tabs.
    .DESCRIPTION
        Azure Automation rejects runbook content larger than 1 MiB. Lines inside multi-line string tokens
        (here-strings, embedded C#/HTML/JavaScript) are left byte-for-byte unchanged, so only insignificant
        PowerShell indentation is rewritten by default. TrimRunbook also removes ordinary comments and blank lines.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Content,
        [switch]$TrimRunbook
    )

    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Content, [ref]$tokens, [ref]$parseErrors)
    if (@($parseErrors).Count -gt 0) {
        throw "Cannot compact indentation of content with parse errors: $(@($parseErrors)[0].Message)"
    }

    $lineEnding = if ($Content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = $Content -split "`r?`n"
    $inHeader = $true
    $preservedLines = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($token in $tokens) {
        $span = $token.Extent
        if ($TrimRunbook -and $token.Kind -eq 'LineContinuation') {
            [void]$preservedLines.Add($span.EndLineNumber)
        }
        if ($token.Kind -notin 'Comment', 'NewLine') { $inHeader = $false }
        if ($TrimRunbook -and $token.Kind -eq 'Comment' -and
            -not ($inHeader -and $token.Text.StartsWith('<#')) -and
            $token.Text -notmatch '^#(Requires\b| ArtifactFingerprint:)') {
            $first = $span.StartLineNumber - 1
            $last = $span.EndLineNumber - 1
            # Leave inline block comments alone. They can separate adjacent tokens.
            if ($token.Text.StartsWith('#') -or
                ($lines[$first].Substring(0, $span.StartColumnNumber - 1).Trim() -eq '' -and
                 $lines[$last].Substring($span.EndColumnNumber - 1).Trim() -eq '')) {
                $lines[$first] = $lines[$first].Substring(0, $span.StartColumnNumber - 1).TrimEnd()
                for ($i = $first + 1; $i -le $last; $i++) { $lines[$i] = '' }
                continue
            }
        }
        if ($token.Kind -ne 'NewLine' -and $span.EndLineNumber -gt $span.StartLineNumber) {
            for ($lineNumber = $token.Extent.StartLineNumber + 1; $lineNumber -le $token.Extent.EndLineNumber; $lineNumber++) {
                [void]$preservedLines.Add($lineNumber)
            }
        }
    }

    $outputLines = [System.Collections.Generic.List[string]]::new()
    for ($index = 0; $index -lt $lines.Length; $index++) {
        if ($preservedLines.Contains($index + 1)) { $outputLines.Add($lines[$index]); continue }
        $line = $lines[$index]
        if ($TrimRunbook -and [string]::IsNullOrWhiteSpace($line) -and $index -lt $lines.Length - 1) {
            continue
        }
        $indentLength = $line.Length - $line.TrimStart(' ').Length
        if ($indentLength -ge 4) {
            $line = ("`t" * [math]::Floor($indentLength / 4)) + (' ' * ($indentLength % 4)) + $line.Substring($indentLength)
        }
        $outputLines.Add($line)
    }
    $result = $outputLines -join $lineEnding
    if ($TrimRunbook) {
        # A lost newline after a continuation or a changed literal must fail the build.
        $after = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($result, [ref]$after, [ref]$parseErrors)
        if ($parseErrors.Count) { throw "Invalid compacted runbook: $($parseErrors[0].Message)" }
        $significant = { $_.Kind -notin 'NewLine', 'Comment' }
        $beforeCode = $tokens.Where($significant)
        $afterCode = $after.Where($significant)
        if ($beforeCode.Count -ne $afterCode.Count) { throw 'Runbook compaction changed the token count.' }
        for ($i = 0; $i -lt $beforeCode.Count; $i++) {
            if ($beforeCode[$i].Kind -ne $afterCode[$i].Kind -or
                -not $beforeCode[$i].Text.Equals($afterCode[$i].Text, [StringComparison]::Ordinal)) {
                throw "Runbook compaction changed code at line $($beforeCode[$i].Extent.StartLineNumber)."
            }
        }
    }
    return $result
}

function Write-Utf8BomFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Content
    )

    Initialize-ParentDirectory -Path $Path
    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($true))
}
