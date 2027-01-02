# Build Guide

This directory contains maintainer-facing build, validation, import, and packaging entrypoints.

## Structure

- `manifests/`: explicit build manifests that define artifact inputs and ordering
- `private/`: shared build-system helper functions used by builders and import wrappers
- `generated/`: derived helper outputs rebuilt on demand
- `../src/powershell/Shared/`: canonical shared helper source organized by domain
- `../src/powershell/Validation/`: canonical validation helper source organized by domain
- `azure/`: Azure-specific build sources and build entrypoints
- `Build-*.ps1`: top-level build scripts for generated helper files and Azure package assembly
- `Import-*.ps1`: dot-sourcing wrappers that rebuild generated helper files when needed
- `Invoke-*.ps1`: maintainer validation and workflow-aligned execution entrypoints

## Common commands

```powershell
# Rebuild shared helper outputs under build/generated/
.\build\Build-SharedHelpers.ps1
.\build\Build-ValidationHelpers.ps1

# Rebuild Azure deployment artifacts under azure/
.\build\azure\Build-Runbook.ps1
.\build\azure\Build-FunctionApp.ps1

# Build the stable Function App deployment zip + manifest used by wrappers/CI
.\build\Build-FunctionAppPackage.ps1

# Publish dashboard templates through the supported build-layer contract
.\build\Publish-DashboardTemplates.ps1 -StorageAccountName <storage-account>

# Run the deterministic local and CI-aligned preflight path
.\build\Invoke-RegressionValidation.ps1

# Run the live export path locally against your current Az context
.\build\Invoke-LiveDashboardDryRun.ps1 -UseExistingAzContext

# Rebuild locally, redeploy Azure Automation + Function App, and execute both live validation paths
.\build\Invoke-AzureDeploymentValidation.ps1 -AutomationAccountName aa-defender-reporting -FunctionAppName func-defender-reporting -SkipMdePermissions -FunctionExecutionDatasetPath .\exports

# Exercise only the Function App with a complete seeded dataset
.\build\Invoke-AzureDeploymentValidation.ps1 -AutomationAccountName aa-defender-reporting -FunctionAppName func-defender-reporting -ResourceGroupName rg-defender-reporting -DashboardDeliveryMode Hosted -SkipMdePermissions -FunctionExecutionDatasetPath .\.local\large-datasets\synthetic-50k-1_5m -SkipAutomationValidation

# Build the same Azure zip used by the release and artifact workflows
.\build\Build-AzureReleasePackage.ps1
```

When `-SkipMdePermissions` is paired with Function App execution validation, pass `-FunctionExecutionDatasetPath <dataset>` so the script can reseed the Function App exports container before invocation. Use `-SkipFunctionExecution` only when you intentionally want deployment validation without the final Function App run.
Use `-SkipAutomationValidation` when the Function App is the isolated subject of a test; the default still validates both compute paths. This is useful when a complete Function App dataset is available but the Automation lane is being measured separately.

The Azure builders now assert that the generated runbook, Function App entry point, and template publisher carry current source fingerprints before packaging or deployment. `Build-AzureReleasePackage.ps1` also writes a sibling `.manifest.json` sidecar beside the zip so package provenance, staged `Az.Accounts` version, and artifact fingerprints are easier to audit locally. `build/Publish-DashboardTemplates.ps1` remains the canonical repo-owned publishing contract; `build/azure/Build-TemplatePublisher.ps1` combines it with its focused helper to generate the self-contained `azure/Upload-Templates.ps1` release artifact.

During seeded Function App validation, the script now writes a short-lived control blob at `dashboards/_diagnostics/ExportAndGenerate.control.json` and polls the runtime status blob at `dashboards/_diagnostics/ExportAndGenerate.status.json`. This makes Flex Consumption execution diagnosable even when admin VFS access and built-in log streaming are unavailable.

## Validation hierarchy

Deterministic preflight requires PowerShell 7.6+, Node.js, `PSScriptAnalyzer`, `Az.Accounts`, Bash and real jq. The atomic publication regression runs the generated serving shell for SelfContained, Hosted and Dual, including a fresh embedded zero-dependency sync and `tr`/index-rename failures inside the production conditional-loop caller. Sync failure must leave the prior index and every existing dependency byte unchanged while the serving loop continues.

On Ubuntu, install shell dependencies with `sudo apt-get update && sudo apt-get install --yes --no-install-recommends bash jq`; the validation workflow explicitly installs jq and resolves tools from PATH. On Windows, install Git for Windows and jq (for example, `winget install --id jqlang.jq --exact`), then start a new terminal so PATH is refreshed. Git Bash is discovered beside the PATH-resolved Git executable; jq is resolved from PATH, never from an ignored repository-local tools directory. The fixture only uses `cygpath` on Windows.

For existing tools outside PATH, set `DASHBOARD_SYNC_JQ` and `DASHBOARD_SYNC_BASH` to executable paths before running preflight, or pass `-JqPath` and `-BashPath` to `tests/Invoke-AtomicDashboardPublicationRegression.ps1`. Missing tools fail with installation instructions; tests never download binaries, substitute a mock jq, or silently skip serving checks. Distribution/package-manager versions are not pinned; record `jq --version` with validation evidence. Git Bash checks are not evidence of an Ubuntu run; the Ubuntu workflow remains the platform-specific gate.

Use the validation entrypoints as a layered stack instead of interchangeable scripts:

| Level | When to use it | Entrypoint | Purpose |
| --- | --- | --- | --- |
| 1. Deterministic preflight | Before every PR and before any heavier validation | `.\build\Invoke-RegressionValidation.ps1` | Rebuild generated artifacts, validate manifests, parse scripts, run ScriptAnalyzer, execute shared-helper regressions, run dashboard JS assertions, and smoke-test the committed fixture |
| 2. Live export integration | When export logic, shipped dashboard behavior, or scheduled-update flow changes | `.\build\Invoke-LiveDashboardDryRun.ps1 -UseExistingAzContext` | Exercise the real export and dashboard-generation path locally with live auth and emit the audit/manifests used by the update workflow |
| 3. Azure acceptance | Before merging Azure packaging/runtime changes and before release-sensitive perf changes | `.\build\Invoke-AzureDeploymentValidation.ps1 -AutomationAccountName <name> -FunctionAppName <name>` | Rebuild locally, redeploy Azure Automation and Function App, and run seeded live validation in the hosted environment |

Prefer the lightest level that covers the change you made, then escalate only when the changed surface requires it.

## Fast maintenance loops

When you change `templates/dashboard.modules.json` or any file under `templates/dashboard/`, run the focused dashboard assertions before the heavier preflight path:

```powershell
node .\tests\Assert-DashboardActiveChartSeries.js
node .\tests\Assert-DashboardHistoricalRangeSemantics.js
node .\tests\Assert-DashboardImpactChartSeries.js
node .\tests\Assert-DashboardRemediationViews.js
```

These scripts share the lightweight VM harness in `tests/helpers/dashboard-test-harness.js` and are the quickest way to catch regressions in dashboard filtering, chart aggregation, and remediation-report behavior.

When you change `src/powershell/Shared/**/*.ps1` or `build/azure/runbook-source.ps1`, refresh the generated Azure artifacts before opening a PR:

```powershell
.\build\Build-SharedHelpers.ps1
.\build\azure\Build-Runbook.ps1
.\build\azure\Build-FunctionApp.ps1 -SkipModuleStaging
.\build\azure\Build-TemplatePublisher.ps1
```

Use the default `Build-FunctionApp.ps1` invocation when you only need the generated entry point plus staged modules refreshed in place. Use `Build-FunctionAppPackage.ps1` when you need the stable deployable zip/manifest surface for CI, wrappers, or manual zip deployment. `-SkipModuleStaging` is sufficient for the routine script-only refresh loop.

When you need to refresh the `templates` blob container from a repo checkout, use the canonical `build/Publish-DashboardTemplates.ps1` contract. When you are operating from an extracted Azure release package or through `Setup-AzureResources.ps1`, use the generated, self-contained `azure/Upload-Templates.ps1` artifact. Both entrypoints support `-WhatIf` and use the same build-owned implementation.

## Memory-sensitive pipeline changes

Only the Automation build omits the NVD collection and offline payload inspection functions listed in `build/azure/Build-Runbook.ps1`. It retains NVD enrichment, the publication reader and row counting. Keep the full helper bundle for local tools and Functions. When adding a caller, remove its dependencies from the exclusion list. The build detects literal references, including quoted names, but cannot resolve dynamically constructed commands. The embedded fingerprint identifies the canonical source bundle. Use the package manifest for the exact artifact hash.

The build strips ordinary comments and blank lines from the generated runbook and checks the remaining code tokens. Edit the readable sources and run `Test-RunbookIndentationCompaction` through `tests/Run-SharedHelperRegression.ps1` after changing compaction.

The generated Automation runbook and Function App share the same source, but the high-cardinality paths have different runtime boundaries. Content-store publication in `src/powershell/Shared/Core/Core.ps1` uses disk partitions and transactional staged files. High-cardinality content-only normalization uses the compiled streaming projector in `src/powershell/Shared/Core/CompiledVulnContentProjector.ps1`; machine or Advanced Hunting/NVD enrichment inputs remain on the compatibility path until a compiled enrichment join is available.

When changing either path, validate both a content-only large synthetic dataset and the synthetic enrichment/legacy regressions. The former proves bounded partition/ref projection and true transient telemetry; the latter protects machine tags, device users, inventory, NVD fields, Unicode, optional properties, and legacy wire-format compatibility. Deterministic preflight copies the minimal synthetic legacy fixture into temporary storage and validates both dashboard packages without root exports or checked-in generated dashboards/PDFs. Keep live outputs private and out of logs and PR evidence. Use `tests/Invoke-AzureRunbookValidation.ps1 -ValidatePublishedSemanticParity` for a separately authorized guarded Azure proof. Its exact-byte comparison is reserved for the compiled standard payload; enriched compatibility runs use canonical expanded-row comparison when lookup insertion order differs.

The accepted Automation ceiling is a true pre-trim working-set peak below 400 MB, with working set, private memory, GC heap, and elapsed time reviewed separately. Status-blob phase samples are useful for diagnosis but must not replace compiled pre-trim telemetry. Do not hand-edit the generated runbook after these changes; rebuild it with `Build-Runbook.ps1` and review the generated fingerprint.

## User-facing scripts

The repository root keeps the scripts that new users are most likely to need directly:

- `Invoke-VulnerabilityExport.ps1`
- `Generate-VulnerabilityDashboard.ps1`
- `Setup-AzureResources.ps1`
- `Setup-GitHubActionServicePrincipal.ps1`

## Artifact manifests

The generated helper bundles are no longer assembled by scanning a flat source folder and sorting by filename. Instead, each artifact has an explicit manifest under `build/manifests/` that defines:

- the source roots owned by the artifact
- the ordered list of source files to concatenate
- the output path for the generated artifact

This makes dependency order explicit, lets the regression preflight catch orphaned source files, and makes the source tree easier for agents to navigate by domain instead of by numeric filename prefixes.

### Manifest guardrails

- `sourceRoots` define the only tracked source directories an artifact is allowed to claim.
- Every `sourceFiles` entry must live under one of that manifest's `sourceRoots`.
- Generated `outputPath` values must stay outside tracked source roots.
- A tracked source file should be owned by one artifact manifest only.
- When you change a manifest or a file under one of its source roots, rebuild the generated artifact before opening a PR.

These checks now fail fast in the build helpers and in the deterministic preflight so manifest drift is easier to catch before CI.

Generated helper artifacts now also carry an embedded content fingerprint derived from the output path, manifest, build script, and ordered source files. The output path is intentional: the fingerprint attests that the helper was built for a specific generated destination, so moving or renaming the artifact should force a rebuild instead of silently reusing a fingerprint from a different path. Import wrappers rebuild when that fingerprint no longer matches, so helper freshness no longer depends on filesystem timestamps alone.

## Agent-safe maintenance patterns

- Treat files under `src/powershell/`, `build/private/`, `build/manifests/`, and `build/azure/` as the source of truth.
- Do not hand-edit `build/generated/*.ps1`, `azure/Invoke-DashboardPipeline.ps1`, or `azure/function-app/ExportAndGenerate/run.ps1`; regenerate them from the tracked sources instead.
- When you add a new maintainer entrypoint or review lane, update the corresponding maintainer docs in `build/README.md`, `tests/README.md`, or `docs/workflows.md` in the same change.
- Prefer shared helpers under `build/private/` and `tests/helpers/` over copying utility functions into new scripts.

## CODEOWNERS and review ownership

The repository now keeps review ownership in `.github/CODEOWNERS`.

- Canonical source files stay owned at the source-of-truth layer (`src/powershell/`, `build/private/`, `build/manifests/`, `build/azure/runbook-source.ps1`, root maintainer entrypoints, and docs/tests).
- Tracked derived artifacts such as `azure/Invoke-DashboardPipeline.ps1` and `VulnerabilityDashboard.html` are still code-owned so PRs that touch them get review coverage, but they should be regenerated from their owning sources instead of edited directly.
- Ignored generated artifacts such as `build/generated/*.ps1` and `azure/function-app/ExportAndGenerate/run.ps1` are not tracked by git, so CODEOWNERS cannot match them directly; review the source files that generate them.

## Staged dashboard workflow

`Generate-VulnerabilityDashboard.ps1` now supports splitting the expensive normalization step from later packaging and validation work:

```powershell
# Reuse or create the normalized payload cache and optionally materialize it
.\Generate-VulnerabilityDashboard.ps1 -DirectoryPath .\exports -ExportMachineData:$false -NormalizeOnly -NormalizedPayloadOutputPath .\.local\payload\dashboard-payload.json.gz

# Build HTML later from that normalized payload without re-normalizing exports
.\Generate-VulnerabilityDashboard.ps1 -DirectoryPath .\exports -ExportMachineData:$false -PackageOnly -NormalizedPayloadInputPath .\.local\payload\dashboard-payload.json.gz -OutputPath .\VulnerabilityDashboard.html -DualPackage

# Re-run validation; use -ForceFullValidation to bypass the attested fast-path
.\Generate-VulnerabilityDashboard.ps1 -DirectoryPath .\exports -OutputPath .\VulnerabilityDashboard.html -ValidateOnly
```

Large-dataset validation writes and consumes a sibling `.validation.json` sidecar beside the HTML. Once a full semantic validation passes for a given source fingerprint and payload SHA, later `-ValidateOnly` runs can skip the full replay when the dashboard still embeds the same normalized payload bytes.

When you need both delivery models, prefer `-DualPackage` over separate self-contained and split-assets runs. That keeps both outputs aligned to the same normalized payload artifact and avoids a second normalization pass.
