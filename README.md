# Defender Vulnerability Reporting Dashboard

<img width="2592" height="1641" alt="image" src="https://github.com/user-attachments/assets/5249ddf2-1c42-4bc7-bcaa-d19aecd19841" />

Defender for Endpoint vulnerability reporting has always been a pain point, and this felt like a great opportunity to use AI-assisted coding to build a dashboard without a dependency on Power BI or other expensive tools. The result is a PowerShell-built dashboard that defaults to a self-contained HTML artifact for direct-open use, with an opt-in split-assets mode for hosted deployments, along with validation tooling, Azure automation assets, GitHub Actions workflows, and PDF report generation.

The dashboard workflow can publish Nathan’s approved demo exports and HTML to the single-commit `demo-data` branch (never `main`) only from `nathanmcnulty/defender-reporting` on `refs/heads/main`, or from a private repository under its existing rules. Keep the owner workflow disabled until its configured OIDC tenant is verified as the approved demo tenant; source checks alone cannot establish that binding. The PDF workflow remains private-only, unchanged, and disabled for public use, with no publishing steps. Ordinary local outputs stay ignored. Regression tests use deterministic synthetic datasets in temporary directories and minimal synthetic legacy fixtures under `tests/fixtures/`; do not include tenant data in test or PR evidence. Removing current-tree outputs does not remove historical copies; issue #68 remains open for the separate private historical response. See [GitHub Actions setup](docs/github-actions-setup.md) for the admission matrix and exact output allowlist.

## How it works

```mermaid
flowchart LR
    A["Microsoft Defender for Endpoint"] --> B["Invoke-VulnerabilityExport.ps1"]
    B --> C["VulnExport_current.json.gz"]
    B --> D["VulnHistory_YYYY.json.gz"]
    B --> E["Machines_Current.json.gz<br/>Machines_History.json.gz"]
    B --> F["AdvancedHunting_Current.json.gz<br/>(optional)"]
    B --> J["NvdCve_Current.json.gz<br/>(optional)"]
    C --> G["Generate-VulnerabilityDashboard.ps1"]
    D --> G
    E --> G
    F --> G
    J --> G
    G --> K["VulnContentDictionary.json.gz<br/>VulnCurrentRefs.json.gz<br/>(optional sidecars)"]
    G --> H["VulnerabilityDashboard.html"]
    H --> I["reports/*.pdf"]
```

## Quick start

Use PowerShell 7.6 or later for maintained scripts. See [the baseline policy](docs/powershell-baseline.md) for source ownership and the separate live Azure acceptance gate.

1. Export data from Defender for Endpoint.

```powershell
$secret = Read-Host -AsSecureString -Prompt 'Enter client secret'
.\Invoke-VulnerabilityExport.ps1 `
    -TenantId 'your-tenant-id' `
    -AppId 'your-app-id' `
    -AppSecret $secret `
    -OutputPath .\exports `
    -IncludeAdvancedHunting
```

The exporter creates the requested output directory before authentication, including on a clean checkout. An empty optional Advanced Hunting query does not discard other enrichment; if all three queries are empty, the prior enrichment store remains unchanged.

2. Generate and validate the default self-contained dashboard.

```powershell
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -OutputPath .\VulnerabilityDashboard.html `
    -ExportMachineData $false `
    -Validate
```

3. Generate the hosted split-assets variant when you want browser caching and smaller HTML.

```powershell
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -OutputPath .\VulnerabilityDashboard.Hosted.html `
    -ExportMachineData $false `
    -SplitAssets `
    -Validate
```

Recommended convention: keep `VulnerabilityDashboard.html` as the direct-open artifact, and use `VulnerabilityDashboard.Hosted.html` for the hosted build. The hosted build writes a sibling `VulnerabilityDashboard.Hosted.assets\` directory with grouped hosted assets:

- `runtime\` for the core dashboard CSS/JS plus `pako`
- `vendor\` for chart runtime assets
- `data\summary.json` for the lightweight hosted filter catalog and `data\payload.json.gz` for the full compressed row payload
- `optional\` for the lazily loaded PDF export controller and bundle

4. Generate both outputs from one normalized payload when you need to support hosted and non-hosted consumers at the same time.

```powershell
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -OutputPath .\VulnerabilityDashboard.html `
    -ExportMachineData $false `
    -DualPackage `
    -Validate
```

This writes `VulnerabilityDashboard.html` plus `VulnerabilityDashboard.Hosted.html` and `VulnerabilityDashboard.Hosted.assets\` from the same normalized payload.

Hosted dashboards now support URL-based shared view state. When you change the report, filters, or remediation mode, the hosted URL keeps that state in a `view=` query parameter, and the footer exposes **Copy View Link** so you can share the current dashboard view directly. If no `view=` parameter is present, the dashboard opens with the normal clean default state.

Hosted dashboards now also use a summary-first load path: the browser fetches the small `data\summary.json` filter catalog first so the toolbar/filter shell can initialize sooner, while the full `data\payload.json.gz` continues loading in parallel for row materialization and report data.

## Large-data memory behavior

Content-store publication is disk-partitioned. The publisher scatters observations into device and content partitions, retains only the active partition's deduplication map and templates, and carries unresolved references through staged files. Publication remains transactional and produces the same dictionary/ref formats; only dictionary ordering is explicitly marked as partitioned. Consumers must treat ref ordering as non-contractual and expand rows by reference identity.

For high-cardinality workloads, normalization selects the compiled streaming projector (`compiled-bounded-standard-payload`). It writes dictionary fragments, refs, machine and CVE enrichment joins, inventory references, and vulnerability rows through UTF-8 and gzip streams; preserves the production observed-window merge; releases completed lookup collections before payload assembly; and reports working-set, private-memory, and GC-heap checkpoints. Lower-cardinality direct-payload workloads (the Azure runbook and Function App) also use the compiled projector by default, with an in-process-compatible payload contract that produces the same payload bytes as the PowerShell normalizer and shares the normalized payload cache. Set the runbook parameter `UseCompiledNormalization` to `false` to use the PowerShell compatibility normalizer, which also remains the fallback when a direct payload is not requested or a lookup comparer is unsupported.

The bounded path is intended to preserve existing exports. Machine tags may be encoded as either a scalar or an array, and Advanced Hunting inventory, device-user, CVE, and NVD fields remain optional. Use the large-data lanes in [`tests/README.md`](tests/README.md) and the acceptance thresholds in [`docs/performance-gate-playbook.md`](docs/performance-gate-playbook.md) before changing partition sizing or normalization behavior.

5. Re-run validation later without regenerating the HTML.

```powershell
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -OutputPath .\VulnerabilityDashboard.html `
    -ValidateOnly
```

6. Split normalization, packaging, and validation when you want reusable payload artifacts or cheaper repeat validation.

```powershell
# Materialize a reusable normalized payload plus manifest
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -ExportMachineData $false `
    -NormalizeOnly `
    -NormalizedPayloadOutputPath .\.local\payload\dashboard-payload.json.gz

# Build the HTML later from that normalized payload without re-normalizing exports
.\Generate-VulnerabilityDashboard.ps1 `
    -DirectoryPath .\exports `
    -ExportMachineData $false `
    -PackageOnly `
    -NormalizedPayloadInputPath .\.local\payload\dashboard-payload.json.gz `
    -OutputPath .\VulnerabilityDashboard.html `
    -DualPackage
```

`-PackageOnly` writes a sibling validation sidecar next to the HTML. After one successful full large-dataset semantic validation, later `-ValidateOnly` runs can reuse a versioned attestation when the dashboard still embeds the exact same normalized payload bytes. Use `-ForceFullValidation` when you explicitly want to bypass that fast-path and replay the full semantic audit. The large sign-off wrapper at `tests\Invoke-LargeDatasetValidation.ps1` should be run with `-ValidationMode semantic -ForceFullValidation` so semantic sign-off always means a fresh replay.

For managed identity auth, Azure provisioning, and GitHub workflow setup, use the linked docs below.

## Dashboard packaging modes

`Generate-VulnerabilityDashboard.ps1` supports three delivery modes:

- Default: a self-contained HTML dashboard that can be opened directly from disk and works well for offline or file-share workflows.
- `-SplitAssets`: a hosted variant that writes relative asset files beside the HTML so browsers can cache the CSS, JavaScript, libraries, summary catalog, and compressed payload independently.
- `-DualPackage`: writes both outputs from one normalized payload so offline users can keep the self-contained HTML while hosted users get the split-assets variant.

Recommended project convention:

- Outside the verified owner demo, keep live `VulnerabilityDashboard.html` and exports in access-controlled storage. Private repository status does not protect a separate public Pages or external storage destination.
- When you need both delivery models, generate `VulnerabilityDashboard.Hosted.html` with `-DualPackage` so both outputs share the same normalized payload bytes.

Azure note: `Setup-AzureResources.ps1` resolves this automatically. With `-IncludeContainerApp`, Azure defaults to the hosted split-assets mode. Without a Container App, Azure defaults to the self-contained mode unless you override it.

Use the split-assets mode when you plan to serve the dashboard over HTTP or HTTPS. Browsers commonly restrict `fetch` from `file://` URLs, so the split-assets variant is not intended to replace the direct-open self-contained output.

For local testing of the split-assets build, use a local HTTP server instead of opening the HTML file directly from disk.

## Documentation

| Topic | What it covers |
|---|---|
| [Roadmap](docs/roadmap.md) | Product priorities, future work, and the decisions that remain open |
| [Update an existing Azure deployment](docs/azure-update.md) | Discover and confirm publishers and update from the Azure release package |
| [Azure setup](docs/azure-setup.md) | API permissions, authentication options, Azure Automation provisioning, and Container App publishing |
| [Build guide](build/README.md) | Maintainer-facing build, validation, and packaging entrypoints |
| [GitHub Actions setup](docs/github-actions-setup.md) | OIDC service principal setup, required repository secrets, and branch protection guidance |
| [Performance baselines](docs/performance-baselines.md) | Merge-tracked durable benchmark ranges and accepted baseline notes |
| [Performance gate playbook](docs/performance-gate-playbook.md) | Maintainer workflow for hot-phase review, benchmarking cadence, and Azure acceptance |
| [Source layout](docs/source-layout.md) | Domain-based PowerShell source tree, artifact manifests, and maintainer workflow |
| [Workflow notes](docs/workflows.md) | What each workflow does and when to use it |
| [Changelog](CHANGELOG.md) | Release-style summary of notable changes |

## Core scripts

| Script | Purpose |
|---|---|
| `Invoke-VulnerabilityExport.ps1` | Downloads Defender exports and writes the canonical gzip data store |
| `Generate-VulnerabilityDashboard.ps1` | Builds the dashboard in self-contained or split-assets form and can validate the result |
| `build/Validate-DashboardReports.ps1` | Validates an existing dashboard HTML against local exports |
| `Setup-AzureResources.ps1` | Provisions Azure compute (Automation Account or Function App), storage, scheduling, and optional Container App hosting |
| `Setup-GitHubActionServicePrincipal.ps1` | Creates the Entra app and federated credential for GitHub Actions OIDC |

## Maintainer entry points

The root scripts above are the primary user-facing entrypoints. Maintainer and agent workflows should use the repo-owned guides for the rest of the control plane:

- [`build/README.md`](build/README.md) for build, generated-artifact, and validation entrypoints
- [`tests/README.md`](tests/README.md) for regression, semantic-review, benchmark, and hosted-smoke lanes
- [`docs/workflows.md`](docs/workflows.md) for GitHub Actions workflow behavior and when each workflow is expected to run

## Canonical data files

| File | Purpose |
|---|---|
| `exports/VulnExport_current.json.gz` | Current open vulnerability row versions |
| `exports/VulnHistory_YYYYQn.json.gz` | Historical row versions closed during each quarter |
| `exports/VulnHistoryRows_YYYYQn.json.gz` | Historical row observation detail used for window normalization |
| `exports/VulnContentDictionary.json.gz` | Shared vulnerability content dictionary for content-store mode |
| `exports/VulnCurrentRefs.json.gz` | Current vulnerability references into the content dictionary |
| `exports/VulnHistoryRefs_YYYYQn.json.gz` | Historical vulnerability references into the content dictionary |
| `exports/Machines_Current.json.gz` | Latest known state per device |
| `exports/Machines_History_YYYYQn.json.gz` | Machine state changes by quarter |
| `exports/AdvancedHunting_Current.json.gz` | Latest known CVE enrichment from Advanced Hunting |
| `exports/NvdCve_Current.json.gz` | Optional NVD CVE enrichment used during normalization |

## Delivery paths

```mermaid
flowchart TD
    A["Same export and generation scripts"] --> B["Run locally"]
    A --> C["Run in Azure Automation"]
    A --> D["Run in GitHub Actions (owner main or private repositories)"]
    A --> H["Run in Azure Function App"]
    B --> E["Open HTML directly"]
    C --> F["Publish to blob storage\nand optional Container App"]
    D --> G["Validate and publish allowlisted dashboard outputs"]
    H --> F
```

## Notes

- The dashboard workflow admits the exact owner repository on `main`, plus private repositories; unknown visibility elsewhere fails closed. Keep it disabled until the approved demo tenant binding is verified. PDF export remains private-only and does not publish outputs. Exporter logs can expose RBAC group IDs and counts, so owner demo activation also approves those logs.
- Build sources and build scripts now live under `build/`.
- `build/generated/shared-helpers.ps1`, `build/generated/validation-helpers.ps1`, and `azure/function-app/ExportAndGenerate/run.ps1` are generated on demand and ignored by git.
- `azure/Invoke-DashboardPipeline.ps1` is generated from the `build/` sources. Regenerate it with `build/azure/Build-Runbook.ps1` in the same PR; CI fails when it is stale.
- Edit `src/powershell/Shared/**/*.ps1`, `src/powershell/Validation/**/*.ps1`, and `build/azure/runbook-source.ps1`; the generated helper bundles are driven by `build/manifests/*.json`, so update the relevant manifest when you add or reorder source files.
- Run `node .\tests\Assert-DashboardActiveChartSeries.js`, `node .\tests\Assert-DashboardHistoricalRangeSemantics.js`, `node .\tests\Assert-DashboardImpactChartSeries.js`, and `node .\tests\Assert-DashboardRemediationViews.js` when you want the fast dashboard-JavaScript smoke path before the heavier maintainer preflight.
- Run `./build/Invoke-RegressionValidation.ps1` for the deterministic local and PR-aligned preflight path.
- Run `./tests/Invoke-HotPhaseReview.ps1 -DirectoryPath <dataset>` when you want a local phase-and-memory review before taking changes to the heavier benchmark or Azure paths.
- Run `./tests/New-BenchmarkDataset.ps1 -DatasetId benchmark-medium-v1` to materialize the standard durable benchmark dataset before recording baseline captures.
- Run `./tests/New-BenchmarkDataset.ps1 -DatasetId benchmark-large-50k-v1` to register or refresh the reusable 50k-device large Azure seed without regenerating it when the cached dataset already exists.
- Run `./tests/New-SyntheticSnapshotDelta.ps1 -SourcePath <large-seed> -OutputPath <delta-overlay> -TargetLatestDate <yyyy-MM-dd>` when you want to replay a fresh incoming vulnerability export date on top of an existing large seed for Azure validation.
- Run `./tests/Invoke-BenchmarkSeries.ps1 -BenchmarkDatasetId benchmark-medium-v1 -Iterations 3 -IncludePersistentLocalWorkflow` when you want the repeatable multi-run benchmark cadence used for durable baseline refreshes.
- Run `./build/Invoke-LiveDashboardDryRun.ps1 -UseExistingAzContext` when you want the local command that mirrors the live GitHub Actions export and dashboard generation path.
- Run `./build/Invoke-AzureDeploymentValidation.ps1 -AutomationAccountName <name> -FunctionAppName <name>` when you want the repo-owned manual validation path that rebuilds locally, redeploys Azure Automation and Function App, and executes both live Azure validation flows.
- Run `./build/Publish-DashboardTemplates.ps1 -StorageAccountName <name>` when you want the supported public contract for refreshing the `templates` blob container used by Azure Automation, the Function App, and wrapper repositories.
- CI builds a downloadable GitHub Actions artifact named `Azure-YYMMDD-<commit>.zip` whenever the Azure deployment inputs change.
- Published GitHub releases receive a release asset named `Azure-YYMMDD.zip` from the release tag.
- Run `./build/Build-AzureReleasePackage.ps1` when you want the exact local packaging path used by both workflows.
- Run `./Invoke-NvdCveExport.ps1` to build or refresh the optional `NvdCve_Current.json.gz` enrichment cache consumed by dashboard generation; see `docs/nvd-enrichment.md` for usage details.
- Legacy `VulnExport_<group>_<date>.json(.gz)` compatibility remains temporary through `2026-07-01`.
- Existing PDF outputs under `reports/` remain tracked pending private history review; keep new live PDFs in access-controlled storage, not this public repository or workflow artifacts.
- `.dashboard-cache/` directories are derived local caches and are intentionally ignored by git.
- Manual troubleshooting harnesses live under `tests/manual/` and default to ignored local output paths.
- Recorded benchmark baselines are summarized in `docs/performance-baselines.md`; raw benchmark JSON stays local-only.
- The recommended performance review cadence now lives in `docs/performance-gate-playbook.md`.
