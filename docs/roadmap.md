# Defender Reporting roadmap

## Definition of done

A Defender administrator can deploy a versioned release in their tenant, schedule collection, verify the first report, and recover a previous good report after a failed refresh. An analyst can tell how current and complete the data is, identify the affected devices and available remediation evidence, and share a view or PDF whose scope matches the report. Supported workload limits are documented by browser and delivery mode.

SelfContained HTML supports direct-open use. Hosted assets sit behind tenant authentication. Dual produces both from the same normalized data. Authorization applies to the whole hosted dataset, including its assets. Filters help authorized readers work within that dataset.

## Baseline reviewed

Astra 6.3 reviewed the integrated worktree at `fea63db` against public main at `626b913`. The lab package used product source `f4dd4b0`. The integration branch also contains the regenerated Azure runbook and qualification receipts in the review backlog. The upstream branch still needs the integrated fixes. [GitHub main](https://github.com/nathanmcnulty/defender-reporting/commit/626b913448ec2469c682bc0a687f97c1d3bfa463) · [Implementation and measurements](review-backlog.md)

The review was static. The lab's fresh scheduled Automation refresh and Caddy verification passed. Synthetic checks covered the five report families and real PDF generation. The 1,484,239-row native Windows tour exceeded the 2 GiB process-family cap. The Linux Impact profiles isolated aggregation cost. In a Windows 118,583-row diagnostic, verified cache hits took a median 7.75 seconds to reach readiness versus 5.84 seconds with the lookup bypassed. [Azure and browser evidence](review-backlog.md#scheduled-azure-refresh)

## Before the next supported release

Bring `astra/review-implementation` through normal upstream review. Regenerate the Azure package from the exact proposed source, check the shipped runtime and generated files in CI, and attach the source revision, package checksums, and qualification receipts to the release. Publish a support envelope that matches the passing workloads. The lab deployment and the published release have separate evidence. [Release packaging](../.github/workflows/release-azure-package.yml) · [Performance gates](performance-gate-playbook.md)

Sizes are relative engineering effort. **M** spans several paths or test scenarios. **L** requires substantial design or qualification.

### 1. Make remediation language match the evidence · M

**Finding.** Later machine activity can set the inferred patch flag and assign the last vulnerable observation as the remediation date. The interface labels the results “Devices Patched” and “Patched Vulnerabilities.” Later device activity supports inferred resolution. A specific patch and installation date require installation evidence. [Inference](../templates/dashboard/40-selection-and-activity.js#L343) · [Modal labels](../templates/dashboard/85-modals.js#L691)

**Deliver.** Describe inferred resolution and expose the last vulnerable observation and subsequent device activity in details. Distinguish inactivity and insufficient data from resolution. Apply the same language to charts, tables, details and PDFs. Preserve current counts and historical behavior while the terminology and evidence rules are made explicit.

**Accept when** fixtures for later activity, missing machine data, 30-day inactivity, reappearance and repeated observations produce the same evidence classification across all reports.

### 2. Anchor the default report to the available data · M

**Finding.** The default week is based on the browser clock. An older offline artifact can open to an empty or misleading period. Generation time and machine activity cannot establish when vulnerabilities or optional enrichment were collected. [Default date logic](../templates/dashboard/00-core.js#L659) · [Report summary](../templates/dashboard/30-filters-and-stats.js#L573)

**Deliver.** Default to a period ending on the latest trustworthy vulnerability observation. Preserve explicitly selected dates and fixed-date shared links. Carry source observation dates, generation time, machine coverage and enrichment disposition into a compact summary that the page and PDF can explain. Old payloads can show unknown coverage.

**Accept when** reopening a 60-day-old artifact shows its intended period, a new generation from old inputs visibly reports their age, and date tests cover inclusive boundaries, month-end, leap day and browser time zones. A genuine zero-result view and missing inputs have distinct states.

### 3. Make Setup verify the first usable report · M

**Finding.** Normal Automation validation can stop at a completed job. The Function branch prints deployment success after warning about app state, missing registration or a failed listing. Those paths do not establish that a usable report was published. [Setup validation](../Setup-AzureResources.ps1#L1973) · [Function registration](../Setup-AzureResources.ps1#L2040)

**Deliver.** Surface provisioning, registration, first refresh, artifact verification and hosted availability as separate outcomes. Reuse the published-artifact verifier for normal tenant data. If the first scheduled run is pending, tell the operator how to verify it. Tailor handoff instructions to SelfContained, Hosted and Dual. Verify an authorized analyst's access and denial of both entrypoint and dependency requests for unauthorized users. [Azure setup](azure-setup.md)

**Accept when** missing registration, stale artifacts, a completed job without a dashboard, missing Hosted dependencies and legitimate empty output return accurate states. Run a fresh install and repeat deployment on both supported Azure compute paths using the release package.

### 4. Give unattended refreshes a reliable handoff · L

**Finding.** Exports and dashboards use separate commit points. An earlier run that committed exports can finish its dashboard after a newer run. The shared status document provides limited history for diagnosing which generation is served. The ordering risk is documented and needs a coordinated live reproduction. [Publication protocol](export-generation-publication.md#L31) · [Status writer](../build/azure/runbook-source.ps1#L487)

**Deliver.** Designate one recurring publisher per deployment and make cutover and rollback explicit. Fence the dashboard commit against superseded generations, including identical-generation replays. Keep bounded per-run completion receipts. Provide a read-only health command that reconciles the expected schedule, most recent good run, export and served generations, source age and sync failures. Alert on missed or degraded refreshes while continuing to serve the last verified report.

**Accept when** an older writer cannot replace a newer verified dashboard in an interleaved run. Exercise missed refresh, status-upload failure, ambiguous publication, stale serving content, migration and rollback. Operators can tell which generation is served and recover a complete previous one.

### 5. Qualify the browser by workload · L

**Finding.** Impact Analysis already collects detailed references after ranking. Its earlier pass allocates five row-length arrays and builds collections across the candidate families. Samples from the full-scale Linux fixture put about 10 seconds and 211–227 MiB of sampled JavaScript heap growth in bucket construction. Its score multiplies distinct device and CVE counts. That score differs from a count of observed device–CVE pairs. [Impact aggregation and ranking](../templates/dashboard/50-active-vulnerabilities.js#L442) · [Measured profile](review-backlog.md#follow-up-browser-measurements)

**Deliver.** Use compact keys during exact ranking and format only the winners. Preserve current ranking and report semantics during the performance change. Label the existing score and show an actual affected-finding count. Measure retained report state across switches. Compare an expanded IndexedDB cache with the normal compressed-worker path before changing cache policy.

**Accept when** smaller workloads retain parity and stay within existing regression tolerances. Aim for at least 40% lower incremental Impact heap and a median aggregation time below six seconds on the measured Linux fixture. Qualify large-tenant claims with three matched Windows tours below the existing 2 GiB cap, including all report switches, evidence and a bounded real PDF. Publish the largest repeatedly passing workload, with browser, delivery mode, row count, device count and history depth. [Browser acceptance](../tests/README.md#explicit-launch-bound-native-qualification) · [Performance gates](performance-gate-playbook.md)

### 6. Bound PDF export and finish accessible evidence navigation · M–L

**Finding.** PDF generation expands and clones report DOM before building output. This adds work as reports grow. Virtualized evidence swaps rendered rows while scrolling. Its effect on focus and assistive technology needs direct testing. [PDF capture and expansion](../templates/dashboard/90-pdf-export.js#L8) · [Evidence virtualization](../templates/dashboard/07-modal-virtualization.js#L63)

**Deliver.** Build tables and cards from the same scoped report data as the screen. Retain chart snapshots, ordering, scope and data quality context. Give users actionable narrowing guidance before an export exceeds a tested bound. Provide explicit navigation for dense evidence if virtualization cannot reliably preserve focus and reach.

**Accept when** real PDFs for all five reports reconcile scope, counts and ordering across empty, wrapped and multipage cases. Cancellation, errors and retry preserve the report state. A keyboard and screen-reader user can reach the first, middle and last evidence at 200% zoom. Check the same workflow by touch.

### 7. Bound hosting transfer and storage growth · M

**Finding.** Caddy's sync downloads the root and every dependency on each 60-second pass, including an unchanged generation. The publisher intentionally retains old and abandoned export generations. [Caddy sync](../src/powershell/Shared/Dashboard/DashboardGeneration.ps1#L3361) · [Export retention](export-generation-publication.md#L53)

**Deliver.** Check the previously verified root conditionally and reuse verified immutable assets. Handle a missing or corrupt local file with a full verification path. Bound local retention with a reader grace window. Inventory cloud generations and recovery records and make cloud cleanup a coordinated, dry-run-first maintenance operation.

**Accept when** an unchanged one-hour serving test transfers no repeated full payloads, a changed generation is served within two successful polls, and interrupted sync leaves the prior report available. A multi-generation soak proves bounded local storage and accurate retained-cloud-data accounting.

## Add after the report semantics are stable

| Addition | What the administrator can do | Acceptance |
| --- | --- | --- |
| **Remediation queue and CSV handoff** · M | Scope to a group, prioritize actionable findings using available exploitability, known-exploited, age and support signals, and send stable device, finding and advisory identities to the team doing the work. [Existing enrichment fields](../templates/dashboard/08-data-loading.js#L503) | The queue, evidence view and CSV reconcile under one scope. Test missing enrichment, repeated observations, duplicate device names and spreadsheet-safe values. |
| **Period comparison and recurring review links** · M–L | Compare two dates, explain newly observed, continuing, inferred resolved and reappearing findings, and share fixed-date or rolling views. [Existing shared-view state](../templates/dashboard/00-core.js#L663) | Movement counts reconcile with observations. Offboarding, missing snapshots and scope changes are visible. Fixed links preserve dates, and rolling links advance predictably. |

## Qualification results · December 12, 2026

| Area | Verified result |
| --- | --- |
| Reporting semantics | Archived reports opened at their last vulnerability observations. Inferred resolution, missing activity and inactivity cases passed, along with date-boundary and time-zone checks. |
| Azure | Fresh and repeat installs completed for Automation and Function App on separate lab stores. Each produced the same two-row normalized payload. Every publish verified ten dashboard artifacts and nine export members. |
| Publication | Interrupted or superseded writers preserved the verified root in the regression matrix. Live synthetic publications reconciled the export pointer, run status and verified root receipts. |
| Hosting | The live Azure Blob and Caddy test completed 61 conditional polls over 3618 seconds with zero repeated payload bytes. A staged missing dependency preserved the prior report. The active and previous generations remained after artificial aging exercised the local grace period. Azure inventory accounted for all 33 retained blobs. The Hosted lab root and its eight dependencies each returned HTTP 401 to anonymous GET requests. |
| PDF and evidence | All five report families produced real PDFs in guarded tests. Windows keyboard and touch controls passed. Orca 48.1 with Chromium 156 at 200% zoom announced the first, middle and last entries in a 130-row evidence table and both page changes. The dialog restored focus to the report. |

### Browser support envelope

Windows Chrome for Testing **159.0.8154.59**, Hosted, completed three cold and
reload tours with **118,583 normalized rows**, **1,500 devices**, **2,000 CVEs**,
four synthetic snapshots and history across five calendar quarters. The default
scope selected **95,288 rows**. Every load exercised all five reports, details
and ten bounded PDF buffers. Total sampled process-family peaks ranged from
**1.75 to 1.95 GB** under the existing **2 GiB** cap. Median browser readiness
was **3.06 s cold** and **2.94 s on reload**. This fixture used worker decoding
for both loads. Small payloads retained IndexedDB reuse.

Linux Chromium **156.0.8078.129** completed three synthetic Hosted cold and
reload tours with the same 118,583-row workload and 95,288-row default scope.
All five reports and 60 bounded PDF buffers passed. Peak sampled process-family
memory was **1.52 GiB**. Median readiness was **0.59 s cold** and **0.49 s on
reload**. A separate two-row SelfContained control opened directly from disk
with networking disabled and downloaded a valid PDF.

The **1,484,239-row**, **50,000-device** Hosted fixture completed the five
first-load report switches. It crossed the same cap during scoped administrator
exercise and cleaned up its processes. Full-scale browser qualification remains
open. The larger Firefox, Edge and SelfContained workload envelopes also remain
open.

Three matched Chromium 156 trials on an isolated Linux VM profiled Impact
aggregation on the **1,484,239-row** Hosted fixture with **1,192,430** selected
rows. Median aggregation fell from **18.79 to 4.84 seconds**. Sampled incremental
JavaScript heap fell from **274.6 to 84.7 MiB**. All six runs fit the **2 GiB**
process-family cap, and ranking and evidence membership matched exactly. A
separate Linux full-journey trial hit the cap while opening Devices by
Remediation.

Direct-open SelfContained remains available. The existing signed-in Chromium
session opened the deployed Hosted dashboard through Easy Auth. The report
reached readiness and all eight same-origin dependencies returned HTTP 200.
Anonymous requests to the same paths returned HTTP 401. The synthetic Azure
results cover both compute paths. The previous scheduled lab refresh remains
the evidence for fresh Defender collection.

## Using the review workflows

The remediation worklist uses the dashboard's device, group, platform, severity
and date filters. It selects findings open on the selected end date up to the
latest available vulnerability snapshot. The summary shows device and finding
counts, severity, the oldest observation and enrichment coverage. The table
includes update references when available. The table, evidence dialog and CSV
use a device, CVE, software and version identity. The CSV includes the applied
scope in the first row and preserves missing enrichment explicitly. A guarded
Chromium run verified all 130 CSV rows, advisory links, the final worklist page
and an empty priority filter. Worklists above
4,000 matching findings ask the administrator to narrow the scope.

Period comparison applies the same non-date filters to both dates and compares
open findings inferred from the retained observation windows. It reports
inferred resolution only when there is later device activity within the
comparison period. A finding absent without follow-up has its own category.
Changes in devices with findings can include changes in observation or device
coverage. The view and management PDF describe available history, and the view
flags selected dates without direct in-scope observations. Hosted links can keep
fixed dates or advance a preset and comparison offsets with the latest
vulnerability snapshot.

Report PDFs use the report's scoped rows and keep table ordering, chart and
coverage context. Large scopes are refused before creating PDF content. Dense
evidence dialogs support paging by number, with a live row-range announcement.

## Release status

The integration branch implements the reporting, deployment, browser and hosting
milestones, plus the remediation worklist and period comparison. The
qualification results establish the browser workloads and delivery paths for
release. The private lab SelfContained report is the interim viewing option
while the Hosted analyst sign-in check is deferred.

Defer framework migration, distributed ingestion, additional publication targets, and a longer IndexedDB deadline until measured constraints justify them. Evaluate ticket-system integrations after the handoff export proves useful. Require a dependable external evidence source for patch lineage or minimum-fix claims. [Remediation data boundary](remediation-rollup-spike.md) · [Architecture decision](pipeline-architecture-review.md)

## Historical context

GitHub issue #68 is closed. The owner approved public demo data for the named lab and retained the published release tags. The decision and its scope are recorded in the issue. [Owner decision](https://github.com/nathanmcnulty/defender-reporting/issues/68#issuecomment-7176300401)

Use the [December review backlog](review-backlog.md) for earlier defects, implementation and lab receipts. The earlier triage below is preserved as a dated record.

<details>
<summary>November review and earlier planning notes</summary>

## Triage snapshot, November 24, 2026

Based on main `535eafb`. Recommendations only; each merge, close or live run remains an owner decision.

| Item | State | Recommendation |
| --- | --- | --- |
| PR #115 | Based on main, merges cleanly, CI green. Fixes a non-idempotent POST retry and early success in Function validation. | Mark ready and merge with a non-closing reference to #92. The live #92 gate does not need to block a source-only fix. |
| PR #109 | Diagnostics only, merges cleanly, CI green. Base of #110/#111. | Merge, or fold into #110. |
| PR #110 | Mixed results: median family peak lower, warm init about 2% slower, full scale still exceeds 2 GiB. PDF header-clone isolation is an independent robustness win. | Split out the PDF header isolation plus parity tests and merge those. Accept or drop the worker byte transfer on its measurements. Avoid committing the 3,094-line fixture if it can be generated. |
| PR #111 | Default-off experiment with no measured benefit. Has a content conflict with `main` in `azure/Invoke-DashboardPipeline.ps1` (the only conflicted file; it is the generated runbook built by `build/azure/Build-Runbook.ps1`, so regenerating it after rebasing resolves the conflict). | Close and keep `docs/streamed-scratch-candidate.md` as the record. Reopen only with a measured candidate. |
| #92 | .NET 8 support ended November 10, 2026. Source already targets PowerShell 7.6. | Highest priority: hosts deployed on 7.4 are now unsupported. Schedule the live gate. |
| #68 | Workflow containment is done. The historical-retention decision is pending. | Decide together with the repository-size item below, then close. |
| #67 / #69 / #70 | All closed. #69 was resolved by #121 after controlled replay parity, lower memory and wall time in both delivery modes, and seven alternating fresh-export runs per lane. | Record a supported-scale envelope and revisit only with a measured regression or materially different workload. |

### Recommendations

**Reliability**

- *Done on this branch:* generated-artifact fingerprints used `StringBuilder.AppendLine`, whose newline is platform-specific, and the repository had no `.gitattributes`. Windows builds therefore disagreed with the CI sync job. Fingerprints now use explicit LF and checkouts pin LF. Linux values are unchanged.
- Pin `PSScriptAnalyzer` and `Az.Accounts` versions in workflows, and cache them, instead of installing the latest on every run. `jq` is already on `ubuntu-latest`, so the `apt-get` step can go.
- Stop committing the generated 1 MB runbook (`azure/Invoke-DashboardPipeline.ps1`) from a bot push. It causes conflicts in every stacked branch (for example #111). Build it in the release package and have setup consume the package, or at least check for drift in CI instead of auto-committing.
- *Done:* versions pinned and cached, `apt-get` removed, the runbook bot workflow retired, and CI now fails on generated-artifact drift.

**Code and repository reduction**

- About 320 of the repository's 364 MiB of history is the daily demo commit (`exports/*.gz` and `VulnerabilityDashboard.html`). Publish the demo to GitHub Pages or a force-pushed orphan branch instead of `main`. Purging history (part of the #68 decision) would shrink clones by roughly 90%.
- *Done:* the daily demo now force-pushes a single orphan commit to the `demo-data` branch and outputs are untracked on `main`. The history purge still needs owner sign-off.
- Move dated evidence (`docs/handoffs/`, `docs/performance-baselines.md` at 142 KB, dated reviews) to `docs/archive/` or release assets. Also move the root chat-replay JSON. Current guidance should stay short.
- *Done:* dated evidence moved to `docs/archive/` and the chat replay removed. `docs/performance-baselines.md` stays because the PR template links it.
- Split `tests/Run-SharedHelperRegression.ps1` (495 KB) by area. Retire one-off campaign scripts such as `Measure-BranchVsMainBenchmark.ps1` and `Measure-RunbookInputLoadExperiment.ps1` once their issues close.
- *Done:* the runner now dot-sources seven `tests/SharedHelperRegression.<Area>.ps1` fragments. Both `Measure-*` scripts stay for now: `Invoke-BenchmarkSeries.ps1` and the performance playbook still use the branch benchmark, and #67 is open.

**Performance (structural options for #67/#69/#70)**

- *Browser:* the full-scale failure comes from materializing about 1.2M rows client-side. Precompute per-report aggregates during generation and lazy-load row partitions (by device or CVE) for detail and PDF views. This addresses the 2 GiB ceiling directly instead of trimming allocations.
- *Normalization:* the 19,677-row replay allocates about 4.1 GB cumulatively, which points to PowerShell object churn. The compiled projector (`CompiledVulnContentProjector.ps1`) is the default since #121; `UseCompiledNormalization` opts out.
- *Runtime:* the 400 MB Automation sandbox limit drives much of the import/replay effort. A Container Apps job or Flex Function with configurable memory would remove that constraint. Evaluate cost and operations before investing further under the 400 MB cap.

## Keeping this useful

The [November 6 reliability reconciliation](archive/reliability-review-2026-11-06.md)
starts from main after #105, records the distinct #99–#104 correctness gaps,
preserves #98's demo/fork-protection ownership, and separates accepted full-scale
PackageOnly evidence from the remaining #67/#69 import/replay and #92 live gates.
Its source checks do not close those acceptance gates.

The [subsequent browser/admin validation](archive/browser-admin-validation-2026-11-06.md)
records corrected Hosted/self-contained PDF checks, the 19,677-row scoped admin
experience and the measured cached-row refresh improvement. It retains mixed
switch timings and full-scale memory failures. The next performance work must
address admitted full-scale loading/unfiltered rendering; a framework rewrite
is not established by these measurements. Import/replay, live blob interruption
and #92 runtime acceptance remain separate work with their existing gates.

Use issues for concrete work and this document for order and product direction. Link verified review findings as they arrive; do not turn every idea into a promised feature. Update the roadmap when a decision or accepted result changes the next useful step.

Planning snapshot: current main `69e5cfd53e5f1e6c8b762c86cb5b3967b3359e98`, open issues #67/#68/#69/#70/#92, and draft PR #98. The [October import/Dual measurements](archive/import-dual-measurements-2026-10-28.md), [dashboard review](dashboard-performance-review.md), and [test guide](../tests/README.md) provide context with their own evidence limits. Older observations are not current performance guarantees, and this roadmap does not close any issue.

</details>
