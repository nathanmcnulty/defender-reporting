# Dashboard Publication Guarantees

Automation and Function App builds use the same publisher and the same container-wide `_publication/publication.lock`. The lock is initialized with conditional creation (`If-None-Match: *`), leased for 60 seconds, and renewed every 15 seconds in a separate worker during uploads. A failed heartbeat aborts further publication. Entrypoint blobs additionally have bounded leases: every root PUT requires its lease ID and the snapshotted ETag (`If-Match`). A writer that loses ownership cannot replace an entrypoint. Deploy the updated publisher to every active writer; older deployed versions that do not acquire this lock are not covered by the cooperative serialization guarantee.

The publisher validates required dependencies from HTML and `dashboardConfig`, including CSS, scripts, pako, payload, summary, configured worker URLs and external PDF runtime/bundle URLs. It conditionally creates immutable generation assets, reads them back to verify SHA-256, and checks the staged count against its manifest before writing an entrypoint. Dependencies must remain within the matching `.assets/` subtree; arbitrary URLs and traversal paths are rejected. Blob hash metadata supports byte verification by the serving container.

The hosted entrypoint is the authoritative hosted commit point and is written last in Dual mode. Azure atomically replaces each individual blob, but there is **no distributed ACID transaction across the compressed and hosted roots**, exports, or status document. Each winning root references a complete staged bundle; Dual readers can briefly observe different generations between entrypoint writes. Failures before any root PUT leave prior usable roots unchanged. A failed root PUT can have committed remotely despite a lost response: the publisher attempts fenced restoration, then reads back and verifies the old root hash. Restoration errors are surfaced alongside the original error, not suppressed.

Before a root write, prior root bytes and SHA-256/ETag identities are saved under a unique `_publication/recovery/` prefix. Uncertain commit/restoration outcomes report `DashboardPublicationIndeterminate`, do not prune candidate or old assets, and retain durable recovery records for operator reconciliation. Recovery copies are removed only after verified successful publication; copies left by failed attempts are intentionally retained. Retention protects full reference sets from both current and previous roots and durable recovery roots, including references outside the payload generation. Unversioned legacy assets are conservatively retained. Only unreferenced versioned generations are eligible for cleanup.

If final status upload fails after verified publication, the pipeline reports `DashboardPublishedStatusFailed`; it does not roll back the verified published dashboard or claim the prior roots were unchanged. Status upload is not part of the root commit transaction. A secondary attempt to report this failure can itself fail; execution logs remain the failure evidence.

The Caddy startup script derives dependencies using the same shared dependency policy as publication and Setup verification. It downloads a candidate root and every required dependency into staging, verifies bytes, then atomically replaces the local index. Previous local generation bytes remain available. Legacy dependency paths are rewritten to content-identified local generation paths before index replacement, avoiding mutable-file rollover. An unchanged root is checked using its verified ETag, with local hashes checked before skipping transfers. The sync loop preserves assets for the current and previous roots and grants retired local generations at least a 24-hour reader grace period. The Alpine image installs curl, jq and coreutils at startup, so its package mirror must be reachable. On first-start failure without a prior local index there is no usable dashboard; subsequent sync failure retains the prior local dashboard. This local guarantee does not create a cross-root cloud transaction.

# Azure Setup

This page covers the Azure-specific parts of the project: permissions, authentication choices, infrastructure provisioning, and the optional Entra-protected Container App host.

For an existing deployment, use the [Azure updater](azure-update.md) from the release ZIP.

## What the Azure provisioning script creates

`Setup-AzureResources.ps1` provisions infrastructure using one of two mutually exclusive compute types:

**Automation Account (default)**:
- A resource group
- An Azure Automation account with system-assigned managed identity
- A storage account with `exports`, `templates`, and `dashboards` containers
- RBAC for the Automation managed identity
- A PowerShell 7.6 runtime environment
- The dashboard runbook and daily schedule
- An optional Azure Container App protected by Entra ID Easy Auth

**Function App (Flex Consumption)**:
- A resource group
- An Azure Function App on a Flex Consumption plan (Linux, PowerShell 7.6)
- A storage account with `exports`, `templates`, `dashboards`, and `app-package` containers
- RBAC for the Function App managed identity (Blob Data Owner, Queue/Table Data Contributor)
- Timer-triggered function running daily at 2:00 AM UTC
- Workspace-based Application Insights and Log Analytics unless monitoring is already configured or you specify `-SkipFunctionMonitoring`
- An optional Azure Container App protected by Entra ID Easy Auth

Automation cloud jobs cannot access Storage secured only through a private
endpoint; see Microsoft's [Automation Private Link limitations](https://learn.microsoft.com/en-us/azure/automation/how-to/private-link-security#limitations).
Disabling anonymous blob access does not make the Storage endpoint network-private.
The Storage firewall's trusted-services exception also [does not admit Automation
cloud jobs](https://learn.microsoft.com/en-us/azure/automation/troubleshoot/runbooks#scenario-access-blocked-to-azure-storage-or-azure-key-vault-or-azure-sql).
Private-only Storage therefore needs a separately reviewed host and network plan.
A Hybrid Runbook Worker runs on a different host: its results do not qualify the
cloud sandbox's runtime or the project's 400,000,000-byte memory acceptance gate.
For issue #92, retain separate evidence of actual host startup, loaded package
identity and workload completion; local builds and PackageOnly results do not
establish live acceptance. Any network, permission or cost changes for that
validation need approval of the concrete deployment plan before execution.

## When to choose each compute type

| Factor | Automation Account | Function App (Flex Consumption) |
|--------|-------------------|-------------------------------|
| **Best for** | Simple deployments, < 20K devices | Large environments, 20K–50K+ devices |
| **Scaling** | ~200 concurrent jobs | Up to 1000 instances, per-function scaling |
| **Cost (daily ~25 min run)** | ~$25–35/mo | ~$15–20/mo |
| **Monitoring** | Automation job logs | Application Insights (richer) |
| **Module management** | Managed runtime environment | Bundled in deployment zip |

## Prerequisites

- PowerShell module: `Az.Accounts`
- An authenticated Azure session via `Connect-AzAccount`
- Application Administrator in Entra ID if you want the script to grant MDE app roles automatically

`Setup-AzureResources.ps1` uses `Get-AzAccessToken` plus native Microsoft Graph REST calls first. If the Az-issued Graph token does not contain the required delegated scopes, the script falls back to `Microsoft.Graph.Authentication` when that module is installed. If neither path is available, the script fails fast with guidance.

## Basic provisioning (Automation Account)

```powershell
.\Setup-AzureResources.ps1 `
    -ResourceGroupName "rg-defender-reporting" `
    -AutomationAccountName "aa-defender-reporting" `
    -StorageAccountName "stdefenderreporting"
```

## Basic provisioning (Function App)

```powershell
.\Setup-AzureResources.ps1 `
    -ComputeType FunctionApp `
    -ResourceGroupName "rg-defender-reporting" `
    -FunctionAppName "func-defender-reporting" `
    -StorageAccountName "stdefenderreporting"
```

## Flex monitoring

Run the Function App command with `-WhatIf` first. Setup previews compute and monitoring through the Function App step and stops before identity polling, role assignment, storage and deployment. The [updater](azure-update.md) shows the monitoring plan for each selected Flex app before confirmation. Both scripts support `-SkipFunctionMonitoring` to leave monitoring alone. Automation continues to use job logs.

For an unconfigured app, expect a Log Analytics workspace named `<app>-la` and an Application Insights component named `<app>-ai` in the app resource group. For existing apps, Setup uses the site region returned by ARM for the Flex plan, site and new monitoring resources, even when you supply all names. For new apps it uses the requested region. The workspace uses pay-as-you-go billing (`PerGB2018`). Check ownership, access and retention before approving reuse of those names. A conflicting workspace link or a component that disables local authentication stops automatic configuration. Use an administrator-managed connection and opt out for custom destinations or identity-based ingestion.

Reserve the planned component name for one deployment at a time. Setup and the updater recheck that the component is absent immediately before creation and verify it afterward. The Application Insights API rejects the workspace's `If-None-Match: *` safeguard, so a concurrent creation between the check and the write could be overwritten. If creation fails, inspect the resources and rerun the preview before retrying.

The scripts add `APPLICATIONINSIGHTS_CONNECTION_STRING` and verify it without printing it. Existing connection strings, Key Vault references, legacy `APPINSIGHTS_INSTRUMENTATIONKEY` and `APPLICATIONINSIGHTS_AUTHENTICATION_STRING` settings are preserved. An empty setting also prevents automatic configuration. Correct or remove it manually if needed. A settings change restarts the host. Keep other configuration writers idle because [App Service replaces the entire settings map](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/update-application-settings). After a run, check the Function invocation and traces in Application Insights. If no telemetry arrives, check ingestion access, sampling and the workspace link. Keep setting values out of logs and support tickets.

Register `Microsoft.Insights` and `Microsoft.OperationalInsights` in advance. The deploying identity needs read access to the component and workspace, write access for resources it creates, and permission to list and write Function settings. A resource group Contributor can ordinarily perform these operations. Limit access to logs, which can include operational details. Ingestion and extended retention can add charges to compute costs. Review [Azure Monitor pricing](https://azure.microsoft.com/pricing/details/monitor/) and set a budget before enabling collection. See [Microsoft's Function monitoring configuration](https://learn.microsoft.com/en-us/azure/azure-functions/functions-infrastructure-as-code#create-application-insights) and [rollback steps](azure-update.md#monitoring-rollback).

The shipped Function `host.json` excludes `Request` and `Exception` from [Application Insights host sampling](https://learn.microsoft.com/en-us/azure/azure-functions/functions-host-json#applicationinsightssamplingsettings). This keeps daily invocation and exception records eligible for delivery even during bursts of logging. Traces remain subject to sampling. Keeping more records can increase ingestion and retention costs, particularly during repeated failures.

### Find a Function invocation

In the Azure portal, open the Function App, select **ExportAndGenerate** under **Functions**, then open **Monitor**. Select the **Date (UTC)** link for a run to inspect its logs. Allow up to five minutes for telemetry to arrive. See [Microsoft’s invocation examples](https://learn.microsoft.com/en-us/azure/azure-functions/analyze-telemetry-data).

Open **Logs** on the linked **Application Insights** resource and set the time range to seven days. Run this query to find successful and failed invocations. Check the app name in `cloud_RoleName` if several apps share the resource.

```kusto
requests
| where timestamp >= ago(7d) and name contains "ExportAndGenerate"
| project timestamp, cloud_RoleName, name, success, duration, operation_Id
| order by timestamp desc
```

Replace the placeholder with one result’s `operation_Id` to see warnings and exceptions from that run. Look for `ThreatHunting.Read.All` even when the request succeeded.

```kusto
union traces, exceptions
| where timestamp >= ago(7d) and operation_Id == "PASTE_OPERATION_ID"
| project timestamp, severityLevel, detail = coalesce(message, outerMessage, innermostMessage)
| order by timestamp asc
```

Without Application Insights, check the [pipeline status and publication receipt](#troubleshoot-degraded-advanced-hunting) in Storage. They can confirm publication even if invocation history is unavailable. A failure before the first status write may leave no record there.

If traces arrive without an invocation record, allow for ingestion delay and check the query time range, host logging overrides and telemetry destination. Missing requests alone do not establish that sampling caused the gap. Check the matching pipeline status and publication receipt to verify whether the dashboard was published.

## Verify the first usable report

For Automation, Setup verifies the completed validation job against the published
dashboard files and their hashes. The validation identity needs read access to
the private `dashboards` container. The normal tenant-data path compares the
published row count against the actual payload, including a valid empty report.
Seeded validation separately requires the fixture's expected row count.

For Function App, Setup checks whether the expected timer is registered and
shows publication verification as pending. After a refresh, use the read-only
command printed by Setup. Sign in with Azure CLI as an operator with access to
the `dashboards` container. Supply Setup's timestamp to reject evidence from an
earlier deployment.

```powershell
.\Setup-AzureResources.ps1 -VerifyDashboardOnly `
    -ComputeType FunctionApp -StorageAccountName stdefenderreporting `
    -DashboardDeliveryMode Hosted -ValidationNotBefore '2026-01-01T00:00:00Z'
```

For SelfContained, download and open the verified HTML. For Hosted, serve the HTML
and its complete `.assets` directory from the same authenticated HTTPS origin.
For Dual, both paths are available. For the optional Container App, verify the
entrypoint and an asset such as the payload in two browser sessions. An authorized
viewer should reach the report. An unauthenticated or unauthorized viewer should
be denied access to each URL. Storage verification and authorized serving are
separate checks.

## Provisioning with a protected Container App

Either compute type works with the Container App:

```powershell
# With Automation Account (default)
.\Setup-AzureResources.ps1 `
    -ResourceGroupName "rg-defender-reporting" `
    -AutomationAccountName "aa-defender-reporting" `
    -StorageAccountName "stdefenderreporting" `
    -IncludeContainerApp `
    -SecurityGroup "Dashboard Viewers"

# With Function App
.\Setup-AzureResources.ps1 `
    -ComputeType FunctionApp `
    -ResourceGroupName "rg-defender-reporting" `
    -FunctionAppName "func-defender-reporting" `
    -StorageAccountName "stdefenderreporting" `
    -IncludeContainerApp `
    -SecurityGroup "Dashboard Viewers"
```

`-SecurityGroup` accepts either an Entra object ID or a display name.
For an isolated deployment, pass a unique `-EasyAuthAppDisplayName` so setup
creates its own app registration instead of selecting an older registration
with the default display name. Reruns use the registration already configured
on that Container App.

For guest or cross-tenant administration, the Azure subscription tenant and
the active Microsoft Graph tenant can differ. Easy Auth uses the tenant of
the Graph session that manages the app registration and security group:
the Graph access token's `tid` in Az-token mode, or the connected
`Get-MgContext` tenant in SDK mode. Setup validates this tenant as a non-empty
GUID string immediately after selecting the Container App Graph context,
using strict UTF-8 decoding and a JSON object in Az-token mode. Malformed
UTF-8 (even in an unrelated claim), BOM-prefixed JSON, primitive or array
roots, and invalid tenant claims stop before any Graph lookup or Container
App ARM operation with a static, non-sensitive error. Valid UTF-8 Unicode
claims, including non-ASCII display names and emoji, remain supported.
Setup then validates any explicit `-EasyAuthAppClientId` with a read-only, filtered
application lookup in that same Graph tenant. The supplied GUID must be an
application client ID, not an object ID, and exactly one matching application
must exist. Invalid tenant claims, invalid client IDs, missing applications,
and failed application reads stop this Container App block before environment,
Container App, storage RBAC, identity, or Easy Auth writes. Read-only Graph
lookups are allowed only after tenant validation. This is not an all-Setup ARM preflight:
earlier resource-group, compute, and storage steps are outside this boundary
and are not rolled back. New app creation remains after the actual Container
App FQDN is available for its redirect URI.
There is no implicit Azure or home-tenant fallback. Select the intended Graph
session rather than relying on the Azure resource context to identify the
app-registration tenant.

## Hosted and dual packaging mode in Azure

`Setup-AzureResources.ps1` resolves the Azure dashboard packaging mode automatically:

- With `-IncludeContainerApp`, the default is `Hosted`.
- Without `-IncludeContainerApp`, the default is `SelfContained`.
- Use `-DashboardDeliveryMode` to override either default.
- `Dual` publishes both the self-contained dashboard and a hosted split-assets variant from the same normalized payload.

If you want to use the split-assets hosted dashboard in Azure, serve the hosted HTML and its sibling `.assets/` directory from the same HTTPS origin. That avoids browser cross-origin requests and keeps Easy Auth in front of the whole site.

When Azure runs in `Dual` mode, the dashboards container keeps both artifacts:

- `VulnerabilityDashboard.html` for the self-contained direct-open artifact.
- `VulnerabilityDashboard.Hosted.html` plus `VulnerabilityDashboard.Hosted.assets/` for hosted delivery.

If you provision a Container App with `Dual`, the Container App serves the hosted variant while the self-contained HTML remains available in blob storage for download or other non-hosted consumers.

Using blob CORS alone is not sufficient for the current secured setup:

- The provisioned storage account keeps blob public access disabled.
- The current Container App uses managed identity to fetch content server-side.
- A browser cannot reuse the Container App managed identity to fetch private blob assets directly.

For local validation of the hosted split-assets build, use a local HTTP server instead of opening the HTML with a `file://` URL.

## Common parameters

| Parameter | Required | Purpose |
|---|---|---|
| `-ComputeType` | No | `AutomationAccount` (default) or `FunctionApp` |
| `-ResourceGroupName` | First run only | Resource group name (auto-detected on re-runs) |
| `-AutomationAccountName` | When `AutomationAccount`; optional for migration | Automation account name, or the existing source account to auto-discover shared resources when creating a Function App |
| `-FunctionAppName` | When `FunctionApp` | Function App name |
| `-StorageAccountName` | First run only | Storage account name (auto-detected on re-runs) |
| `-Location` | No | Azure region, default `westus2` |
| `-SkipMdePermissions` | No | Skip automatic reporting API app role assignment |
| `-SkipFunctionMonitoring` | No | Leave Flex monitoring unchanged and skip monitoring resource discovery and provisioning |
| `-ValidationDatasetPath` | No | Local dataset to seed Automation validation with `-SkipMdePermissions` |
| `-ValidationExpectedTotalRows` | Seeded Automation validation unless authoritative metadata exists | Expected onboarded normalized dashboard rows, not raw source observations |
| `-SkipValidation` | No | Skip the post-provisioning validation run |
| `-DashboardDeliveryMode` | No | `Auto`, `SelfContained`, `Hosted`, or `Dual`; `Auto` chooses `Hosted` with `-IncludeContainerApp`, otherwise `SelfContained` |
| `-IncludeContainerApp` | No | Deploy the Entra-protected Container App |
| `-SecurityGroup` | With `-IncludeContainerApp` | Group allowed to access the Container App |
| `-ContainerAppName` | No | Override the derived Container App name |
| `-EasyAuthAppClientId` | No | Explicitly select an existing Easy Auth app registration when a legacy deployment has ambiguous duplicates and no usable Container App auth configuration |
| `-EasyAuthAppDisplayName` | No | Name for a new Easy Auth registration; defaults to `Defender Reporting Dashboard` for compatibility. Use a unique name for an isolated deployment. |

`-SkipMdePermissions` disables recurring execution for both compute types: the Automation daily schedule is explicitly disabled and verified through ARM, and the Function App sets and verifies `AzureWebJobs.ExportAndGenerate.Disabled=true`. Existing Function App settings, including secrets and unrelated function settings, are preserved; setup updates only its owned keys. After configuring the required reporting API app roles, rerun setup without `-SkipMdePermissions` to explicitly enable the Automation schedule or set the Function disable setting to `false`.

Manual seeded validation can still use `UseExistingExportsOnly=true`. Disabling recurring execution does not force manual jobs into seeded mode. Use `-SkipValidation` to avoid starting a setup validation job, and specify `-DashboardDeliveryMode Dual` when retaining an existing Dual deployment without hosting configuration. Omit `-IncludeContainerApp` when only updating compute scheduling to leave hosting and Easy Auth untouched.

Seeded Automation setup (`-SkipMdePermissions` without `-SkipValidation`) requires `-ValidationExpectedTotalRows` or an authoritative JSON integer `expectedDashboardRows` in the dataset's `synthetic-manifest.json`. An explicit count takes precedence. Counts must be integers from 1 to 50,000,000; source fields such as `actualTotalVulnRows` and `actualCurrentRows` are not inferred as dashboard counts. Missing or invalid expectations fail before Azure provisioning or export seeding. `-SkipValidation` remains deployment-only and does not require a dataset or expected count. The deployment-validation wrapper accepts and forwards the same expected-count parameter.

A completed seeded job passes only after Entra-authenticated reads verify the current Automation job ID, run ID and start time, succeeded/Completed status, expected vulnerability count and positive device/CVE counts, required HTML/assets, and each artifact's SHA-256 against the completion status. External PDF runtime and bundle assets declared in the embedded `dashboardConfig` JSON are required, downloaded, and hash-checked even though they reside in the `optional` directory; configured paths must remain within the dashboard's asset directory, not remote URLs or traversal paths. Inline SelfContained PDF defaults do not require external files. Hosted summary counts and payload SHA-256 must match, and a streaming payload check must count the expected rows. Dual mode also requires byte-identical compressed payloads in the self-contained and hosted artifacts. The release includes the production provisioning validator and shared runtime helpers; no tests folder is required. These lightweight checks do not replace optional full source-row semantic replay.

When migrating an existing Automation Account deployment to a Function App,
pass `-AutomationAccountName` with the existing account and the script can
auto-discover the shared resource group, location, and storage account. You can
also pass the resource group and storage account names explicitly. The setup creates the
Function App and its managed-identity role assignments while retaining the
Automation Account, storage data, Container App, and Entra configuration. On
reruns, the Container App's configured Easy Auth client ID is treated as the
authoritative app registration. If legacy runs left duplicate registrations,
the script reuses that configured registration and creates its missing service
principal if necessary; it does not delete the duplicates.

## Cut over the recurring publisher

Choose one scheduled publisher for each shared export store. To migrate between
compute types, first record the existing schedule or timer settings and verify
the current dashboard and rollback artifacts. Stage the new compute with
`-SkipMdePermissions -SkipValidation` and use a separate validation store to
exercise it before the cutover. Configure the new identity's Defender roles.

Disable the previous recurring trigger and wait for any active jobs to finish.
Rerun Setup for the new compute with both publisher names supplied and with
`-SkipMdePermissions` omitted. Setup checks the named previous publisher before
enabling the new one. Verify the first fresh publication and the serving layer.
For rollback, disable the new trigger, let its run finish, restore the verified
package and settings if necessary, and re-enable the previous trigger.

## Monitor refresh and review retention

Run the read-only health check with credentials that can read the named compute
and the private dashboard and export containers. This example checks a Function
publisher. For Automation, use `-ComputeType AutomationAccount` and
`-AutomationAccountName`.

```powershell
./Setup-AzureResources.ps1 -CheckRefreshHealth -ComputeType FunctionApp `
    -FunctionAppName <function> -ResourceGroupName <group> `
    -StorageAccountName <storage> -DashboardDeliveryMode Hosted
```

Use the command's failure signal for a monitor. It flags missing or aged
publication evidence, stale vulnerability observations, and divergence between
the latest status, receipt, roots and export generation. A published dashboard
can also be unhealthy when Graph hunting returns HTTP 401 or 403. Check
`AdvancedHuntingRefresh` and `AdvancedHuntingHttpStatus` alongside
`LatestStatus` and `LatestOutcome`. Disabled hunting, ordinary empty results
and saved exports do not trigger this permission alert. Use
`-MaximumRefreshAgeHours` and `-MaximumSourceAgeHours` to match your schedule.
Add `-ServedDashboardPath` with a freshly downloaded, authenticated copy of the
served root to include the serving check. Use `-VerifyDashboardOnly` separately
for full published dependency and payload inspection.

When a refresh is missed, check the designated trigger, the latest run and its
identity's access. If the status or receipt write failed, compare the committed
root and assets before starting a recovery job. For an indeterminate commit,
pause the trigger and recover a complete root and dependency set using the
durable recovery identity and verified hashes. If storage verifies and the host
is stale, inspect the serving sync and its managed identity.

```powershell
./Setup-AzureResources.ps1 -InventoryRetentionOnly -StorageAccountName <storage>
```

The inventory counts bytes and blobs under export generations, dashboard
asset generations and recovery records. Treat every inactive group as a review
candidate. Coordinate a maintenance window with publishers and readers, verify
backups, and retain the current pointer, referenced assets and recoverable
previous report before removing a group.

## Reporting API permissions

Grant `Vulnerability.Read.All` and `Machine.Read.All` application permissions on **WindowsDefenderATP**. Advanced Hunting also requires `ThreatHunting.Read.All` application permission on **Microsoft Graph**. Grant it to the identity that actually collects data, such as the Automation or Function managed identity or the GitHub Actions service principal. A Privileged Role Administrator can grant the Graph application role. Older `AdvancedQuery.Read.All` grants do not authorize Graph hunting. [Microsoft migration guidance](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview?view=graph-rest-1.0#migrate-from-the-older-apis)

### Troubleshoot degraded Advanced Hunting

For example, `Healthy=False`, `LatestOutcome=DashboardPublished`, `AdvancedHuntingRefresh=degraded-retained` and `AdvancedHuntingHttpStatus=403` mean the pipeline published a dashboard with cached enrichment. Check the latest vulnerability observation date separately. Review the Graph assignment and verify the next fresh run. For missing or inconsistent export files, follow [export generation recovery](export-generation-publication.md).

A fresh Automation or Function run can succeed with a warning when a Graph hunting query returns HTTP 401 or 403. The coverage line shows Graph access denied. Check `advancedHuntingRefresh` and `advancedHuntingHttpStatus` in `dashboards/_diagnostics/ExportAndGenerate.status.json` and in the matching run's `sourceHealth` in `dashboards/_publication/dashboard.receipts.json`.

- `degraded-retained` means the fresh Defender findings use cached enrichment. CVE details, user and inventory data may be stale. Before the first export generation, an uncompressed current file or dated JSON or gzip snapshots can supply the cache. A committed generation always takes precedence.
- `degraded-unavailable` means the dashboard has fresh Defender findings without a hunting cache. For HTTP 401, check the managed identity, Graph token audience and application role. For HTTP 403, ask a Privileged Role Administrator to verify or grant `ThreatHunting.Read.All`. These checks also apply when cached data is retained.
- `partial` indicates some queries returned rows. All-empty results keep the usual `retained` or `unavailable` state. Disabled and saved-export runs make no hunting request. Token acquisition failures, MDE failures, throttling after retries and other errors still fail the run.

After a grant, allow time for replication and managed identity token renewal. Verify the next fresh run has no authorization warning and check enrichment coverage separately from publication success. The local exporter still surfaces authorization errors.

An administrator can add the Graph permission to an existing publisher using its service principal object ID. Keep the WindowsDefenderATP assignments used for vulnerability and machine collection.

```powershell
Connect-MgGraph -Scopes 'Application.Read.All','AppRoleAssignment.ReadWrite.All'
$publisherObjectId = '<managed identity principal ID or service principal object ID>'
$uri = 'https://graph.microsoft.com/v1.0'
$graph = (Invoke-MgGraphRequest -Method GET -Uri "$uri/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'").value | Select-Object -First 1
$role = $graph.appRoles | Where-Object {
    $_.value -eq 'ThreatHunting.Read.All' -and $_.isEnabled -and $_.allowedMemberTypes -contains 'Application'
}
if (-not $role) { throw 'Microsoft Graph ThreatHunting.Read.All application role was not found.' }
$existing = (Invoke-MgGraphRequest -Method GET -Uri "$uri/servicePrincipals/$publisherObjectId/appRoleAssignments").value
if (-not ($existing | Where-Object { $_.resourceId -eq $graph.id -and $_.appRoleId -eq $role.id })) {
    $body = @{ principalId = $publisherObjectId; resourceId = $graph.id; appRoleId = $role.id }
    Invoke-MgGraphRequest -Method POST -Uri "$uri/servicePrincipals/$($graph.id)/appRoleAssignedTo" -Body $body
}
```

## Authentication options for `Invoke-VulnerabilityExport.ps1`

### Service principal with client secret

```powershell
$secret = Read-Host -AsSecureString -Prompt 'Enter client secret'
.\Invoke-VulnerabilityExport.ps1 `
    -TenantId 'your-tenant-id' `
    -AppId 'your-app-id' `
    -AppSecret $secret `
    -OutputPath .\exports `
    -IncludeAdvancedHunting
```

### Existing access tokens

```powershell
.\Invoke-VulnerabilityExport.ps1 `
    -AccessToken $accessToken `
    -GraphAccessToken $graphAccessToken `
    -OutputPath .\exports `
    -IncludeAdvancedHunting
```

### Managed identity

For Azure Automation or other managed identity hosts, sign in with the managed identity and request one token for each API:

```powershell
Disable-AzContextAutosave -Scope Process
Connect-AzAccount -Identity

$secureDefenderToken = (Get-AzAccessToken -ResourceUrl 'https://api.securitycenter.microsoft.com' -AsSecureString).Token
$secureGraphToken = (Get-AzAccessToken -ResourceUrl 'https://graph.microsoft.com' -AsSecureString).Token
$accessToken = [System.Net.NetworkCredential]::new('', $secureDefenderToken).Password
$graphAccessToken = [System.Net.NetworkCredential]::new('', $secureGraphToken).Password

.\Invoke-VulnerabilityExport.ps1 `
    -AccessToken $accessToken `
    -GraphAccessToken $graphAccessToken `
    -OutputPath .\exports `
    -IncludeAdvancedHunting
```

## Pipeline source of truth

Both the Automation runbook and Function App derive from the same source file. `azure/Invoke-DashboardPipeline.ps1` is a tracked generated artifact that stays at its intentional repo path, while `azure/function-app/ExportAndGenerate/run.ps1` is generated on demand and ignored by git.

To change the pipeline logic:

1. Edit `src/powershell/Shared/**/*.ps1`
2. Edit `build/azure/runbook-source.ps1`
3. Rebuild with:

```powershell
# Rebuild the Automation runbook
.\build\azure\Build-Runbook.ps1

# Rebuild the Function App entry point
.\build\azure\Build-FunctionApp.ps1

# Build the stable Function App deployment zip + sidecar manifest
.\build\Build-FunctionAppPackage.ps1

# Publish dashboard templates through the supported build-layer contract
.\build\Publish-DashboardTemplates.ps1 -StorageAccountName <storage-account>
```

The Function App build transforms `runbook-source.ps1` into a timer-triggered function, replacing Automation Account variables with environment variable lookups and inlining the manifest-driven shared helper bundle generated from `src/powershell/Shared/`.

For memory-sensitive or normalization changes, validate the published Automation candidate with `tests/Invoke-AzureRunbookValidation.ps1` before leaving it deployed. Pass the subscription explicitly, use `-ValidatePublishedSemanticParity`, and run against both a high-cardinality content-only seed and the checked-in `exports` dataset. The harness backs up and restores the published runbook plus the `exports` and `dashboards` containers; it is the preferred way to perform temporary candidate validation against `aa-defender-reporting`.

The Azure runbook status evidence includes the selected normalization mode, input cardinalities, phase-boundary memory samples, and compiled pre-trim telemetry. A completed job is not sufficient acceptance by itself: require valid current/history/dictionary/ref/dashboard artifacts, expected row counts, zero missing or extra canonical rows, and a true working-set peak below the 400 MB Automation ceiling. See [the test validation guide](../tests/README.md#bounded-azure-acceptance) for the guarded command and dataset lanes.

`build/Build-FunctionAppPackage.ps1` is the supported packaging surface for CI and wrapper repositories. By default it rebuilds the generated Function App artifacts, stages `Az.Accounts`, writes a stable zip to `.local/local-reports/function-app-package/defender-reporting-function-app.zip`, and emits a sibling `.manifest.json` file that records the package path, SHA-256, and Function App artifact fingerprints.

`build/Publish-DashboardTemplates.ps1` is the canonical template-publishing implementation for CI, wrapper repositories, and maintainer automation. During packaging, `build/azure/Build-TemplatePublisher.ps1` inlines its focused helper and generates a self-contained `azure/Upload-Templates.ps1` for `Setup-AzureResources.ps1` and extracted release bundles. Both entrypoints upload the canonical `templates/` tree, emit the same stable tree fingerprint, and can optionally write a JSON manifest with the published inventory.

## Related docs

- [GitHub Actions setup](github-actions-setup.md)
- [Workflow notes](workflows.md)

## Hosted runtime baseline

Setup uses PowerShell 7.6 on .NET 10 LTS for the Function Flex plan and
`PowerShell-76-AzAccounts` Automation environment. See Microsoft's
[Functions runtime contract](https://learn.microsoft.com/en-us/azure/azure-functions/functions-reference-powershell#powershell-versions)
and [Automation support](https://learn.microsoft.com/en-us/azure/automation/automation-runbook-types#powershell-runbooks).
