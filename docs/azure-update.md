# Update an existing Azure deployment

Download and extract the Azure ZIP for the GitHub release you want to install. Run the updater from PowerShell 7.6 or later with Az.Accounts. The in-place update works with an Azure PowerShell sign-in and uses that identity for discovery, backup and deployment.

```powershell
$update = @{
    SubscriptionId    = '<subscription GUID>'
    ResourceGroupName = 'rg-defender-reporting'
}
Connect-AzAccount -Subscription $update.SubscriptionId
./Update-AzureResources.ps1 @update -WhatIf
```

The updater identifies the reporting runbook and Function registration, lists the detected schedule or timer state, and names the template storage accounts. Check the list before confirming. If both Automation and Functions are present and eligible, the plan includes both. Use `-PublisherName` for a subset. Publishers sharing the same template store must be updated together. Review any publishers that run from a different resource group against the same templates before confirming.

For Function updates, the confirmation plan shows the registered timer expression or app-setting reference. The updater carries that app’s schedule and timer monitor options into its candidate ZIP, and stops before deploying if the active package conflicts with discovery or enables startup invocations.

The ZIP carries its release tag for the update receipt. Discovery uses the existing Azure configuration, so older deployments need no tags. The update publishes the runbook, deploys the Flex Function ZIP, and replaces the existing reporting templates as applicable. Schedules, identities, exports, dashboard files and the serving app stay in place. By default the updater connects unmonitored Flex apps to [workspace-based Application Insights](azure-setup.md#flex-monitoring). Check the planned names and potential ingestion and retention charges or pass `-SkipFunctionMonitoring` to leave all settings unchanged. A Function deployment can restart the app. The updater does not trigger a refresh.

The packaged release requires PowerShell 7.6. The standard plan upgrades eligible text PowerShell Automation runbooks from 5.1 or 7.4, and eligible Flex apps from 7.4, to PowerShell 7.6. The updater discovers the runtime of `Invoke-DashboardPipeline` independently of other runbooks in the account. It also recognizes a classic text runbook that uses the system `PowerShell-5.1` environment without an explicit runtime link. The preview shows the runtime change alongside the package and template updates, and one confirmation approves the entire plan. If you need to forbid runtime changes, use `-UpgradePowerShellRuntime:$false`. A selected publisher that requires a runtime upgrade then blocks the update. The updater prepares a dedicated PowerShell 7.6 environment with Az.Accounts 5.5.5 for Automation, or updates the Flex language runtime. It records the original runtime in `backup.json` and preserves the Automation schedule associations and parameters and the Flex timer binding. Azure Automation can assign a new internal schedule-link ID when it publishes a runbook. If a PowerShell 7.4 Flex host cannot list its functions, the updater can verify the timer from the active ZIP in the app’s deployment container. The update requires one reporting function and a verifiable timer schedule. For other Automation runtimes, prepare and associate a compatible runtime before using the updater. PowerShell Workflow and graphical runbooks require a separate migration. For a legacy Windows Consumption Function App, use the separate Flex procedure below.

Flex monitoring requests an ARM token from the selected deployment sign-in during preview and apply. If token acquisition fails, sign in again with an account that can obtain tokens for the selected subscription or rerun with `-SkipFunctionMonitoring`. This switch skips only monitoring. The updater still requires tokens for backup and deployment.

### Read the Graph preflight

The updater uses the deployment sign-in for read-only Microsoft Graph requests, including during `-WhatIf`. For each selected publisher it checks the managed identity used for collection, including a configured Function user-assigned client ID. It resolves the enabled **application** role and checks [service principal role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments). This requires Graph `Application.Read.All` or equivalent and a supported directory role for delegated reads. Azure resource permissions alone may be insufficient.

- **Verified** means the assignment was found. Confirm effective access on the next fresh run.
- **Missing** means the assignment was absent after checking every page. Recent changes may take time to replicate.
- **Unverifiable** means an identity, tenant, token, role or assignment read could not be confirmed. Ask the administrator to check it directly.

The updater never grants roles. The optional administrator block appears only for **Missing** assignments and includes only those identities. For **Unverifiable**, ask an administrator to check the assignment independently or repeat the preview with directory read access. A denied hunting request can still yield a fresh dashboard with [degraded enrichment](azure-setup.md#troubleshoot-degraded-advanced-hunting).

### Run the update

1. If the preview reports **Missing** for a publisher that collects Advanced Hunting data, copy the PowerShell block from the preview and give it to a Privileged Role Administrator. Remove any identities that intentionally skip hunting. The administrator runs the block to grant Microsoft Graph `ThreatHunting.Read.All` where missing. The block installs the Microsoft Graph Authentication module if needed. For an identity the updater could not resolve, ask the administrator to verify it separately. [Reporting API permissions](azure-setup.md#reporting-api-permissions)
2. Make sure all reporting publishers are idle and will stay idle during the update. Use a private directory on a drive with space for the Function packages and the contents of `exports`, `dashboards` and `templates`. Default backups go under `defender-reporting-backups` in the current directory. Supply `-BackupDirectory` to choose a different location.
3. Rerun the update without `-WhatIf`. Review the discovered resources and confirm. The updater downloads blobs with their original ETags, saves metadata and content properties, and rechecks the inventories before deploying. A failed or changed backup stops the update. If you already have a verified recovery copy of both data containers, you can use `-SkipDataBackup`.

```powershell
./Update-AzureResources.ps1 @update
```

The Azure operator needs read access to the resource group and publisher configuration, deployment access to the selected compute, and blob data access to read the deployment packages and reporting containers and write the templates and maintenance lock. Updates and migrations on the same reporting store share that lock. Inspect the operation and publisher states before clearing a lock left by an interrupted update. The legacy Consumption-to-Flex migration has its own prerequisites.

## Verify and recover

The result reports deployment and the backup path. After the next scheduled run, verify the publication using the read-only `Setup-AzureResources.ps1 -CheckRefreshHealth` workflow. For Hosted delivery, also check the signed-in dashboard. The existing Azure setup guide describes the required health-check arguments. [Azure setup and refresh verification](azure-setup.md)

Keep the complete backup directory through verification of the first upgraded refresh. The local backup contains current blob contents, names, hashes, metadata and HTTP content properties. Test the first refresh against an isolated copy if the previous job ran out of memory. Use the customer’s approximate row count, history depth, enrichment settings and compute limits when checking whether the upgrade resolves OOM. Verify the new export generation and report before resuming unattended runs.

If an update fails partway, check the last deployment before retrying. The backup manifest identifies the original runbook and Function package and maps each saved blob to its original account, container, name and properties. To roll back Automation, restore the runbook’s original runtime environment from `backup.json` and publish its saved source. For Flex, restore the previous language runtime from `backup.json` if it changed, then redeploy the saved Function ZIP to its original app. Restore each affected template blob using the saved content and properties. If the first refresh changed the data layout, restore the earlier storage copy before an older publisher resumes. Review template files introduced by the failed release before removing them. Run verification after recovery.

### Monitoring rollback

On failure, Setup and the updater try to remove only a monitoring connection they added, provided its value still matches. Inspect warnings and verify the result before restarting publishers. The updater records resource paths, create flags and the setting name in `backup.json` under `monitoringPlan`. This records intent before mutation. Use the activity log to confirm which changes completed, particularly after interruption.

For manual rollback, keep the publisher idle. If the setting was absent before deployment and still points to the planned component, remove only `APPLICATIONINSIGHTS_CONNECTION_STRING` in the Function App environment settings. Verify the timer, other settings and prior telemetry destination. Leave subsequent operator changes intact. Neither script deletes monitoring resources. After checking other consumers and retention obligations, retire only resources confirmed newly created and unused, component first and workspace last. Recheck invocation history and the next publication.

### Validate in an isolated deployment

Use separate test stores for Automation and Flex. Record the enabled schedules, runtimes, package hashes, setting names, resource ownership and latest publication receipts privately. Keep publishers idle while changing configuration. Use only approved test identities and data.

1. Preview a new Flex app with the [Setup command](azure-setup.md#basic-provisioning-function-app), adding `-SkipMdePermissions -SkipValidation -WhatIf`. Repeat with `-SkipFunctionMonitoring`. Check the activity log for zero writes. For an approved deployment remove `-WhatIf`, keep the timer disabled, and check the workspace link and setting presence without printing its value. Repeat the preview and expect preservation.
2. For existing publishers run `./Update-AzureResources.ps1 @update -WhatIf` with and without `-SkipFunctionMonitoring`. Test a directory reader and a restricted operator. Expect Verified or Missing with complete reads, Unverifiable on denial, and no grants or backup directory. Confirm the intended update, check the private backup manifest and re-preview. Verify unchanged timer, runtime plan, identity and unrelated settings.
3. Use publishers with both Defender roles and no Graph hunting role. Upload current templates for new apps. With fresh collection and hunting enabled, run the Automation job and the Flex timer separately in a controlled window. On Graph 401 or 403, [check the warning, status, dashboard and receipt](azure-setup.md#troubleshoot-degraded-advanced-hunting). Compare a store without enrichment to one with a known cache. Check fresh snapshot dates, matching run IDs, root hashes and retained CVE details. Confirm Function traces arrive.
4. With an approved role-bearing identity, repeat and expect normal hunting coverage. Repeat with hunting disabled and with saved exports to verify no new hunting calls. Restore original compute, templates, configuration and any changed test grants. Follow the rollback checks above, then verify a healthy publication and exactly one active schedule per store before retiring test resources.

## Move an older Consumption Function App to Flex

Azure requires a new app for this migration. The updater identifies legacy Consumption and leaves it out of routine in-place updates. A different publisher on an independent template store can be selected by name. [Microsoft’s Consumption-to-Flex migration guide](https://learn.microsoft.com/en-us/azure/azure-functions/migration/migrate-plan-consumption-to-flex)

### Prepare and stage the replacement

1. Inventory all Functions and Automation accounts that can publish to the existing reporting store, including deployment slots and those in other resource groups. Arrange a maintenance window. The script checks the selected resource group for competing enabled publishers. Keep exactly one publisher active on the shared reporting store.
2. Provision a separately named Linux Flex app with PowerShell 7.6 in the same resource group. Setup defaults to 2,048 MB per instance, a scale-out ceiling of 100, and zero always-ready instances. Give Flex distinct Functions host storage and its own deployment package location. Keep its reporting timer disabled and use a separate staging reporting store with the same delivery mode and template bytes as the legacy store. Use the legacy source collection settings when generating the stage report. Give the new identity the Defender permissions required for fresh collection, if used, and scoped blob data permissions for both reporting stores. Cutover verifies built-in Blob Data Contributor or Owner on exports and dashboards, and Blob Data Reader or higher on templates. The operator needs access to both apps, both report stores, the Flex deployment package, and role assignment reads.
3. For a Windows timer that uses `WEBSITE_TIME_ZONE` or `TZ`, supply the agreed UTC cron expression as `-UtcSchedule` during Stage. Flex uses UTC. Account for daylight-saving time if local wall-clock timing matters. Stage otherwise carries over the effective timer expression and timer-monitor setting, including schedules stored in a legacy app setting. [Azure timer schedule and time zones](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-timer)
4. Confirm that the legacy publisher has a verified publication and a successful terminal status and matching artifact checksums. Older releases that lack that evidence require a separately verified migration. This script requires a current receipt to establish what the legacy app published and check that it stayed stable while stopping.
5. Run Stage. Keep the journal in a private, durable directory and reuse it through rollback or finalization. Stage writes the matching release package to Flex and verifies the registered disabled timer. Generate and verify a fresh report on the isolated stage store using an authorized manual invocation of `ExportAndGenerate` with its schedule disabled. You can also temporarily schedule the staged app on its isolated account and disable its timer after the successful run. Cutover requires that report, produced by the staged Flex app after deployment.

```powershell
$migration = @{
    SubscriptionId    = '<subscription GUID>'
    ResourceGroupName = 'rg-defender-reporting'
    LegacyApp         = 'func-reporting-legacy'
    FlexApp           = 'func-reporting-flex'
    StatePath         = './reporting-migration.json'
}

./Move-AzureReportingToFlex.ps1 @migration -Action Stage -WhatIf
./Move-AzureReportingToFlex.ps1 @migration -Action Stage
```

### Switch, verify and retain rollback

```powershell
./Move-AzureReportingToFlex.ps1 @migration -Action Cutover -WhatIf
./Move-AzureReportingToFlex.ps1 @migration -Action Cutover
# After the first natural Flex run publishes successfully
./Move-AzureReportingToFlex.ps1 @migration -Action Verify
```

Cutover checks the staged package, report hashes, storage access, template parity, and publication readiness. It uses a conditional shared-store lock. It stops and disables the old app, confirms the existing dashboard stayed stable, points Flex at the shared reporting store, then enables the verified Flex timer. This stops the legacy Function App and any other work it hosts. Use a dedicated legacy app for the switch. Verify the next scheduled publication and, for Hosted delivery, sign in and confirm that the serving endpoint loads the report and its assets.

Keep the old app and its package during the rollback window. If execution stops partway, preserve the journal, inspect publisher state and retry the same action, or use Rollback if the cutover needs to be abandoned. If a legacy run started during shutdown and left a running or failed status, `Cutover -RecoverStalledSource` can resume through the same journal after the legacy app is stopped and both timers are disabled. It requires a minute of quiet status, unlocked publication leases, and matching checksums for the last committed report before it enables Flex.

```powershell
./Move-AzureReportingToFlex.ps1 @migration -Action Rollback -WhatIf
./Move-AzureReportingToFlex.ps1 @migration -Action Rollback
# Or, after the Flex report and hosting have been verified and rollback is no longer needed
./Move-AzureReportingToFlex.ps1 @migration -Action Finalize
```

Rollback verifies publication state before stopping and disabling Flex, then restores the legacy timer. Confirm the next natural legacy run publishes. If a Flex run stalls after publishing, `-RecoverStalledFlex` allows a guarded rollback only with matching publication evidence, quiet status, and no active publication leases. Keep the legacy timer disabled while investigating an indeterminate publication. Finalize releases the migration lock and leaves the old app stopped. The script does not delete either app or the reporting store. Retire the legacy app or move it to an independent reporting store after the rollback window so future shared-template updates can proceed.
