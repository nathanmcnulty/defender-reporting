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

The ZIP carries its release tag for the update receipt. Discovery uses the existing Azure configuration, so older deployments need no tags. The update publishes the runbook, deploys the Flex Function ZIP, and replaces the existing reporting templates as applicable. Schedules, identities, app settings, exports, dashboard files, and the serving app are outside the update. A Function deployment can restart the app. The updater does not trigger a refresh.

The packaged release requires PowerShell 7.6. The standard plan upgrades eligible text PowerShell Automation runbooks from 5.1 or 7.4, and eligible Flex apps from 7.4, to PowerShell 7.6. The updater discovers the runtime of `Invoke-DashboardPipeline` independently of other runbooks in the account. It also recognizes a classic text runbook that uses the system `PowerShell-5.1` environment without an explicit runtime link. The preview shows the runtime change alongside the package and template updates, and one confirmation approves the entire plan. If you need to forbid runtime changes, use `-UpgradePowerShellRuntime:$false`. A selected publisher that requires a runtime upgrade then blocks the update. The updater prepares a dedicated PowerShell 7.6 environment with Az.Accounts 5.5.5 for Automation, or updates the Flex language runtime. It records the original runtime in `backup.json` and preserves the Automation schedule associations and parameters and the Flex timer binding. Azure Automation can assign a new internal schedule-link ID when it publishes a runbook. If a PowerShell 7.4 Flex host cannot list its functions, the updater can verify the timer from the active ZIP in the app’s deployment container. The update requires one reporting function and a verifiable timer schedule. For other Automation runtimes, prepare and associate a compatible runtime before using the updater. PowerShell Workflow and graphical runbooks require a separate migration. For a legacy Windows Consumption Function App, use the separate Flex procedure below.

### Run the update

1. If the deployment collects Advanced Hunting data, copy the PowerShell block from the preview and give it to a Privileged Role Administrator. The script fills in the tenant and the discovered managed identity object IDs. The administrator runs the block to grant Microsoft Graph `ThreatHunting.Read.All` where missing. The block installs the Microsoft Graph Authentication module if needed. For an identity the updater could not resolve, ask the administrator to verify it separately. [Reporting API permissions](azure-setup.md#reporting-api-permissions)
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
