# Update an existing Azure deployment

Download and extract the Azure ZIP for the GitHub release you want to install. Sign in to Azure CLI in the deployment tenant and run the updater from PowerShell 7.6 or later.

```powershell
az login
./Update-AzureResources.ps1 -SubscriptionId '<subscription GUID>' -ResourceGroupName 'rg-defender-reporting' -WhatIf
./Update-AzureResources.ps1 -SubscriptionId '<subscription GUID>' -ResourceGroupName 'rg-defender-reporting'
```

The updater identifies the reporting runbook and Function registration, lists the detected schedule or timer state, and names the template storage accounts. Check the list before confirming. If both Automation and Functions are present and eligible, the plan includes both. Use `-PublisherName` for a subset. Publishers sharing the same template store must be updated together. Review any publishers that run from a different resource group against the same templates before confirming.

The ZIP carries its release tag for the update receipt. Discovery uses the existing Azure configuration, so older deployments need no tags. The update publishes the runbook, deploys the Flex Function ZIP, and replaces the existing reporting templates as applicable. Schedules, identities, app settings, exports, dashboard files, and the serving app are outside the update. A Function deployment can restart the app. The updater does not trigger a refresh.

The packaged release requires PowerShell 7.6 on the selected compute. If an Automation runbook uses an older runtime, prepare a PowerShell 7.6 runtime environment with Az.Accounts, associate the reporting runbook with it during maintenance, and rerun discovery.

Run during a maintenance window, away from scheduled runs. The CLI identity needs read access to the group and publisher configuration, deployment access to the selected compute, and blob data access for the active Function package and template backups and updates. A failed backup stops the update before deployment. Keep the backup directory private. You can override it with `-BackupDirectory`.

## Verify and recover

The result reports deployment and the backup path. After the next scheduled run, verify the publication using the read-only `Setup-AzureResources.ps1 -CheckRefreshHealth` workflow. For Hosted delivery, also check the signed-in dashboard. The existing Azure setup guide describes the required health-check arguments. [Azure setup and refresh verification](azure-setup.md)

If an update fails partway, check the last deployment before retrying. The backup manifest identifies the original runbook and Function package and maps each saved template blob to its name and properties. To roll back, publish the saved runbook or redeploy the saved Function ZIP to its original app, then restore each affected template blob using the saved content and properties. Review template files introduced by the failed release before removing them. Run verification after recovery.

## Move an older Consumption Function App to Flex

Azure requires a new app for this migration. The updater identifies legacy Consumption and leaves it out of routine in-place updates. A different publisher on an independent template store can be selected by name. [Microsoft’s Consumption-to-Flex migration guide](https://learn.microsoft.com/en-us/azure/azure-functions/migration/migrate-plan-consumption-to-flex)

1. Inventory the old app’s storage, delivery mode, settings, and permissions, including Defender application roles and Blob Storage roles. Record which Function timers and Automation schedules target the same reporting store.
2. Create a separately named Linux Flex Consumption app with the supported PowerShell runtime and release package. Keep `AzureWebJobs.ExportAndGenerate.Disabled=true` on the target while preparing it. Where possible, validate using an isolated reporting store and identity before connecting the existing store. Verify the new identity has the required access before cutover.
3. Disable the original timer and any competing publisher on that store, and wait for active executions to finish. Set the target configuration to the existing store and delivery mode, then enable only the intended recurring publisher. Verify a fresh publication and the hosted report.
4. Keep the previous app disabled until the new path is verified. To roll back, disable the new timer, let its runs drain, and re-enable the original publisher. Restore compatible templates from backup if the release changed them.
