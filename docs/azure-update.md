# Update an existing Azure deployment

Download and extract the Azure ZIP for the GitHub release you want to install. Sign in to Azure CLI in the deployment tenant and run the updater from PowerShell 7.6 or later.

```powershell
az login
./Update-AzureResources.ps1 -SubscriptionId '<subscription GUID>' -ResourceGroupName 'rg-defender-reporting' -WhatIf
./Update-AzureResources.ps1 -SubscriptionId '<subscription GUID>' -ResourceGroupName 'rg-defender-reporting'
```

The updater identifies the reporting runbook and Function registration, lists the detected schedule or timer state, and names the template storage accounts. Check the list before confirming. If both Automation and Functions are present and eligible, the plan includes both. Use `-PublisherName` for a subset. Publishers sharing the same template store must be updated together. Review any publishers that run from a different resource group against the same templates before confirming.

For Function updates, the confirmation plan shows the registered timer expression or app-setting reference. The updater carries that app’s schedule and timer monitor options into its candidate ZIP, and stops before deploying if the active package conflicts with discovery or enables startup invocations.

The ZIP carries its release tag for the update receipt. Discovery uses the existing Azure configuration, so older deployments need no tags. The update publishes the runbook, deploys the Flex Function ZIP, and replaces the existing reporting templates as applicable. Schedules, identities, app settings, exports, dashboard files, and the serving app are outside the update. A Function deployment can restart the app. The updater does not trigger a refresh.

The packaged release requires PowerShell 7.6 on the selected compute. If an Automation runbook uses an older runtime, prepare a PowerShell 7.6 runtime environment with Az.Accounts, associate the reporting runbook with it during maintenance, and rerun discovery.

Run during a maintenance window, away from scheduled runs. The CLI identity needs read access to the group and publisher configuration, deployment access to the selected compute, and blob data access for the active Function package and template backups and updates. A failed backup stops the update before deployment. Keep the backup directory private. You can override it with `-BackupDirectory`.

## Verify and recover

The result reports deployment and the backup path. After the next scheduled run, verify the publication using the read-only `Setup-AzureResources.ps1 -CheckRefreshHealth` workflow. For Hosted delivery, also check the signed-in dashboard. The existing Azure setup guide describes the required health-check arguments. [Azure setup and refresh verification](azure-setup.md)

If an update fails partway, check the last deployment before retrying. The backup manifest identifies the original runbook and Function package and maps each saved template blob to its name and properties. To roll back, publish the saved runbook or redeploy the saved Function ZIP to its original app, then restore each affected template blob using the saved content and properties. Review template files introduced by the failed release before removing them. Run verification after recovery.

## Move an older Consumption Function App to Flex

Azure requires a new app for this migration. The updater identifies legacy Consumption and leaves it out of routine in-place updates. A different publisher on an independent template store can be selected by name. [Microsoft’s Consumption-to-Flex migration guide](https://learn.microsoft.com/en-us/azure/azure-functions/migration/migrate-plan-consumption-to-flex)

### Prepare the replacement

1. Record the legacy app's deployment package, reporting storage account, delivery mode and identity permissions. Read the registered `ExportAndGenerate` timer binding. If its schedule references an app setting, record the effective expression and protect the original settings. Include the enabled state and the next expected run in UTC. Inventory any Automation schedules and other Functions targeting the same reporting store.
2. For Windows schedules that depend on `WEBSITE_TIME_ZONE` or `TZ`, agree on the new UTC schedule and how to handle daylight-saving changes. Linux Flex does not support those settings. A UTC expression can keep the same wall-clock time year-round only when the original time zone has a constant UTC offset. [Azure timer schedule and time zones](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-timer)
3. Provision a separately named Linux Flex app with the supported PowerShell runtime. Give it its own Functions host storage and deployment package location. Start with the setup defaults of 2,048 MB per instance, a scale-out ceiling of 100 and zero always-ready instances. Stage the reporting release with the agreed schedule and `AzureWebJobs.ExportAndGenerate.Disabled=true`. Check its managed identity and required permissions. Validate with isolated reporting data before connecting it to the existing store.

### Switch the scheduled publisher

1. Confirm the legacy publisher is idle before changing its app settings. Setting the disabled flag can restart the app. Disable its timer and any competing publisher on that reporting store, then recheck their disabled states and verify that no executions are still writing.
2. While the Flex timer is disabled, point the new app's reporting configuration to the existing reporting store and set the expected delivery mode. Keep the Flex host storage and deployment package location separate. Read back the registered timer and compute the next scheduled UTC occurrence.
3. Enable the Flex timer only. Confirm a natural invocation at the expected time in Flex telemetry and correlate it with the successful publication receipt and the dashboard it produced. Check that the original app stayed disabled through a due occurrence. If Hosted is in use, verify the signed-in report is serving the new generation.

### Roll back

Keep the old app and its package available with the timer disabled through the verification window. A publication receipt can match both dashboard roots while the invocation is still finishing cleanup. Check both host execution state and publication evidence before switching writers. To roll back, confirm Flex is idle, disable its timer and verify it can no longer write. Restore compatible templates before re-enabling the original publisher. Confirm the old app fires and publishes on its original schedule. Once the rollback window ends, retire the old publisher or move it to an independent reporting store before a routine shared-template update. The updater treats a detected publisher on shared templates as an affected resource even if its timer is disabled.

If a Flex invocation stalls, keep the old timer disabled while checking the current receipt, root hashes, Hosted dependencies and publication leases. A temporarily expired lease alone does not establish that the app cannot write again. For a controlled recovery, verify a stable publication, stop Flex once safe, confirm the stopped state and disabled timer, and recheck the last committed dashboard before enabling the legacy timer.
