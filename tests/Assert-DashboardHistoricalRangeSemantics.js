const assert = require('assert');
const { loadDashboardHarness } = require('./helpers/dashboard-test-harness');

function createTestRow(overrides = {}) {
    return {
        DeviceId: 'device-001',
        DeviceName: 'device-001.contoso.com',
        RbacGroupName: 'Servers',
        MachineTags: ['Prod'],
        OSPlatform: 'Windows 11',
        VulnerabilitySeverityLevel: 'High',
        CveId: 'CVE-2025-9999',
        SoftwareVendor: 'contoso',
        SoftwareName: 'widget',
        RecommendedSecurityUpdate: 'KB500000',
        RecommendedSecurityUpdateId: '500000',
        FirstSeenTimestamp: '2025-09-15',
        LastSeenTimestamp: '2025-09-20',
        MachineInfo: {
            ls: '2025-09-20',
            ip: '10.0.0.10'
        },
        ...overrides
    };
}

function main() {
    const dashboard = loadDashboardHarness(`
module.exports = {
    createEmptyFilterState,
    createDefaultFilterState,
    getDateRangeValues,
    getDashboardDataHealthText,
    isReportingDate,
    setVulnerabilitySnapshotDate(value) { dataQualityMeta.vulnerabilitySnapshotDate = value; },
    applyDerivedVulnerabilityFields,
    matchesFilterState,
    getPointInTimeActiveRows,
    getInferredResolutionRows,
    getRemediationChartData,
    getRemediationDetailsData,
    getReportScope,
    finalizeFilterState,
    getActiveRowsForCurrentSelection,
    getEffectiveOpenEndDate,
    getEnvironmentFirstSeenDate,
    groupDevicesByCveSignature,
    invalidateAggregateCache,
    setDashboardState(state, rows, latestObservedDate) {
        filterState = state;
        vulnerabilityData = rows;
        filteredData = rows.filter(v => matchesFilterState(v, state));
        mostRecentLastSeenDate = latestObservedDate || '';
        invalidateAggregateCache();
    },
    getFilteredRows() {
        return filteredData;
    }
};
`);
    const rows = [
        createTestRow()
    ];

    dashboard.applyDerivedVulnerabilityFields(rows);

    const oldDefault = dashboard.createDefaultFilterState();
    assert.strictEqual(oldDefault.startDate, '2025-09-14');
    assert.strictEqual(oldDefault.endDate, '2025-09-20');
    const newMachineActivity = [createTestRow({ MachineInfo: { ls: '2025-12-30' } })];
    dashboard.applyDerivedVulnerabilityFields(newMachineActivity);
    assert.strictEqual(dashboard.createDefaultFilterState().endDate, '2025-09-20',
        'Newer machine activity must not advance the vulnerability reporting period.');
    assert.match(dashboard.getDashboardDataHealthText(), /Latest device activity 2025-12-30/);
    dashboard.setVulnerabilitySnapshotDate('2025-09-22');
    assert.strictEqual(dashboard.createDefaultFilterState().endDate, '2025-09-22');
    assert.match(dashboard.getDashboardDataHealthText(), /Vulnerability snapshot 2025-09-22/);
    dashboard.setVulnerabilitySnapshotDate('');
    for (const [preset, end, start] of [
        ['1w', '2024-03-02', '2024-02-25'],
        ['1m', '2024-03-31', '2024-03-01'],
        ['1m', '2023-03-31', '2023-03-01'],
        ['3m', '2024-02-29', '2023-11-30'],
        ['12m', '2024-02-29', '2023-03-01']
    ]) {
        const result = dashboard.getDateRangeValues(preset, end);
        assert.strictEqual(result.endDate, end);
        assert.strictEqual(result.startDate, start);
    }
    assert.strictEqual(dashboard.isReportingDate('2023-02-29'), false);
    assert.strictEqual(dashboard.isReportingDate('2024-02-29'), true);
    assert.strictEqual(dashboard.isReportingDate('2025-09-20T00:00:00Z'), false);
    dashboard.applyDerivedVulnerabilityFields([]);
    assert.strictEqual(dashboard.createDefaultFilterState().endDate, '', 'An undated report has no guessed default dates.');
    dashboard.applyDerivedVulnerabilityFields(rows);


    const historicalRangeState = dashboard.createEmptyFilterState();
    historicalRangeState.startDate = '2025-09-01';
    historicalRangeState.endDate = '2025-12-01';
    historicalRangeState.key = 'historical-2025-09-01-to-2025-12-01';

    dashboard.setDashboardState(historicalRangeState, rows, '2025-12-01');

    assert.strictEqual(
        dashboard.getFilteredRows().length,
        1,
        'Expected the historical date filter to retain rows that overlap the selected period.'
    );

    assert.strictEqual(
        dashboard.getPointInTimeActiveRows().length,
        0,
        'Sanity check failed: the end-of-range snapshot should not keep rows that aged out before 2025-12-01.'
    );

    assert.strictEqual(
        dashboard.getActiveRowsForCurrentSelection().length,
        1,
        'Expected historical reports to use rows active anywhere in the selected period instead of only the range end date.'
    );

    const singleDayState = dashboard.createEmptyFilterState();
    singleDayState.startDate = '2025-09-20';
    singleDayState.endDate = '2025-09-20';
    singleDayState.key = 'single-day-2025-09-20';

    dashboard.setDashboardState(singleDayState, rows, '2025-12-01');
    assert.strictEqual(
        dashboard.getActiveRowsForCurrentSelection().length,
        1,
        'Expected a single-day historical selection to still behave like an accurate point-in-time report for that day.'
    );

    const dates = ['2025-09-14', '2025-09-15', '2025-09-17', '2025-09-18'];
    const events = dates.map((date, index) => createTestRow({
        _index: index, FirstSeenTimestamp: '2025-09-10', LastSeenTimestamp: date,
        CveId: 'CVE-2025-000' + index
    }));
    dashboard.applyDerivedVulnerabilityFields(events);
    for (const [startDate, endDate, expected] of [
        [dates[1], dates[2], dates.slice(1, 3)], [dates[1], '', dates.slice(1)],
        ['', dates[2], dates.slice(0, 3)], ['', '', dates]
    ]) {
        const state = dashboard.finalizeFilterState({ startDate, endDate });
        dashboard.setDashboardState(state, events, '2025-09-20');
        assert.deepStrictEqual(Array.from(dashboard.getInferredResolutionRows(), row => row._remediationDate), expected);
        const details = dashboard.getRemediationDetailsData();
        assert.deepStrictEqual(Array.from(details, group => group.date).sort(), expected);
        assert.ok(details.every(group => group.details.every(row => row._remediationDate === group.date)));
        if (startDate && endDate) {
            assert.deepStrictEqual(Array.from(dashboard.getRemediationChartData().totalRemediationCounts), [1, 0, 1]);
            assert.equal(dashboard.getReportScope('active-vulnerabilities').rows.length, 3);
            assert.equal(dashboard.getReportScope('devices-by-remediation').rows.length, 2);
        }
    }

    const evidenceRows = [
        createTestRow({ _index: 0, DeviceId: 'observed', MachineInfo: { ls: '2025-09-22' } }),
        createTestRow({ _index: 1, DeviceId: 'inactive', MachineInfo: { ls: '2025-09-20' } }),
        createTestRow({ _index: 2, DeviceId: 'missing-machine', MachineInfo: null }),
        createTestRow({ _index: 3, DeviceId: 'observed', FirstSeenTimestamp: '2025-11-01',
            LastSeenTimestamp: '2025-11-02', MachineInfo: { ls: '2025-11-02' } })
    ];
    dashboard.applyDerivedVulnerabilityFields(evidenceRows);
    const evidenceRange = dashboard.finalizeFilterState({ startDate: '2025-09-15', endDate: '2025-11-02' });
    dashboard.setDashboardState(evidenceRange, evidenceRows, '2025-11-02');
    assert.deepStrictEqual(Array.from(dashboard.getInferredResolutionRows(), row =>
        [row.DeviceId, row._remediationDate, row._machineLastSeenDate]),
    [['observed', '2025-09-20', '2025-09-22']]);
    assert.strictEqual(dashboard.getRemediationDetailsData().length, 1);
    assert.strictEqual(dashboard.getRemediationChartData().totalRemediationCounts.reduce((sum, count) => sum + count), 1);
    assert.strictEqual(dashboard.getPointInTimeActiveRows().length, 1, 'Reappearance still counts as open.');

    const repeatedObservationRows = [
        createTestRow({
            DeviceId: 'device-repeat',
            DeviceName: 'device-repeat.contoso.com',
            CveId: 'CVE-2025-4242',
            FirstSeenTimestamp: '2025-11-27',
            LastSeenTimestamp: '2025-11-27',
            MachineInfo: {
                ls: '2025-11-27',
                ip: '10.0.0.20'
            },
            DiskPaths: ['C:\\Program Files\\Contoso\\agent-old.exe']
        }),
        createTestRow({
            DeviceId: 'device-repeat',
            DeviceName: 'device-repeat.contoso.com',
            CveId: 'CVE-2025-4242',
            FirstSeenTimestamp: '2026-03-22',
            LastSeenTimestamp: '2026-03-24',
            MachineInfo: {
                ls: '2026-03-24',
                ip: '10.0.0.20'
            },
            DiskPaths: ['C:\\Program Files\\Contoso\\agent-new.exe']
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(repeatedObservationRows);
    const grouped = dashboard.groupDevicesByCveSignature(repeatedObservationRows);

    assert.strictEqual(
        grouped.length,
        1,
        'Expected modal grouping to keep a single device group for repeated observations of the same CVE.'
    );

    assert.strictEqual(
        grouped[0].vulns.length,
        1,
        'Expected modal grouping to collapse repeated device+CVE observations into one displayed row.'
    );

    assert.strictEqual(
        grouped[0].vulns[0].FirstSeenTimestamp,
        '2025-11-27',
        'Expected the modal row to preserve the earliest first-seen date across repeated observations.'
    );

    assert.strictEqual(
        grouped[0].vulns[0].LastSeenTimestamp,
        '2026-03-24',
        'Expected the modal row to preserve the latest last-seen date across repeated observations.'
    );

    assert.strictEqual(
        Array.from(grouped[0].vulns[0].DiskPaths).sort().join('|'),
        ['C:\\Program Files\\Contoso\\agent-new.exe', 'C:\\Program Files\\Contoso\\agent-old.exe'].sort().join('|'),
        'Expected the modal row to retain evidence from all matching observation windows.'
    );

    const multiDeviceRows = [
        createTestRow({
            DeviceId: 'device-a',
            DeviceName: 'device-a.contoso.com',
            CveId: 'CVE-2026-1111',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'edge_chromium-based',
            SoftwareVersion: '143.0.3650.96',
            FirstSeenTimestamp: '2026-01-08',
            LastSeenTimestamp: '2026-01-10'
        }),
        createTestRow({
            DeviceId: 'device-b',
            DeviceName: 'device-b.contoso.com',
            CveId: 'CVE-2026-1111',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'edge_chromium-based',
            SoftwareVersion: '143.0.3650.96',
            FirstSeenTimestamp: '2026-01-04',
            LastSeenTimestamp: '2026-01-09'
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(multiDeviceRows);

    assert.strictEqual(
        dashboard.getEnvironmentFirstSeenDate(multiDeviceRows[0]),
        '2026-01-04',
        'Expected the dashboard to derive the earliest environment-first-seen date across devices for the same issue.'
    );

    assert.strictEqual(
        dashboard.getEnvironmentFirstSeenDate(multiDeviceRows[1]),
        '2026-01-04',
        'Expected every row for the same issue to share the same environment-first-seen date.'
    );

    assert.strictEqual(
        multiDeviceRows[0].FirstSeenTimestamp,
        '2026-01-08',
        'Expected the underlying per-device first-seen timestamp to remain unchanged.'
    );
}

main();
