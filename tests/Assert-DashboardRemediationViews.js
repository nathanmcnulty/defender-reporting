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
        RecommendedSecurityUpdate: 'Monthly Security Update',
        RecommendedSecurityUpdateId: '',
        RecommendedSecurityUpdateUrl: '',
        FirstSeenTimestamp: '2025-09-15',
        LastSeenTimestamp: '2025-09-20',
        MachineInfo: {
            ls: '2025-09-20',
            ip: '10.0.0.10'
        },
        ...overrides
    };
}

async function assertLazyAggregateParity() {
    const dashboard = loadDashboardHarness(`
async function measureAggregate(eager, columnar, preAggregate = false, missingLookup = false, cached = false) {
    const rowCount = 6000;
    lookups = {
        devices: [
            { id: 'new', n: 'New', g: 0, o: 0, ov: '10.0.26100.1', t: [], m: { ls: '2026-03-26' } },
            { id: 'old', n: 'Old', g: 0, o: 0, ov: '10.0.22631.1', t: [], m: { ls: '2026-03-26' } }
        ],
        cves: [{ id: 'CVE-2026-0001', sc: 7.5, sv: 0, ex: -1, u: 'https://example.com/cve', bt: 0, pd: '2026-03-01', desc: 'Evidence description', as: [0] }],
        software: [{ v: 0, n: 'windows_11', r: 'va-_-microsoft-_-windows_11' }],
        groups: ['Engineering'], platforms: ['Windows11'], tags: [], versions: ['1'],
        dates: ['2026-03-01', '2026-03-26'], updates: [{ n: 'March Update', id: '123', url: 'https://example.com/KB123' }],
        vendors: ['microsoft'], severities: ['High'], exploitLevels: [], batchTitles: ['Microsoft March 2026 Updates'],
        affSoftware: ['microsoft:windows_11'], inventory: [], diskPaths: ['C:/Windows/file'], regPaths: ['HKLM/Software/Test']
    };
    const rawRows = Array.from({ length: rowCount }, (_, index) => [index % 2, 0, 0, 0, 0, 1, 1, 0, [0], [0], -1]);
    rawVulns = columnar
        ? Object.fromEntries(['d', 'c', 's', 'v', 'f', 'l', 'ua', 'u', 'dp', 'rp', 'iv'].map((key, index) => [key, rawRows.map(row => row[index])]))
        : rawRows;
    await denormalizeAllVulns();
    if (missingLookup) lookups.cves[0] = null;
    if (cached) {
        vulnerabilityData.forEach(materializeRow);
        vulnerabilityData.forEach(row => { delete row._mat; delete row._aggregateMat; });
        rawVulns = null;
    }
    filterState = createEmptyFilterState();
    filterState.startDate = '2026-03-01';
    filterState.endDate = '2026-03-26';
    filteredData = vulnerabilityData;
    invalidateAggregateCache();
    remediationDescriptorCache.clear();
    const started = performance.now();
    if (eager) vulnerabilityData.forEach(materializeRow);
    else if (preAggregate) vulnerabilityData.forEach(materializeAggregateRow);
    const impact = getImpactAnalysisData();
    const impactMaterialized = vulnerabilityData.filter(row => row._aggregateMat || row._mat).length;
    const impactVersions = impact.top25.map(row => ({ name: row.name, count: row.vulnerabilities.length }));
    const impactTable = getImpactAnalysisTableData().map(row => ({
        rank: row.rank, name: row.name, devices: row.devices, cveIds: row.cveIds, impact: row.impact, update: row.updateValue
    }));
    const impactChart = getImpactChartData();
    renderDevicesByRemediationTablePage = () => {};
    renderRemediationsByDeviceTablePage = () => {};
    renderDevicesByRemediationTable();
    renderRemediationsByDeviceTable();
    const deviceMaterialized = vulnerabilityData.filter(row => row._aggregateMat || row._mat).length;
    const deviceDetailMaterialized = vulnerabilityData.filter(row => row._mat).length;
    const deviceReports = JSON.stringify({
        devicesByRemediation: getAggregateCache().devicesByRemediationData,
        remediationsByDevice: getAggregateCache().remediationsByDeviceData
    }, (key, value) => value instanceof Map ? Array.from(value.entries())
        : value instanceof Set ? Array.from(value) : value);
    const table = getRemediationTableData();
    const elapsed = performance.now() - started;
    const materialized = vulnerabilityData.filter(row => row._mat).length;
    const evidenceArrays = vulnerabilityData.reduce((count, row) => count + Number(Array.isArray(row.DiskPaths)) + Number(Array.isArray(row.RegistryPaths)), 0);
    const described = vulnerabilityData.filter(row => 'VulnerabilityDescription' in row).length;
    const summary = JSON.stringify({
        table: table.map(row => ({ software: row.software, title: row.remediation, modalTitle: row.modalTitle, url: row.updateUrl, updates: row.updateHtml, devices: Array.from(row.devices), cves: Array.from(row.vulnerabilities), details: row.details.length })),
        impact: impact.top25.map(row => ({ name: row.name, updates: row.updateHtml }))
    });
    const detailFields = ['DiskPaths', 'RegistryPaths', 'VulnerabilityDescription', 'AffectedSoftware', 'CveBatchTitle', 'CveBatchUrl', 'RecommendedSecurityUpdateId', 'RecommendedSecurityUpdateUrl', 'OSVersion', 'SecurityUpdateAvailable', 'RecommendationReference'];
    const sections = buildRemediationDetailsModalSections(table[0]);
    const modalHtml = sections.parts.join('') + Object.values(sections.vtRowData).map(config => config.items.length
        ? config.rowBuilder(config.items[0]) + config.rowBuilder(config.items[config.items.length - 1]) : '').join('');
    vulnerabilityData.forEach(materializeRow);
    const detail = JSON.stringify(detailFields.map(field => vulnerabilityData[0][field]));
    return { summary, detail, sections: modalHtml, impactVersions, impactTable, impactChart, impactMaterialized, deviceReports, deviceMaterialized, deviceDetailMaterialized, materialized, evidenceArrays, described, elapsed, groups: table.length };
}
module.exports = { measureAggregate };
`, { performance: require('perf_hooks').performance });
    const lazyTimes = [];
    const eagerTimes = [];
    for (let iteration = 0; iteration < 3; iteration++) {
        const lazy = await dashboard.measureAggregate(false, iteration === 2);
        const eager = await dashboard.measureAggregate(true, iteration === 2);
        assert.strictEqual(lazy.summary, eager.summary, 'Lazy aggregates must preserve titles, URLs, grouping, and counts.');
        assert.strictEqual(lazy.detail, eager.detail, 'Eventual detail/PDF properties must match expanded rows.');
        const normalizeTooltipIds = html => html.replace(/data-tooltip-id="modal-cve-\d+"/g, 'data-tooltip-id="modal-cve"');
        assert.strictEqual(normalizeTooltipIds(lazy.sections), normalizeTooltipIds(eager.sections), 'Modal content must match expanded rows.');
        assert.strictEqual(lazy.groups, 2, 'Lazy metadata must preserve OS-version grouping.');
        assert.deepStrictEqual(lazy.impactVersions, eager.impactVersions, 'Impact groups must preserve OS versions and membership.');
        assert.deepStrictEqual(lazy.impactTable, eager.impactTable, 'Impact table values must match fully materialized rows.');
        assert.deepStrictEqual(lazy.impactChart, eager.impactChart, 'Impact chart series must match fully materialized rows.');
        assert.strictEqual(lazy.impactMaterialized, 0, 'Impact analysis must not expand aggregate fields on every row.');
        assert.strictEqual(eager.impactMaterialized, 6000);
        assert.strictEqual(lazy.deviceReports, eager.deviceReports, 'Device report data must match fully materialized rows.');
        assert.strictEqual(lazy.deviceMaterialized, 0, 'Device reports should project representative CVE details without expanding rows.');
        assert.strictEqual(lazy.materialized, 0);
        assert.strictEqual(lazy.evidenceArrays, 0);
        assert.strictEqual(lazy.described, 0);
        assert.strictEqual(eager.materialized, 6000);
        assert.strictEqual(eager.evidenceArrays, 12000);
        lazyTimes.push(lazy.elapsed);
        eagerTimes.push(eager.elapsed);
    }
    const preAggregated = await dashboard.measureAggregate(false, false, true);
    const eager = await dashboard.measureAggregate(true, false);
    assert.strictEqual(preAggregated.deviceReports, eager.deviceReports, 'Device report data must match when aggregate rows were already materialized.');
    assert.strictEqual(preAggregated.deviceDetailMaterialized, 0, 'Pre-materialized aggregate fields must not cause full expansion of device reports.');
    const missingLookupLazy = await dashboard.measureAggregate(false, false, false, true);
    const missingLookupEager = await dashboard.measureAggregate(true, false, false, true);
    assert.strictEqual(missingLookupLazy.deviceReports, missingLookupEager.deviceReports, 'Device reports must preserve missing-lookup fallback behavior.');
    const cachedLazy = await dashboard.measureAggregate(false, false, false, false, true);
    const cachedEager = await dashboard.measureAggregate(true, false, false, false, true);
    assert.strictEqual(cachedLazy.deviceReports, cachedEager.deviceReports, 'Device reports must preserve cached row behavior without raw data.');
    const median = values => values.sort((left, right) => left - right)[1].toFixed(1);
    console.log('Aggregate probe (6000 rows, 3 runs): detail rows 6000 -> 0; evidence arrays 12000 -> 0; median eager/lazy ms ' + median(eagerTimes) + '/' + median(lazyTimes));
}

function assertAggregateMetadataProjection() {
    const dashboard = loadDashboardHarness(`
function checkProjection() {
    lookups = {
        devices: [{ ov: '10.0.26100.1' }],
        cves: [{ u: 'https://example.com/cve', bt: 0 }],
        software: [{ r: 'recommendation' }],
        updates: [{ id: '123', url: 'https://example.com/update' }],
        batchTitles: ['Advisory']
    };
    rawVulns = [
        [0, 0, 0, 0, 0, 0, 1, 0],
        [0, 0, 0, 0, 0, 0, 0, -1],
        [0, 99, 0, 0, 0, 0, 1, 0]
    ];
    const keys = ['CveBatchUrl', 'CveBatchTitle', 'RecommendedSecurityUpdateId', 'RecommendedSecurityUpdateUrl', 'OSVersion', 'SecurityUpdateAvailable', 'RecommendationReference'];
    const result = [];
    for (let index = 0; index < rawVulns.length; index++) {
        const row = { _index: index, CveBatchTitle: 'original' };
        const original = JSON.stringify(row);
        const projected = getAggregateRowMetadata(row);
        const copy = { ...row };
        materializeAggregateRow(copy);
        result.push({
            unchanged: JSON.stringify(row) === original,
            projected: projected && keys.map(key => projected[key]),
            materialized: projected && keys.map(key => copy[key]),
            marked: !!copy._aggregateMat
        });
    }
    const ready = { _index: 0, _mat: true, OSVersion: 'existing' };
    result.push({ readyUnchanged: getAggregateRowMetadata(ready) === null && materializeAggregateRow(ready) === ready && ready.OSVersion === 'existing' });
    rawVulns = null;
    const cached = { _index: 0, OSVersion: 'cached' };
    result.push({ cachedUnchanged: getAggregateRowMetadata(cached) === null && materializeAggregateRow(cached) === cached && cached.OSVersion === 'cached' });
    return JSON.stringify(result);
}
module.exports = { checkProjection };
`);
    const result = JSON.parse(dashboard.checkProjection());
    for (const entry of result.slice(0, 2)) {
        assert.strictEqual(entry.unchanged, true, 'Reading aggregate metadata must not mutate the source row.');
        assert.deepStrictEqual(entry.projected, entry.materialized, 'Projected metadata must match normal aggregate materialization.');
        assert.strictEqual(entry.marked, true);
    }
    assert.strictEqual(result[2].unchanged, true);
    assert.strictEqual(result[2].projected, null, 'Missing lookup records must retain the existing fallback.');
    assert.strictEqual(result[2].marked, false);
    assert.strictEqual(result[3].readyUnchanged, true);
    assert.strictEqual(result[4].cachedUnchanged, true);
}

function assertUnsplitImpactNamesDoNotPopulateVersionCache() {
    const dashboard = loadDashboardHarness(`
function checkNames() {
    versionAwareImpactDisplayNameCache.clear();
    const descriptor = { key: 'example', title: 'Windows 11: Security update', softwareLabel: 'Windows 11', scopeLabel: 'Windows 11' };
    const expected = getScopedRemediationDisplayTitle(descriptor);
    const names = Array.from({ length: 100 }, (_, i) =>
        getVersionAwareImpactDisplayName(descriptor, 'Windows 11', 'Windows11', '10.0.' + i, false));
    const unsplitCacheSize = versionAwareImpactDisplayNameCache.size;
    const splitNames = ['10.0.22631', '10.0.26100'].map(version =>
        getVersionAwareImpactDisplayName(descriptor, 'Windows 11', 'Windows11', version, true));
    return JSON.stringify({ expected, names, unsplitCacheSize, splitNames, splitCacheSize: versionAwareImpactDisplayNameCache.size });
}
module.exports = { checkNames };
`);
    const result = JSON.parse(dashboard.checkNames());
    assert.ok(result.names.every(name => name === result.expected), 'Unsplit versions must retain the original impact name.');
    assert.strictEqual(result.unsplitCacheSize, 0, 'Unsplit versions must not populate the version-specific cache.');
    assert.notStrictEqual(result.splitNames[0], result.splitNames[1], 'Distinct split versions must retain distinct impact names.');
    assert.strictEqual(result.splitCacheSize, 2, 'Split version names must still be cached separately.');
}

function assertDeviceSnapshotReuse() {
    const dashboard = loadDashboardHarness(`
function checkDeviceSnapshots() {
    const sharedTags = ['Prod'];
    const device = { DeviceId: 'device-1', DeviceName: 'First', MachineInfo: { ip: '10.0.0.1' }, MachineTags: sharedTags, RbacGroupName: 'Servers' };
    const rows = [
        { ...device, RecommendedSecurityUpdate: 'Update A' },
        { ...device, RecommendedSecurityUpdate: 'Update B' },
        { ...device, DeviceName: 'Different', RecommendedSecurityUpdate: 'Update C' },
        { ...device, RecommendedSecurityUpdate: 'Update C0' },
        { ...device, MachineInfo: { ip: '10.0.0.2' }, RecommendedSecurityUpdate: 'Update D' },
        { ...device, RecommendedSecurityUpdate: 'Update D0' },
        { ...device, MachineTags: ['Test'], RecommendedSecurityUpdate: 'Update E' },
        { ...device, RecommendedSecurityUpdate: 'Update E0' },
        { ...device, RbacGroupName: 'Other', RecommendedSecurityUpdate: 'Update F' },
        { ...device, MachineTags: null, RecommendedSecurityUpdate: 'Update G' },
        { ...device, MachineTags: undefined, RecommendedSecurityUpdate: 'Update H' },
        { ...device, DeviceName: 'Later', RecommendedSecurityUpdate: 'Update A' }
    ].map(row => ({
        ...row, _mat: true, CveId: 'CVE-1', SoftwareVendor: 'Vendor', SoftwareName: 'Product',
        OSPlatform: 'Windows11', VulnerabilitySeverityLevel: 'High',
        FirstSeenTimestamp: '2026-03-01', LastSeenTimestamp: '2026-03-26'
    }));
    applyDerivedVulnerabilityFields(rows);
    rawVulns = null;
    filterState = createEmptyFilterState();
    filterState.startDate = '2026-03-01';
    filterState.endDate = '2026-03-26';
    vulnerabilityData = rows;
    filteredData = rows;
    remediationReportMode = REMEDIATION_REPORT_MODE_RANGE;
    invalidateAggregateCache();
    renderDevicesByRemediationTablePage = () => {};
    renderDevicesByRemediationTable();
    const groups = getAggregateCache().devicesByRemediationData;
    const snapshots = ['Update A', 'Update B', 'Update C', 'Update D', 'Update E', 'Update F', 'Update G', 'Update H'].map(name =>
        groups.find(group => group.updateName === name).devices.get('device-1'));
    return {
        shared: snapshots[0] === snapshots[1],
        name: snapshots[2].DeviceName,
        ip: snapshots[3].IpAddress,
        tags: snapshots[4].MachineTags.join(', '),
        group: snapshots[5].RbacGroupName,
        emptyShared: snapshots[6] === snapshots[7],
        first: snapshots[0].DeviceName
    };
}
module.exports = { checkDeviceSnapshots };
`);
    const result = dashboard.checkDeviceSnapshots();
    assert.strictEqual(result.shared, true, 'Identical device details should share one snapshot across remediation groups.');
    assert.strictEqual(result.name, 'Different', 'The same identity may have different device names.');
    assert.strictEqual(result.ip, '10.0.0.2', 'The same identity may have different IP addresses.');
    assert.strictEqual(result.tags, 'Test', 'The same identity may have different tags.');
    assert.strictEqual(result.group, 'Other', 'The same identity may have different groups.');
    assert.strictEqual(result.emptyShared, true, 'Missing tags may use the same empty snapshot.');
    assert.strictEqual(result.first, 'First', 'Each group must retain its first device observation.');
}

function assertDeviceSeverityFirstObservation() {
    const dashboard = loadDashboardHarness(`
function checkDeviceSeverity() {
    const rows = [
        { CveId: 'CVE-1', VulnerabilitySeverityLevel: 'High', RecommendedSecurityUpdate: 'Update A' },
        { CveId: 'CVE-1', VulnerabilitySeverityLevel: 'Critical', RecommendedSecurityUpdate: 'Update B' },
        { CveId: 'CVE-2', VulnerabilitySeverityLevel: undefined, RecommendedSecurityUpdate: 'Update A' },
        { CveId: 'CVE-2', VulnerabilitySeverityLevel: 'Low', RecommendedSecurityUpdate: 'Update B' }
    ].map(row => ({
        ...row, _mat: true, DeviceId: 'device-1', DeviceName: 'First',
        SoftwareVendor: 'Vendor', SoftwareName: 'Product', OSPlatform: 'Windows11',
        FirstSeenTimestamp: '2026-03-01', LastSeenTimestamp: '2026-03-26'
    }));
    applyDerivedVulnerabilityFields(rows);
    rawVulns = null;
    filterState = createEmptyFilterState();
    filterState.startDate = '2026-03-01';
    filterState.endDate = '2026-03-26';
    vulnerabilityData = rows;
    filteredData = rows;
    remediationReportMode = REMEDIATION_REPORT_MODE_RANGE;
    invalidateAggregateCache();
    renderRemediationsByDeviceTablePage = () => {};
    renderRemediationsByDeviceTable();
    const device = getAggregateCache().remediationsByDeviceData[0];
    return JSON.stringify({ cveCount: device.cveCount, severities: device.deviceSeverities, cvesBySeverity: device.deviceCvesBySeverity });
}
module.exports = { checkDeviceSeverity };
`);
    const result = JSON.parse(dashboard.checkDeviceSeverity());
    assert.strictEqual(result.cveCount, 2);
    assert.deepStrictEqual(result.severities, { Critical: 0, High: 1, Medium: 0, Low: 0 });
    assert.deepStrictEqual(result.cvesBySeverity, { Critical: [], High: ['CVE-1'], Medium: [], Low: [] });
}

function assertDeviceRemediationSingletons() {
    const dashboard = loadDashboardHarness(`
function checkDeviceRemediations() {
    const common = {
        _mat: true, DeviceName: 'Device', SoftwareVendor: 'Vendor', SoftwareName: 'Product',
        OSPlatform: 'Windows11', CveId: 'CVE-2026-0001', VulnerabilitySeverityLevel: 'High',
        PublishedDate: '2026-03-01', RecommendedSecurityUpdate: 'Update A',
        FirstSeenTimestamp: '2026-03-01', LastSeenTimestamp: '2026-03-26'
    };
    const rows = [
        { DeviceId: 'a' }, { DeviceId: 'b' },
        { DeviceId: 'c', VulnerabilitySeverityLevel: 'Low' },
        { DeviceId: 'd', PublishedDate: '2026-03-02' },
        { DeviceId: 'e', CveId: 'CVE-2026-0002' },
        { DeviceId: 'h', RecommendedSecurityUpdateUrl: 'https://example.com/update' },
        { DeviceId: 'f' },
        { DeviceId: 'f', CveId: 'CVE-2026-0002', VulnerabilitySeverityLevel: 'Critical', PublishedDate: '2026-03-03' },
        { DeviceId: 'g', CveBatchTitle: 'March Advisory', RecommendationReference: 'vendor_product',
            RecommendedSecurityUpdate: 'CVE-2026-0001' },
        { DeviceId: 'g', CveBatchTitle: 'March Advisory', RecommendationReference: 'vendor_product',
            CveId: 'CVE-2026-0002', VulnerabilitySeverityLevel: 'Critical', PublishedDate: '2026-03-03',
            RecommendedSecurityUpdate: 'CVE-2026-0002' }
    ].map(row => ({ ...common, ...row }));
    applyDerivedVulnerabilityFields(rows);
    rawVulns = null;
    filterState = createEmptyFilterState();
    filterState.startDate = '2026-03-01';
    filterState.endDate = '2026-03-26';
    vulnerabilityData = rows;
    filteredData = rows;
    remediationReportMode = REMEDIATION_REPORT_MODE_RANGE;
    invalidateAggregateCache();
    renderRemediationsByDeviceTablePage = () => {};
    renderRemediationsByDeviceTable();
    const devices = Object.fromEntries(getAggregateCache().remediationsByDeviceData.map(device => [device.deviceId, device]));
    const getOnly = device => [...device.remediations.values()][0];
    const a = getOnly(devices.a), b = getOnly(devices.b), c = getOnly(devices.c);
    const d = getOnly(devices.d), e = getOnly(devices.e), f = getOnly(devices.f);
    const g = getOnly(devices.g), h = getOnly(devices.h);
    return JSON.stringify({
        shared: a === b,
        differentSeverity: c.severities.Low,
        differentDate: d.mostRecentDate,
        differentCve: [...e.cves],
        differentUrl: h.updateUrl,
        duplicate: { cves: [...f.cves], severities: f.severities, date: f.mostRecentDate,
            observations: [...f.descriptorObservationMap.values()].map(item => item.count),
            updateCounts: [...f.updateEntryMap.values()].map(entry => entry.observationCount) },
        merged: { count: devices.g.remediationCount, cves: [...g.cves], severities: g.severities,
            date: g.mostRecentDate, updates: g.updateEntries.map(entry => entry.referenceText) }
    });
}
module.exports = { checkDeviceRemediations };
`);
    const result = JSON.parse(dashboard.checkDeviceRemediations());
    assert.strictEqual(result.shared, true, 'Identical singleton remediations can share their finalized report data.');
    assert.strictEqual(result.differentSeverity, 1, 'Different severities must not reuse a singleton.');
    assert.strictEqual(result.differentDate, '2026-03-02', 'Different dates must not reuse a singleton.');
    assert.deepStrictEqual(result.differentCve, ['CVE-2026-0002'], 'Different CVEs must not reuse a singleton.');
    assert.strictEqual(result.differentUrl, 'https://example.com/update', 'Different descriptors must not reuse a singleton.');
    assert.deepStrictEqual(result.duplicate, {
        cves: ['CVE-2026-0001', 'CVE-2026-0002'],
        severities: { Critical: 1, High: 1, Medium: 0, Low: 0 },
        date: '2026-03-03',
        observations: [2], updateCounts: [2]
    });
    assert.deepStrictEqual(result.merged, {
        count: 1, cves: ['CVE-2026-0001', 'CVE-2026-0002'],
        severities: { Critical: 1, High: 1, Medium: 0, Low: 0 },
        date: '2026-03-03', updates: ['CVE-2026-0001', 'CVE-2026-0002']
    });
}

async function main() {
    const dashboard = loadDashboardHarness(`
module.exports = {
    createEmptyFilterState,
    applyDerivedVulnerabilityFields,
    buildRemediationDescriptor,
    buildRemediationModalUpdateLinksHtml,
    getImpactAnalysisData,
    getImpactAnalysisTableData,
    getRemediationTableData,
    getScopedRemediationDisplayTitle,
    matchesFilterState,
    getPointInTimeActiveRows,
    getRemediationReportRows,
    setRemediationReportMode,
    splitDeviceRemediationsForDisplay,
    setDashboardState(state, rows, latestObservedDate) {
        filterState = state;
        vulnerabilityData = rows;
        filteredData = rows.filter(v => matchesFilterState(v, state));
        mostRecentLastSeenDate = latestObservedDate || '';
        invalidateAggregateCache();
    }
};
`);
    const rows = [
        createTestRow({
            DeviceId: 'device-old',
            DeviceName: 'device-old.contoso.com',
            CveId: 'CVE-2025-1000',
            FirstSeenTimestamp: '2025-09-15',
            LastSeenTimestamp: '2025-09-20',
            MachineInfo: {
                ls: '2025-09-20',
                ip: '10.0.0.10'
            }
        }),
        createTestRow({
            DeviceId: 'device-open',
            DeviceName: 'device-open.contoso.com',
            CveId: 'CVE-2025-1001',
            FirstSeenTimestamp: '2025-10-15',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.11'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(rows);

    const historicalRangeState = dashboard.createEmptyFilterState();
    historicalRangeState.startDate = '2025-09-01';
    historicalRangeState.endDate = '2025-12-01';
    historicalRangeState.key = 'historical-2025-09-01-to-2025-12-01';

    dashboard.setDashboardState(historicalRangeState, rows, '2025-12-01');

    assert.strictEqual(
        dashboard.getRemediationReportRows().length,
        1,
        'Expected remediation reports to default to unresolved-only snapshot mode.'
    );

    dashboard.setRemediationReportMode('range');
    assert.strictEqual(
        dashboard.getRemediationReportRows().length,
        2,
        'Expected observed-in-window remediation mode to include rows active anywhere in the selected range.'
    );

    dashboard.setRemediationReportMode('snapshot');
    const snapshotRows = dashboard.getRemediationReportRows();
    assert.strictEqual(
        snapshotRows.length,
        1,
        'Expected snapshot remediation mode to keep only rows still open on the range end date.'
    );
    assert.strictEqual(snapshotRows[0].CveId, 'CVE-2025-1001');

    const split = dashboard.splitDeviceRemediationsForDisplay([
        { title: 'Top-1' },
        { title: 'Top-2' },
        { title: 'Hidden-1' },
        { title: 'Hidden-2' }
    ], 2);

    assert.deepStrictEqual(
        split.visible.map(item => item.title),
        ['Top-1', 'Top-2'],
        'Expected the device-card display helper to keep the leading remediation slice visible.'
    );
    assert.deepStrictEqual(
        split.overflow.map(item => item.title),
        ['Hidden-1', 'Hidden-2'],
        'Expected the device-card display helper to push the long tail into the overflow slice.'
    );

    const defaultSplit = dashboard.splitDeviceRemediationsForDisplay(
        Array.from({ length: 11 }, (_, index) => ({ title: `Remediation-${index + 1}` }))
    );
    assert.strictEqual(
        defaultSplit.visible.length,
        10,
        'Expected remediations-by-device cards to show the top 10 remediations before collapsing the overflow.'
    );
    assert.strictEqual(
        defaultSplit.overflow.length,
        1,
        'Expected remediations-by-device cards to keep only the remainder in the overflow section after the top 10.'
    );

    const duplicateFamilyRows = [
        createTestRow({
            DeviceId: 'python-001',
            DeviceName: 'python-001.contoso.com',
            SoftwareVendor: 'python',
            SoftwareName: 'python_for_mac',
            OSPlatform: 'macOS',
            CveId: 'CVE-2023-27043',
            RecommendationReference: 'va-_-python-_-python_for_mac',
            RecommendedSecurityUpdate: 'CVE-2023-27043',
            CveBatchTitle: 'Python March 2023 Vulnerabilities',
            FirstSeenTimestamp: '2025-11-15',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.21'
            }
        }),
        createTestRow({
            DeviceId: 'python-002',
            DeviceName: 'python-002.contoso.com',
            SoftwareVendor: 'python',
            SoftwareName: 'python_for_mac',
            OSPlatform: 'macOS',
            CveId: 'CVE-2023-27043',
            RecommendationReference: 'va-_-python-_-python_for_mac',
            RecommendedSecurityUpdate: 'CVE-2023-27043',
            CveBatchTitle: '',
            FirstSeenTimestamp: '2025-11-20',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.22'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(duplicateFamilyRows);
    dashboard.setDashboardState(historicalRangeState, duplicateFamilyRows, '2025-12-01');

    const remediationTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        remediationTableRows.length,
        1,
        'Expected active remediation rows with the same recommendation family to collapse into one entry.'
    );
    assert.strictEqual(
        remediationTableRows[0].remediation,
        'March 2023 Vulnerabilities',
        'Expected the active remediation table to show the advisory title without repeating the vendor or software name.'
    );
    assert.strictEqual(
        remediationTableRows[0].modalTitle,
        'Python For Mac: March 2023 Vulnerabilities',
        'Expected active remediation drill-in to keep the fuller product-scoped title for modal context.'
    );

    const impactData = dashboard.getImpactAnalysisData();
    assert.strictEqual(
        impactData.top25.length,
        1,
        'Expected impact analysis to reuse the same remediation-family collapse as the active remediation table.'
    );
    assert.strictEqual(
        impactData.top25[0].name,
        'Python For Mac: March 2023 Vulnerabilities',
        'Expected impact analysis to keep the product-scoped advisory title without repeating the vendor name.'
    );
    assert.ok(
        impactData.top25[0].updateHtml.includes('class="stat-badge"')
            && impactData.top25[0].updateHtml.includes('CVE-2023-27043'),
        'Expected impact analysis to surface the recommendation reference in an Update Details badge when it differs from the advisory title.'
    );
    const impactTable = dashboard.getImpactAnalysisTableData();
    assert.strictEqual(impactTable.length, 1);
    assert.strictEqual(impactTable[0].devices, 2, 'Impact details must count unique devices.');
    assert.strictEqual(impactTable[0].cveIds, 1, 'Impact details must deduplicate repeated CVEs.');
    assert.strictEqual(impactTable[0].impact, 2);
    assert.strictEqual(
        dashboard.getScopedRemediationDisplayTitle(dashboard.buildRemediationDescriptor(duplicateFamilyRows[0])),
        'Python For Mac: March 2023 Vulnerabilities',
        'Expected product-scoped remediation titles to strip the repeated vendor name in card-style views.'
    );

    const kbSuffixRows = [
        createTestRow({
            DeviceId: 'aspnet-001',
            DeviceName: 'aspnet-001.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'asp_net_core',
            RecommendationReference: 'va-_-microsoft-_-asp_net_core',
            RecommendedSecurityUpdate: 'October 2025 Security Updates',
            RecommendedSecurityUpdateId: '5066131',
            RecommendedSecurityUpdateUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5066131',
            CveBatchTitle: 'Microsoft October 2025 Security Updates',
            FirstSeenTimestamp: '2025-11-22',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.24'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(kbSuffixRows);
    dashboard.setDashboardState(historicalRangeState, kbSuffixRows, '2025-12-01');

    const kbSuffixTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(kbSuffixTableRows.length, 1, 'Expected the KB suffix scenario to produce one remediation row.');
    assert.strictEqual(
        kbSuffixTableRows[0].remediation,
        'October 2025 Security Updates',
        'Expected the active remediation title to stay concise when Patch Ref has its own column.'
    );
    assert.ok(
        kbSuffixTableRows[0].remediationHtml.includes('October 2025 Security Updates')
            && !kbSuffixTableRows[0].remediationHtml.includes('KB5066131'),
        'Expected the active remediation cell to render only the cleaned remediation title.'
    );
    assert.ok(
        kbSuffixTableRows[0].updateHtml.includes('KB5066131')
            && kbSuffixTableRows[0].updateHtml.includes('href="https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5066131"'),
        'Expected the active remediation Patch Ref column to carry the KB link.'
    );
    assert.ok(
        kbSuffixTableRows[0].modalTitle.endsWith('Asp Net Core: October 2025 Security Updates (KB5066131)'),
        'Expected remediation modal titles to retain the fuller scoped title plus the KB suffix.'
    );

    const redundantBadgeRows = [
        createTestRow({
            DeviceId: 'edge-single',
            DeviceName: 'edge-single.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'edge_chromium-based',
            RecommendationReference: 'va-_-microsoft-_-edge_chromium-based',
            CveId: 'CVE-2026-1000',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-10',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.40'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(redundantBadgeRows);
    dashboard.setDashboardState(historicalRangeState, redundantBadgeRows, '2025-12-01');

    const redundantBadgeTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        redundantBadgeTableRows[0].remediation,
        'April 2026 Security Updates',
        'Expected scoped remediation titles to drop the repeated vendor name in the active table.'
    );
    assert.strictEqual(
        redundantBadgeTableRows[0].updateHtml,
        '-',
        'Expected Patch Ref to stay empty when it would only duplicate the remediation title without a linkable reference.'
    );

    const mixedFirefoxRows = [
        createTestRow({
            DeviceId: 'firefox-majority-1',
            DeviceName: 'firefox-majority-1.contoso.com',
            SoftwareVendor: 'mozilla',
            SoftwareName: 'firefox',
            RecommendationReference: 'va-_-mozilla-_-firefox',
            CveId: 'CVE-2026-4691',
            RecommendedSecurityUpdate: 'mfsa2026-24',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Mozilla March 2026 Vulnerabilities',
            CveBatchUrl: 'https://www.mozilla.org/en-US/security/advisories/mfsa2026-24/',
            PublishedDate: '2026-03-24',
            FirstSeenTimestamp: '2025-11-12',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.50'
            }
        }),
        createTestRow({
            DeviceId: 'firefox-majority-2',
            DeviceName: 'firefox-majority-2.contoso.com',
            SoftwareVendor: 'mozilla',
            SoftwareName: 'firefox',
            RecommendationReference: 'va-_-mozilla-_-firefox',
            CveId: 'CVE-2026-4692',
            RecommendedSecurityUpdate: 'mfsa2026-24',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Mozilla March 2026 Vulnerabilities',
            CveBatchUrl: 'https://www.mozilla.org/en-US/security/advisories/mfsa2026-24/',
            PublishedDate: '2026-03-24',
            FirstSeenTimestamp: '2025-11-13',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.51'
            }
        }),
        createTestRow({
            DeviceId: 'firefox-stale',
            DeviceName: 'firefox-stale.contoso.com',
            SoftwareVendor: 'mozilla',
            SoftwareName: 'firefox',
            RecommendationReference: 'va-_-mozilla-_-firefox',
            CveId: 'CVE-2025-59375',
            RecommendedSecurityUpdate: 'mfsa2026-24',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Mozilla September 2025 Vulnerabilities',
            CveBatchUrl: 'https://www.mozilla.org/en-US/security/advisories/mfsa2026-24/',
            PublishedDate: '2025-09-15',
            FirstSeenTimestamp: '2025-11-14',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.52'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(mixedFirefoxRows);
    dashboard.setDashboardState(historicalRangeState, mixedFirefoxRows, '2025-12-01');

    const mixedFirefoxTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(mixedFirefoxTableRows.length, 1, 'Expected the mixed Firefox advisory rows to stay grouped together.');
    assert.strictEqual(
        mixedFirefoxTableRows[0].remediation,
        'March 2026 Vulnerabilities',
        'Expected grouped remediation rows to choose the dominant advisory title without repeating the vendor name in the active table.'
    );
    assert.ok(
        mixedFirefoxTableRows[0].updateHtml.includes('mfsa2026-24')
            && mixedFirefoxTableRows[0].updateHtml.includes('https://www.mozilla.org/en-US/security/advisories/mfsa2026-24/'),
        'Expected advisory Patch Ref links to inherit the advisory URL when the update identifier matches the batch URL.'
    );
    assert.strictEqual(
        dashboard.getScopedRemediationDisplayTitle(dashboard.buildRemediationDescriptor(mixedFirefoxRows[0])),
        'Firefox: March 2026 Vulnerabilities',
        'Expected card-style remediation titles to keep the product scope while dropping the repeated vendor name.'
    );

    const opensslAdvisoryRows = [
        createTestRow({
            DeviceId: 'openssl-001',
            DeviceName: 'openssl-001.contoso.com',
            SoftwareVendor: 'openssl',
            SoftwareName: 'openssl',
            RecommendationReference: 'va-_-openssl-_-openssl',
            CveId: 'CVE-2025-15467',
            RecommendedSecurityUpdate: 'CVE-2025-15467',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2025-15467',
            CveBatchTitle: 'Openssl January 2026 Vulnerabilities',
            PublishedDate: '2026-01-26',
            FirstSeenTimestamp: '2025-11-22',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.61'
            }
        }),
        createTestRow({
            DeviceId: 'openssl-002',
            DeviceName: 'openssl-002.contoso.com',
            SoftwareVendor: 'openssl',
            SoftwareName: 'openssl',
            RecommendationReference: 'va-_-openssl-_-openssl',
            CveId: 'CVE-2025-68160',
            RecommendedSecurityUpdate: 'CVE-2025-68160',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2025-68160',
            CveBatchTitle: 'Openssl January 2026 Vulnerabilities',
            PublishedDate: '2026-01-27',
            FirstSeenTimestamp: '2025-11-23',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.62'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(opensslAdvisoryRows);
    dashboard.setDashboardState(historicalRangeState, opensslAdvisoryRows, '2025-12-01');

    const opensslTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        opensslTableRows.length,
        1,
        'Expected advisory-family rows with per-CVE update references to collapse into one remediation entry.'
    );
    assert.strictEqual(
        opensslTableRows[0].remediation,
        'January 2026 Vulnerabilities',
        'Expected the active remediation table to keep the concise advisory title when the software has its own column.'
    );

    const opensslDescriptor = dashboard.buildRemediationDescriptor(opensslAdvisoryRows[0]);
    assert.strictEqual(
        dashboard.getScopedRemediationDisplayTitle(opensslDescriptor),
        'Openssl January 2026 Vulnerabilities',
        'Expected card-style remediation titles to retain the product identity when the advisory title is the only product cue.'
    );

    const opensslImpact = dashboard.getImpactAnalysisData();
    assert.strictEqual(
        opensslImpact.top25.length,
        1,
        'Expected impact analysis to collapse same-family advisory rows even when the update field is a per-CVE reference.'
    );
    assert.strictEqual(
        opensslImpact.top25[0].name,
        'Openssl January 2026 Vulnerabilities',
        'Expected impact analysis to keep the full advisory title when stripping the vendor would hide the product identity.'
    );
    assert.ok(
        opensslImpact.top25[0].updateHtml.includes('CVE-2025-15467')
            && opensslImpact.top25[0].updateHtml.includes('CVE-2025-68160'),
        'Expected grouped advisory-family rows to retain each CVE reference in the Update Details content.'
    );

    const notepadRows = [
        createTestRow({
            DeviceId: 'notepad-001',
            DeviceName: 'notepad-001.contoso.com',
            SoftwareVendor: 'notepad_plus_plus',
            SoftwareName: 'notepad++',
            RecommendationReference: 'va-_-notepad_plus_plus-_-notepad++',
            CveId: 'CVE-2025-15556',
            RecommendedSecurityUpdate: 'CVE-2025-15556',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2025-15556',
            CveBatchTitle: 'Notepad_plus_plus February 2026 Vulnerabilities',
            PublishedDate: '2026-02-18',
            FirstSeenTimestamp: '2025-11-24',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.63'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(notepadRows);
    dashboard.setDashboardState(historicalRangeState, notepadRows, '2025-12-01');

    const notepadDescriptor = dashboard.buildRemediationDescriptor(notepadRows[0]);
    assert.strictEqual(
        dashboard.getScopedRemediationDisplayTitle(notepadDescriptor),
        'Notepad++: February 2026 Vulnerabilities',
        'Expected scoped remediation titles to remove raw underscore-heavy product prefixes when a formatted product label already provides the context.'
    );

    const notepadTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(notepadTableRows.length, 1, 'Expected the Notepad++ title-format case to produce one remediation row.');
    assert.strictEqual(
        notepadTableRows[0].remediation,
        'February 2026 Vulnerabilities',
        'Expected the active remediation table to keep the concise advisory title when the software column already identifies Notepad++.'
    );
    assert.strictEqual(
        notepadTableRows[0].modalTitle,
        'Notepad++: February 2026 Vulnerabilities',
        'Expected remediation modal titles to retain the formatted Notepad++ scope without leaking the raw underscore-heavy token.'
    );

    const notepadImpact = dashboard.getImpactAnalysisData();
    assert.strictEqual(
        notepadImpact.top25[0].name,
        'Notepad++: February 2026 Vulnerabilities',
        'Expected impact analysis to surface the formatted Notepad++ scope instead of the raw underscore-heavy advisory prefix.'
    );

    const multiKbRows = [
        createTestRow({
            DeviceId: 'server-mar',
            DeviceName: 'server-mar.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_server_2022',
            RecommendationReference: 'va-_-microsoft-_-windows_server_2022',
            CveId: 'CVE-2026-23672',
            RecommendedSecurityUpdate: 'March 2026 Security Updates',
            RecommendedSecurityUpdateId: '5078737',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft March 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-12',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.43'
            }
        }),
        createTestRow({
            DeviceId: 'server-mar',
            DeviceName: 'server-mar.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_server_2022',
            RecommendationReference: 'va-_-microsoft-_-windows_server_2022',
            CveId: 'CVE-2026-23668',
            RecommendedSecurityUpdate: 'March 2026 Security Updates',
            RecommendedSecurityUpdateId: '5078766',
            RecommendedSecurityUpdateUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5078766',
            CveBatchTitle: 'Microsoft March 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-13',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.43'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(multiKbRows);
    dashboard.setDashboardState(historicalRangeState, multiKbRows, '2025-12-01');

    const multiKbTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(multiKbTableRows.length, 1, 'Expected same-month multi-KB remediation rows to stay grouped together.');
    assert.ok(
        multiKbTableRows[0].remediationHtml.includes('March 2026 Security Updates')
            && !multiKbTableRows[0].remediationHtml.includes('KB5078766'),
        'Expected multi-KB remediation rows to render a plain remediation title separate from the Patch Ref column.'
    );
    assert.ok(
        multiKbTableRows[0].updateHtml.includes('https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5078737'),
        'Expected missing KB URLs to fall back to the Microsoft Update Catalog search page in the Patch Ref column.'
    );
    assert.ok(
        multiKbTableRows[0].updateHtml.includes('https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5078766'),
        'Expected explicit update URLs to remain linked in multi-KB Patch Ref entries.'
    );

    const monthSplitRows = [
        createTestRow({
            DeviceId: 'windows-jan',
            DeviceName: 'windows-jan.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-1001',
            RecommendedSecurityUpdate: 'January 2026 Security Updates',
            RecommendedSecurityUpdateId: '5074109',
            RecommendedSecurityUpdateUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5074109',
            CveBatchTitle: 'Microsoft January 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-10',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.41'
            }
        }),
        createTestRow({
            DeviceId: 'windows-feb',
            DeviceName: 'windows-feb.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-1002',
            RecommendedSecurityUpdate: 'February 2026 Security Updates',
            RecommendedSecurityUpdateId: '5077181',
            RecommendedSecurityUpdateUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5077181',
            CveBatchTitle: 'Microsoft February 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-15',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.42'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(monthSplitRows);
    dashboard.setDashboardState(historicalRangeState, monthSplitRows, '2025-12-01');

    const monthSplitTableRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        monthSplitTableRows.length,
        2,
        'Expected distinct monthly updates for the same recommendation family to remain separate remediation rows.'
    );

    const crossPlatformRows = [
        createTestRow({
            DeviceId: 'edge-client',
            DeviceName: 'edge-client.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'edge_chromium-based',
            OSPlatform: 'Windows 11',
            CveId: 'CVE-2026-4000',
            RecommendationReference: 'va-_-microsoft-_-edge_chromium-based',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '5060001',
            RecommendedSecurityUpdateUrl: 'https://support.microsoft.com/help/5060001',
            CveBatchTitle: 'April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-15',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.31'
            }
        }),
        createTestRow({
            DeviceId: 'edge-server',
            DeviceName: 'edge-server.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'edge_chromium-based',
            OSPlatform: 'Windows Server 2022',
            CveId: 'CVE-2026-4000',
            RecommendationReference: 'va-_-microsoft-_-edge_chromium-based',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '5060002',
            RecommendedSecurityUpdateUrl: 'https://support.microsoft.com/help/5060002',
            CveBatchTitle: 'April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-20',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.32'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(crossPlatformRows);
    dashboard.setDashboardState(historicalRangeState, crossPlatformRows, '2025-12-01');

    const clientDescriptor = dashboard.buildRemediationDescriptor(crossPlatformRows[0]);
    const serverDescriptor = dashboard.buildRemediationDescriptor(crossPlatformRows[1]);
    assert.strictEqual(
        clientDescriptor.key,
        serverDescriptor.key,
        'Expected remediation family keys to collapse the same software advisory across OS platforms.'
    );

    const crossPlatformRemediationRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        crossPlatformRemediationRows.length,
        1,
        'Expected active remediation rows to collapse the same family across client and server OS platforms.'
    );
    assert.strictEqual(
        crossPlatformRemediationRows[0].remediation,
        'April 2026 Security Updates',
        'Expected the active remediation table to omit the repeated software name when the software has its own column.'
    );
    assert.strictEqual(
        crossPlatformRemediationRows[0].modalTitle,
        'Edge Chromium-based: April 2026 Security Updates',
        'Expected the active remediation modal title to retain the fuller product-scoped advisory name.'
    );
    assert.ok(
        crossPlatformRemediationRows[0].updateHtml.includes('KB5060001')
            && crossPlatformRemediationRows[0].updateHtml.includes('KB5060002'),
        'Expected collapsed remediation rows to retain both KB references in the Patch Ref column.'
    );
    assert.ok(
        crossPlatformRemediationRows[0].updateHtml.includes('https://support.microsoft.com/help/5060001')
            && crossPlatformRemediationRows[0].updateHtml.includes('https://support.microsoft.com/help/5060002'),
        'Expected collapsed remediation rows to retain both KB links in the Patch Ref column.'
    );

    const crossPlatformModalLinks = dashboard.buildRemediationModalUpdateLinksHtml(crossPlatformRemediationRows[0].updateEntries);
    assert.ok(
        crossPlatformModalLinks.includes('KB5060001')
            && crossPlatformModalLinks.includes('KB5060002'),
        'Expected remediation modals to retain each collapsed KB reference.'
    );
    assert.ok(
        crossPlatformModalLinks.includes('https://support.microsoft.com/help/5060001')
            && crossPlatformModalLinks.includes('https://support.microsoft.com/help/5060002'),
        'Expected remediation modals to retain each collapsed KB link.'
    );

    const crossPlatformImpact = dashboard.getImpactAnalysisData();
    assert.strictEqual(
        crossPlatformImpact.top25.length,
        1,
        'Expected impact analysis to collapse the same remediation family across OS platforms.'
    );
    assert.strictEqual(
        crossPlatformImpact.top25[0].name,
        'Edge Chromium-based: April 2026 Security Updates',
        'Expected the impact analysis report to keep the product-scoped remediation title where there is no separate software column.'
    );
    assert.ok(
        crossPlatformImpact.top25[0].updateHtml.includes('KB5060001')
            && crossPlatformImpact.top25[0].updateHtml.includes('KB5060002'),
        'Expected impact analysis Patch Ref content to retain collapsed KB references.'
    );

    const osFamilyDisambiguationRows = [
        createTestRow({
            DeviceId: 'windows-client',
            DeviceName: 'windows-client.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            OSPlatform: 'Windows11',
            OSVersion: '10.0.26100.1',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-4100',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-21',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.70'
            }
        }),
        createTestRow({
            DeviceId: 'windows-client-legacy',
            DeviceName: 'windows-client-legacy.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            OSPlatform: 'Windows11',
            OSVersion: '10.0.22631.1',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-4103',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-24',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.73'
            }
        }),
        createTestRow({
            DeviceId: 'windows-client-unknown',
            DeviceName: 'windows-client-unknown.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            OSPlatform: 'Windows11',
            OSVersion: '',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-4104',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-25',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.74'
            }
        }),
        createTestRow({
            DeviceId: 'windows-server',
            DeviceName: 'windows-server.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            OSPlatform: 'WindowsServer2022',
            OSVersion: '10.0.20348.1',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-4101',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-22',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.71'
            }
        }),
        createTestRow({
            DeviceId: 'windows-ubuntu',
            DeviceName: 'windows-ubuntu.contoso.com',
            SoftwareVendor: 'microsoft',
            SoftwareName: 'windows_11',
            OSPlatform: 'Ubuntu',
            OSVersion: '24.04.1',
            RecommendationReference: 'va-_-microsoft-_-windows_11',
            CveId: 'CVE-2026-4102',
            RecommendedSecurityUpdate: 'April 2026 Security Updates',
            RecommendedSecurityUpdateId: '',
            RecommendedSecurityUpdateUrl: '',
            CveBatchTitle: 'Microsoft April 2026 Security Updates',
            FirstSeenTimestamp: '2025-11-23',
            LastSeenTimestamp: '2025-12-01',
            MachineInfo: {
                ls: '2025-12-01',
                ip: '10.0.0.72'
            }
        })
    ];

    dashboard.applyDerivedVulnerabilityFields(osFamilyDisambiguationRows);
    dashboard.setDashboardState(historicalRangeState, osFamilyDisambiguationRows, '2025-12-01');

    const osFamilyRows = dashboard.getRemediationTableData();
    assert.strictEqual(
        osFamilyRows.map(row => row.software).sort().join('|'),
        [
            'Windows 11 (10.0.22631)',
            'Windows 11 (10.0.26100)',
            'Windows 11 (version unavailable)'
        ].sort().join('|'),
        'Expected OS-family remediation rows to keep versioned Windows releases split while collapsing non-versionable rows into a single fallback bucket instead of emitting plain or cross-platform software labels.'
    );

    const osFamilyImpact = dashboard.getImpactAnalysisData();
    assert.strictEqual(
        osFamilyImpact.top25.map(row => row.name).sort().join('|'),
        [
            'Windows 11 (10.0.22631): April 2026 Security Updates',
            'Windows 11 (10.0.26100): April 2026 Security Updates',
            'Windows 11 (version unavailable): April 2026 Security Updates'
        ].sort().join('|'),
        'Expected impact analysis to reuse the same version-aware fallback bucket instead of surfacing cross-platform software labels.'
    );

    const appleDescriptor = dashboard.buildRemediationDescriptor(createTestRow({
        SoftwareVendor: 'apple',
        SoftwareName: 'mac_os',
        OSPlatform: 'macOS',
        RecommendedSecurityUpdate: 'Apple Mac Os - 126798',
        RecommendedSecurityUpdateId: '',
        CveBatchTitle: '',
        RecommendationReference: ''
    }));
    assert.strictEqual(
        appleDescriptor.title,
        'Apple Mac Os patch 126798',
        'Expected scoped numeric remediation labels to render as product patch references.'
    );

    assertAggregateMetadataProjection();
    assertUnsplitImpactNamesDoNotPopulateVersionCache();
    assertDeviceSnapshotReuse();
    assertDeviceSeverityFirstObservation();
    assertDeviceRemediationSingletons();
    await assertLazyAggregateParity();
    console.log('Remediation report mode and density helpers passed.');
}

main().catch(error => {
    console.error(error);
    process.exit(1);
});