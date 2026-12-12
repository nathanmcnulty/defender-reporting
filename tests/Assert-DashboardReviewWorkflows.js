const assert = require('node:assert/strict');
const { loadDashboardHarness } = require('./helpers/dashboard-test-harness');

let currentUrl = 'https://example.invalid/';
const harness = loadDashboardHarness(`
module.exports = {
    getReviewFindingIdentity, buildReviewQueue, summarizeReviewQueue, createReviewQueueCsv, buildPeriodComparison,
    createEmptyFilterState, finalizeFilterState, buildUrlViewStatePayload, parseUrlViewState,
    parseReviewComparisonSelection, getReviewRiskSignals, getPdfReportItemCount,
    setReviewState(anchor, comparison) {
        dataQualityMeta.vulnerabilitySnapshotDate = anchor;
        reviewComparisonSelection = comparison;
    }
};
`, { URLSearchParams, window: { addEventListener() {}, get location() { return new URL(currentUrl); } } });

function row(device, cve, first, last, extra = {}) {
    return {
        DeviceId: device,
        DeviceName: 'duplicate-name',
        RbacGroupName: 'Test group',
        _normalizedGroup: 'Test group',
        CveId: cve,
        SoftwareVendor: 'fixture',
        SoftwareName: 'widget',
        SoftwareVersion: '1.0',
        VulnerabilitySeverityLevel: 'High',
        RecommendedSecurityUpdate: 'KB000001',
        _firstSeenDate: first,
        _lastSeenDate: last,
        _effectiveOpenEndDate: last,
        ...extra
    };
}

const asOf = '2026-02-10';
const known = row('a', 'CVE-2026-1111', '2026-01-10', asOf, { NvdKevDate: '2026-02-02', DeviceName: '=2+2', EpssScore: 0.4 });
const publicExploit = row('b', known.CveId, '2026-02-01', asOf, { ExploitabilityLevel: 'ExploitIsPublic' });
const duplicates = [row('a', known.CveId, '2026-01-20', asOf, { NvdKevDate: '2026-02-02' }), known, publicExploit];
const worklist = harness.buildReviewQueue(duplicates, asOf);
assert.deepEqual(Array.from(worklist, finding => finding.row.DeviceId), ['a', 'b']);
assert.equal(worklist[0].first, '2026-01-10');
const summary = harness.summarizeReviewQueue(worklist);
assert.equal(summary.deviceCount, 2);
assert.equal(summary.severityCounts.get('High'), 2);
assert.equal(summary.oldestObservation, '2026-01-10');
assert.equal(summary.enrichmentCount, 1);
const missingSeverity = harness.buildReviewQueue([{ ...known, VulnerabilitySeverityLevel: '' }], asOf);
assert.equal(harness.summarizeReviewQueue(missingSeverity).severityCounts.get('Other'), 1);
assert.notEqual(harness.getReviewFindingIdentity(known), harness.getReviewFindingIdentity(publicExploit));
const sameName = { ...known, DeviceId: 'z' };
assert.notEqual(harness.getReviewFindingIdentity(known), harness.getReviewFindingIdentity(sameName));
assert.equal(harness.buildReviewQueue(duplicates, asOf, { risk: 'known' }).length, 1);
assert.equal(harness.buildReviewQueue(duplicates, asOf, { minimumAge: 15 }).length, 1);
assert.equal(harness.buildReviewQueue(duplicates, asOf, { unsupportedOnly: true }).length, 0);
assert.equal(harness.getReviewRiskSignals({ EndOfSupportDate: '2026-01-01' }, asOf).unsupported, true);
assert.equal(harness.getReviewRiskSignals({}, asOf).support, 'Unknown');
assert.equal(harness.getReviewRiskSignals({ NvdKevDate: '2026-02-11' }, asOf).known, false);
const csv = harness.createReviewQueueCsv({ asOf, findings: worklist, scope: '{scope}' });
assert.match(csv, /"'=2\+2"/);
assert.match(csv, /"Unknown"/);
assert.equal(csv.split('\r\n').length, 4);
assert.equal(csv.split('{scope}').length, 2, 'The exact filter scope is emitted once.');
const crowded = Array.from({ length: 4001 }, (_, index) => ({ ...known, DeviceId: String(index) }));
assert.equal(harness.buildReviewQueue(crowded, asOf), null, 'Broad worklists refuse to export a partial result.');

const baseline = '2026-02-01';
const windowRows = [
    row('continued', 'CVE-2026-1', '2026-01-20', asOf),
    row('new', 'CVE-2026-2', '2026-02-02', asOf),
    row('resolved', 'CVE-2026-3', '2026-01-05', baseline, { _machineLastSeenDate: '2026-02-04' }),
    row('inactive', 'CVE-2026-4', '2026-01-05', baseline, { _machineLastSeenDate: '2026-02-12' }),
    row('reappeared', 'CVE-2026-5', '2026-01-01', '2026-01-12'),
    row('reappeared', 'CVE-2026-5', '2026-02-04', asOf),
    row('reappeared', 'CVE-2026-5', '2026-02-05', asOf)
];
const state = harness.finalizeFilterState(harness.createEmptyFilterState());
const result = harness.buildPeriodComparison(windowRows, baseline, asOf, state);
assert.deepEqual({ ...result.counts }, { newlyObserved: 1, continuing: 1, inferredResolved: 1, reappeared: 1, noFollowUp: 1 });
assert.equal(result.baseline, 3);
assert.equal(result.comparison, 3);
assert.equal(result.baselineOnly, 2);
assert.equal(result.comparisonOnly, 2);
assert.equal(harness.buildPeriodComparison(windowRows, baseline, asOf, { ...state, hasDeviceNames: false }).comparison, 0);

const filter = harness.finalizeFilterState({ ...state, datePreset: '1w', startDate: '2026-02-04', endDate: asOf });
const selection = { baseline, comparison: asOf };
harness.setReviewState(asOf, selection);
const fixed = harness.buildUrlViewStatePayload(filter, 'fixed');
const rolling = harness.buildUrlViewStatePayload(filter, 'rolling');
harness.setReviewState('2026-03-04', null);
currentUrl = 'https://example.invalid/?' + new URLSearchParams({ view: JSON.stringify(fixed) });
assert.equal(harness.parseUrlViewState().filterState.endDate, asOf);
assert.deepEqual({ ...harness.parseUrlViewState().comparison }, selection);
currentUrl = 'https://example.invalid/?' + new URLSearchParams({ view: JSON.stringify(rolling) });
assert.equal(harness.parseUrlViewState().filterState.endDate, '2026-03-04');
assert.deepEqual({ ...harness.parseUrlViewState().comparison }, { baseline: '2026-02-23', comparison: '2026-03-04' });
assert.equal(harness.parseReviewComparisonSelection({ baseline: '2026-02-31', comparison: asOf }, false), null);
console.log('PASS remediation worklist identity, duplicate handling, enrichment, filters, CSV safety, comparison counts, and fixed/rolling links.');
