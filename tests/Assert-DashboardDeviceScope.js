const assert = require('node:assert/strict');
const { loadDashboardHarness } = require('./helpers/dashboard-test-harness');

const dashboard = loadDashboardHarness(`
let checks = 0, labels = 0;
const match = matchesFilterStateNonDate, search = getFilterOptionSearchText;
const key = 'filterDeviceName';
const rows = Array.from({ length: 19677 }, (_, i) => ({
    _deviceFilterKey: String(i % 1000), _deviceSearchText: 'same ' + (i % 1000),
    _normalizedGroup: i % 2 ? 'odd' : 'even', _firstSeenDate: '2026-01-01',
    _effectiveOpenEndDate: '2026-01-02', VulnerabilitySeverityLevel: 'High'
}));
vulnerabilityData = rows;
deviceFilterLabelByKey = new Map(rows.map(row => [row._deviceFilterKey, 'same (' + row._deviceFilterKey + ')']));
filterState = finalizeFilterState({ startDate: '2026-01-01', endDate: '2026-01-02' });
module.exports = {
    compare(state) {
        filterState = finalizeFilterState(state);
        const options = getScopedFilterOptions(key);
        const keys = getScopedDeviceKeys(filterState);
        return {
            pill: getFilterPillValue(key), pdf: getExportFilterText(key, 'All Devices'),
            parity: options.length === keys.size && options.every(o => keys.has(o.value)),
            count: keys.size, first: options[0]?.label
        };
    },
    instrument(enabled) {
        checks = labels = 0;
        matchesFilterStateNonDate = enabled ? (...args) => { checks++; return match(...args); } : match;
        getFilterOptionSearchText = enabled ? (...args) => { labels++; return search(...args); } : search;
    },
    counts: () => [checks, labels],
    full: () => getScopedFilterOptions(key).length,
    count: () => getScopedFilterOptionCount(key),
    picker(candidate) {
        return withScopedFilterOptionsCache(() => {
            activeFilterPopoverKey = key;
            activeFilterPopoverOptions = getScopedFilterOptions(key);
            const value = candidate ? getFilterPillValue(key) : getScopedFilterOptions(key).length;
            activeFilterPopoverKey = null;
            return value;
        });
    }
};
`);
for (const state of [{}, { hasSeverities: false }, { startDate: '2026-01-03' },
    { deviceSearch: 'same 1' }, { rbacGroups: ['odd'] }, { hasDeviceNames: false }]) {
    assert.ok(dashboard.compare(state).parity);
}
const hidden = dashboard.compare({ deviceNames: ['0'], rbacGroups: ['odd'] });
assert.equal(hidden.pill, 'same (0) · 1 outside scope');
assert.equal(hidden.pdf, 'same (0)');
assert.equal(hidden.first, 'same (1)');
assert.equal(dashboard.compare({ hasDeviceNames: false }).pill, 'None');
assert.equal(dashboard.compare({ deviceSearch: 'abc' }).pdf, 'Search “abc”');
assert.equal(dashboard.compare({}).pill, 'All (1,000)');
for (const [name, run, expected] of [
    ['previous pill', dashboard.full, [19677, 1000]],
    ['count only', dashboard.count, [1000, 0]],
    ['previous picker', () => dashboard.picker(false), [19677, 1000]],
    ['current picker', () => dashboard.picker(true), [19677, 1000]]
]) {
    dashboard.instrument(true);
    run();
    assert.deepEqual(Array.from(dashboard.counts()), expected);
    dashboard.instrument(false);
    const samples = Array.from({ length: 35 }, () => {
        const start = performance.now();
        run();
        return performance.now() - start;
    }).slice(5).sort((a, b) => a - b);
    console.log(name, expected, 'non-date checks / search labels, median ms', samples[15].toFixed(2));
}
