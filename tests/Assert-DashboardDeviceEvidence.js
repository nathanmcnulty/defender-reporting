const assert = require('node:assert/strict');
const { loadDashboardHarness } = require('./helpers/dashboard-test-harness');

async function exercise(report, columnar, eager, deferCards = false) {
    const dashboard = loadDashboardHarness(`
module.exports = async function exercise(report, columnar, eager, deferCards) {
    const devices = Array.from({ length: 25 }, (_, i) => ({
        id: 'device-' + i, n: 'Host ' + (25 - i), g: 0, o: 0, t: [], m: { ls: '2026-03-26' }
    }));
    lookups = {
        devices, groups: ['Test'], platforms: ['Windows11'], tags: [], inventory: [],
        dates: ['2026-03-01', '2026-03-26'], versions: ['2', '1'], vendors: ['vendor'],
        updates: [{ n: 'Update', id: '123', url: 'https://example.com/KB123' }],
        software: [{ v: 0, n: 'widget' }, { v: 0, n: 'editor' }],
        severities: ['High', 'Critical'], exploitLevels: [], batchTitles: [],
        cves: [0, 1].map(i => ({
            id: 'CVE-2026-100' + i, sc: 8 + i, sv: i, ex: -1, bt: -1, pd: '2026-03-01',
            u: 'https://example.com/' + i, desc: 'Summary: Test <' + i + '> Impact: Example', as: [0]
        })),
        affSoftware: ['vendor:widget'], diskPaths: ['C:/A&B'], regPaths: ['HKLM/Test']
    };
    const records = devices.map((_, i) => [i, 0, 0, i % 2, 0, 1, 1, 0, i === 0 ? [99] : [0], null, -1]);
    records.push([24, 1, 1, 0, 0, 1, 1, 0, [], [-1, 0], -1]);
    const keys = ['d', 'c', 's', 'v', 'f', 'l', 'ua', 'u', 'dp', 'rp', 'iv'];
    rawVulns = columnar ? Object.fromEntries(keys.map((key, i) => [key, records.map(row => row[i])])) : records;
    await denormalizeAllVulns();
    filterState = createEmptyFilterState();
    filterState.startDate = '2026-03-01';
    filterState.endDate = '2026-03-26';
    filteredData = vulnerabilityData;
    if (eager) {
        vulnerabilityData.forEach(materializeRow);
        rawVulns = null; // Already expanded worker/cache rows.
    } else {
        buildRemediationDescriptor(vulnerabilityData[0]); // Warm descriptor, cold tooltip.
    }
    let pathLookups = 0;
    const lookup = getLookupValue;
    getLookupValue = (values, index) => {
        if (values === lookups.diskPaths || values === lookups.regPaths) pathLookups++;
        return lookup(values, index);
    };
    let calls = 0;
    const expand = materializeRow;
    materializeRow = row => { calls++; return expand(row); };
    let cards = [];
    document.createDocumentFragment = () => ({ appendChild(card) { cards.push(card.innerHTML); } });
    if (deferCards) {
        const build = buildRemediationsByDeviceData;
        buildRemediationsByDeviceData = rows => build(rows, false);
    }
    const byRemediation = report === 'devices-by-remediation';
    const render = byRemediation ? renderDevicesByRemediationTable : renderRemediationsByDeviceTable;
    render();
    const first = cards;
    cards = [];
    const previous = expandReportForPdf(report);
    const pdf = cards;
    cards = [];
    restoreReportState(report, previous);
    const restored = cards;
    cards = [];
    render();
    const output = {
        first, pdf, restored, cached: cards, cveTooltipData: { ...cveTooltipData }, severityTooltipData: { ...severityTooltipData },
        metadata: devicesByRemediationAllData.map(card => Array.from(card.cveDetails.values()))
    };
    const arrays = () => vulnerabilityData.reduce((n, v) =>
        n + Number(Array.isArray(v.DiskPaths)) + Number(Array.isArray(v.RegistryPaths)), 0);
    const operations = {
        calls, pathLookups, arrays: arrays(), expanded: vulnerabilityData.filter(v => v._mat).length,
        descriptions: vulnerabilityData.filter(v => 'VulnerabilityDescription' in v).length,
        aggregateRows: vulnerabilityData.filter(v => 'CveBatchUrl' in v).length
    };
    const details = [vulnerabilityData[1], vulnerabilityData[25]];
    const presence = [vulnerabilityData[0], ...details].map(row => hasAnyEvidence([row]));
    const grouped = buildDetailsModalSections({ details });
    const dense = buildDenseDetailsModalSections(details, buildDenseDetailsModalCache(details, buildModalSummaryCounts(details)), []);
    const layoutArrays = arrays();
    const html = [grouped, dense].map(section => section.parts.join('') +
        Object.values(section.vtRowData).map(({ items, rowBuilder }) => items.map(rowBuilder).join('')).join(''));
    return JSON.stringify({ output, operations, presence, layoutArrays, html, finalArrays: arrays() });
};
`);
    return JSON.parse(await dashboard(report, columnar, eager, deferCards));
}

function assertDeviceRemediationDisclosure() {
    const dashboard = loadDashboardHarness(`
module.exports = function makeReport(card) {
    const remediations = new Map();
    for (let index = 1; index <= 67; index++) {
        remediations.set(index, {
            title: 'Synthetic advisory ' + index,
            updateName: 'Unknown',
            updateEntries: [],
            cveCount: 1,
            score: 100 - index,
            severities: { High: 1 },
            cvesBySeverity: { High: ['CVE-2026-' + index] }
        });
    }
    const data = {
        deviceName: 'Synthetic host', machineTags: [], ipAddress: '', rbacGroupName: '',
        deviceSeverities: {}, remediations, remediationCount: remediations.size, cveCount: remediations.size
    };
    remediationsByDeviceAllData = [data];
    const createElement = document.createElement;
    document.createElement = tag => tag === 'div' ? card : createElement(tag);
    appendRemediationsByDeviceCard({ appendChild() {} }, data, 1);
    return {
        getPdfRows: () => buildPdfReportData('remediations-by-device').cards[0].rows,
        tooltipCount: () => Object.keys(severityTooltipData).length
    };
};
`, {
        document: {
            getElementById: () => null,
            createElement: () => ({
                listeners: {},
                addEventListener(event, callback) { this.listeners[event] = callback; },
                setAttribute() {},
                append(...children) { this.children = children; },
                appendChild(child) { this.children = [child]; },
                remove() { this.removed = true; }
            })
        }
    });
    let currentNavigation;
    let toggle;
    const tbody = {
        innerHTML: '',
        get childElementCount() { return (this.innerHTML.match(/<tr>/g) || []).length; },
        querySelectorAll() {
            return [...this.innerHTML.matchAll(/data-tooltip-id="([^"]+)"/g)]
                .map(match => ({ dataset: { tooltipId: match[1] } }));
        },
        replaceChildren() { this.innerHTML = ''; }
    };
    const tableContainer = {
        before(navigation) { currentNavigation = navigation; },
        querySelector: () => tbody
    };
    const disclosure = {
        isConnected: true,
        open: false,
        querySelector: () => tableContainer,
        addEventListener(event, callback) { assert.equal(event, 'toggle'); toggle = callback; }
    };
    const card = { querySelector: () => disclosure };
    const report = dashboard(card);

    assert.equal((card.innerHTML.match(/<tr>/g) || []).length, 12, 'Render two headers and the ten top rows initially.');
    assert.equal(report.tooltipCount(), 10);
    assert.equal(tbody.childElementCount, 0);
    assert.match(card.innerHTML, /Show remaining 57 remediations/);
    assert.equal(report.getPdfRows().length, 67, 'PDF data includes the entire card while its disclosure is closed.');

    disclosure.open = true;
    toggle();
    assert.equal(tbody.childElementCount, 50);
    assert.equal(report.tooltipCount(), 60);
    assert.match(tbody.innerHTML, /Synthetic advisory 11</);
    currentNavigation.children.find(element => element.textContent === 'Next').listeners.click();
    assert.equal(tbody.childElementCount, 7);
    assert.equal(report.tooltipCount(), 17, 'Only current-page overflow tooltips are retained.');
    assert.match(tbody.innerHTML, /Synthetic advisory 67</);

    disclosure.open = false;
    toggle();
    assert.equal(tbody.childElementCount, 0);
    assert.equal(report.tooltipCount(), 10);
    assert.equal(currentNavigation.removed, true);
    disclosure.open = true;
    toggle();
    assert.equal(tbody.childElementCount, 50);
    assert.match(tbody.innerHTML, /Synthetic advisory 11</);
}

async function main() {
    assertDeviceRemediationDisclosure();
    for (const report of ['devices-by-remediation', 'remediations-by-device']) {
        const eager = await exercise(report, false, true);
        assert.equal(eager.operations.arrays, 52);
        if (report === 'remediations-by-device') {
            const deferredCards = await exercise(report, true, false, true);
            assert.deepEqual(deferredCards.output, eager.output, 'Deferred card rendering must preserve rows, ordering and tooltips.');
        }
        for (const columnar of [false, true]) {
            const lazy = await exercise(report, columnar, false);
            assert.deepEqual(lazy.operations, { calls: 0, pathLookups: 0, arrays: 0, expanded: 0, descriptions: 0, aggregateRows: 0 });
            assert.deepEqual(lazy.output, eager.output);
            const output = lazy.output;
            assert.deepEqual(output.first, output.cached);
            assert.equal(output.restored.length, output.first.length);
            assert.equal(output.pdf.length, report === 'devices-by-remediation' ? 2 : 25);
            if (report === 'devices-by-remediation') {
                assert.match(Object.values(output.cveTooltipData).join(''), /Test &lt;0&gt;.*Impact:/);
                assert.match(output.first[0], /Devices: 25/);
                assert.deepEqual(output.metadata[0][0].affectedSoftware, ['vendor:widget']);
            } else {
                assert.equal(output.first.length, 20);
                assert.match(output.first[0], /Host 1<\/h3>/);
                assert.ok(Object.keys(output.severityTooltipData).length);
            }
            assert.deepEqual(lazy.presence, [false, true, true]);
            assert.equal(lazy.layoutArrays, 0);
            assert.deepEqual(lazy.html, eager.html);
            for (const html of lazy.html) {
                assert.match(html, /<th>Evidence<\/th>/);
                assert.ok(html.includes('C:/A&amp;B') && html.includes('HKLM/Test'));
            }
            assert.equal(lazy.finalArrays, 4, 'Only the two displayed detail rows expand.');
        }
    }
    console.log('Device card, tooltip, PDF expansion and deferred modal evidence parity passed.');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
