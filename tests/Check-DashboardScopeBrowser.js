// Pass a freshly generated synthetic SelfContained HTML with cached real JS libraries.
// Route every request locally and replace its compressed payload with boundary cases.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { gzipSync } = require('node:zlib');
const { chromium } = require('playwright');

const start = '2026-09-15', end = '2026-09-17';
const reports = ['active-vulnerabilities', 'remediation-activity', 'impact-analysis',
    'devices-by-remediation', 'remediations-by-device'];
const dates = ['2026-09-10', '2026-09-14', start, end, '2026-09-18', '2026-09-20'];
const lookups = {
    devices: ['A', 'B'].map((id, g) => ({ id, n: 'duplicate', g, o: g, t: [], m: { ls: dates[5] } })),
    cves: dates.slice(1).map((_, i) => ({ id: 'CVE-2026-000' + i, sc: 7, sv: +(i === 4), ex: -1, bt: -1 })),
    software: [{ v: 0, n: 'Widget' }], groups: ['Blue', 'Green'], platforms: ['Windows', 'Linux'],
    dates, tags: [], versions: ['1'], vendors: ['Example'], severities: ['High', 'Low'],
    updates: [{ n: 'Security Update', id: '5000001' }], exploitLevels: [], batchTitles: [],
    affSoftware: [], inventory: [], diskPaths: ['synthetic-file'], regPaths: ['synthetic-key']
};
const vulns = dates.slice(1).map((_, i) => [+(i === 4), i, 0, 0, 0, i + 1, 1, 0, [0], [0]]);
const bytes = gzipSync(JSON.stringify({ lookups, vulns })).toString('base64');
const html = fs.readFileSync(process.argv[2], 'utf8')
    .replace(/(<script id="vulnsData"[^>]*>)[^<]+/, '$1' + bytes)
    .replace(/"generatedOnUtc":"[^"]*"/, '"generatedOnUtc":"2026-09-21T01:02:03Z"');
assert.ok(html.includes(bytes));
const origin = 'https://synthetic.invalid/';
async function main() {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
    try {
        console.log('Chromium', browser.version());
        const page = await browser.newPage({ hasTouch: true, acceptDownloads: true });
        page.setDefaultTimeout(10000);
        const errors = [];
        page.on('pageerror', e => { errors.push(e.message); console.error(e.message); });
        page.on('console', msg => { if (msg.type() === 'error') console.error(msg.text().slice(0, 220)); });
        await page.route('**/*', route => route.request().url().startsWith(origin)
            ? route.fulfill({ contentType: 'text/html', body: html }) : route.abort());
        async function open(report, filters = {}) {
            const view = { version: 1, report, filters: { startDate: start, endDate: end, ...filters } };
            await page.goto(origin + '?' + new URLSearchParams({ view: JSON.stringify(view) }));
            await page.waitForFunction(() => window._dashboardReady);
            await checkReport(report);
            await page.evaluate(async () => {
                await loadPdfLibraries();
                const create = pdfMake.createPdf;
                pdfMake.createPdf = function(definition, ...args) {
                    window.capturedHeader = definition.content[0];
                    window.pdfText = JSON.stringify(definition.content, (k, v) => k === 'image' || k === 'svg' ? undefined : v);
                    return create.call(this, definition, ...args);
                };
            });
        }
        async function checkReport(report) {
            assert.equal(await page.inputValue('#reportSelector'), report);
            assert.equal(await page.locator('.report-section:visible').getAttribute('id'), report + '-section');
            assert.equal(JSON.parse(new URL(page.url()).searchParams.get('view')).report, report);
            assert.equal(await page.isVisible('#remediationReportToolbar'), report.includes('-by-'));
            assert.match(await page.innerText('#scopeSummary'), /2026-09-21T01:02:03.*activity 2026-09-20/);
        }
        let downloads = 0;
        async function download(keyboard = false) {
            const ready = page.waitForEvent('download');
            if (keyboard) await page.keyboard.press('Enter');
            else await page.click('#exportPdfButton');
            const file = await ready;
            const pdf = fs.readFileSync(await file.path()).toString('latin1');
            assert.ok(pdf.startsWith('%PDF-') && pdf.trimEnd().endsWith('%%EOF'));
            await page.waitForFunction(() => !pdfExportInProgress);
            assert.ok(await page.evaluate(() => {
                const header = window.capturedHeader.stack;
                const matchesScope = header.some(item => item.text === document.getElementById('scopeSummary').textContent);
                const cards = header.find(item => item.columns).columns;
                const matchesStats = ['critical', 'high', 'medium', 'low'].every((severity, index) =>
                    cards[index].stack[1].text === document.getElementById(`${severity}Count`).textContent);
                return matchesScope && matchesStats;
            }));
            downloads++;
            return { text: await page.evaluate(() => window.pdfText),
                images: (pdf.match(/\/Subtype\s*\/Image\b/g) || []).length };
        }
        for (const report of reports) {
            await open(report);
            if (report.includes('-by-')) {
                assert.equal(await page.innerText('#highCount'), '2');
                await page.click('#remediationModeRangeButton');
                assert.equal(await page.innerText('#highCount'), '3');
                await page.click('#remediationModeSnapshotButton');
                assert.match((await download()).text, /Showing only vulnerabilities still open on 2026-09-17/);
                continue;
            }
            const canvas = page.locator('.report-section.active canvas');
            assert.ok(await canvas.getAttribute('aria-labelledby'));
            const complete = await download();
            if (report === 'remediation-activity') {
                assert.deepEqual(await page.evaluate(() => getRemediationChartData().totalRemediationCounts), [1, 0, 1]);
                assert.deepEqual(await page.locator('.report-section.active .detail-button').allTextContents(), [end, start]);
                assert.match(complete.text, /2026-09-17.*2026-09-15/);
                assert.doesNotMatch(complete.text, /2026-09-14|2026-09-18/);
                for (const date of [start, end]) {
                    await page.getByRole('button', { name: 'Details for ' + date }).click();
                    await page.waitForSelector('#modalBody td .evidence-indicator');
                    assert.ok((await page.innerText('#modalTitle')).includes(date));
                    await page.keyboard.press('Escape');
                }
            }
            for (const [from, to, expected] of [[start, '', 'From ' + start], ['', end, 'Through ' + end],
                ['', '', 'No date limits'], [start, end, start + ' to ' + end]]) {
                await page.click('#filterPillDate');
                await page.fill('#filterPopoverStartDate', from);
                await page.fill('#filterPopoverEndDate', to);
                await page.click('#filterPopoverApplyButton');
                await page.waitForFunction(() => currentFilterRenderRequest.completed);
                const available = Boolean(from && to);
                assert.equal(await canvas.isVisible(), available);
                assert.equal(await canvas.evaluate(c => !!Chart.getChart(c)), available);
                const result = await download();
                assert.ok(result.text.includes(expected));
                assert.ok(complete.images > 0);
                assert.equal(result.images, available ? complete.images : 0);
            }
            console.log(report, 'complete / open bounds / cleared / restored PDF checks passed');
        }
        await open(reports[3], { deviceNames: ['A'], rbacGroups: ['Green'] });
        assert.match(await page.innerText('#filterPillDeviceName'), /duplicate \(A\).*outside scope/);
        assert.ok(await page.isVisible('#emptyReport'));
        assert.match((await download()).text, /duplicate \(A\)/);
        await page.click('#resetEmptyReport');
        assert.equal(await page.evaluate(() => filterState.deviceNames.length), 0);
        await page.waitForFunction(() => currentFilterRenderRequest.completed);
        assert.equal(await page.isVisible('#emptyReport'), false);
        await open(reports[3], { hasDeviceNames: false });
        assert.match(await page.innerText('#filterPillDeviceName'), /None/);
        assert.match((await download()).text, /Devices: .*None/);
        await open(reports[3], { deviceSearch: 'duplicate a', endDate: dates[5] });
        assert.equal(await page.innerText('#highCount'), '0');
        assert.match(await page.innerText('#scopeSummary'), /Open findings on 2026-09-20 \(0\)/);
        assert.match((await download()).text, /Search “duplicate a”/);
        await page.click('#filterPillDeviceName');
        await page.click('#filterPopoverResetButton');
        await page.click('#filterPopoverApplyButton');
        assert.equal(await page.evaluate(() => filterState.deviceSearch), '');
        await page.evaluate(async () => {
            const inflate = window.__inflateEmbeddedScript;
            window.__inflateEmbeddedScript = id => { document.getElementById(id).dataset.loaded = 'true'; };
            document.getElementById('reportSelector').value = 'impact-analysis';
            await handleReportChange();
            window.__inflateEmbeddedScript = inflate;
        });
        await checkReport(reports[3]);
        await download();
        await page.evaluate(async () => {
            const load = ensureChartJsLoaded;
            let reject;
            ensureChartJsLoaded = () => new Promise((_, r) => { reject = r; });
            const selector = document.getElementById('reportSelector');
            selector.value = 'impact-analysis';
            const pending = handleReportChange();
            selector.value = 'remediations-by-device';
            await handleReportChange();
            reject(Error('stale failure'));
            await pending;
            ensureChartJsLoaded = load;
        });
        await checkReport(reports[4]);
        await page.evaluate(async () => {
            const load = ensureChartJsLoaded;
            let release;
            ensureChartJsLoaded = () => new Promise(resolve => { release = resolve; });
            const selector = document.getElementById('reportSelector');
            selector.value = 'impact-analysis';
            const pending = handleReportChange();
            selector.value = 'devices-by-remediation';
            await handleReportChange();
            release();
            await pending;
            ensureChartJsLoaded = load;
        });
        await checkReport(reports[3]);
        await page.evaluate(() => selectReportById('impact-analysis'));
        await page.waitForSelector('#impact-analysis-section.active');
        await checkReport(reports[2]);

        await open(reports[1]);
        const press = key => page.keyboard.press(key);
        async function tabTo(selector, backwards = false) {
            for (let i = 0; i < 45; i++) {
                if (await page.evaluate(s => document.activeElement.matches(s), selector)) return;
                await press(backwards ? 'Shift+Tab' : 'Tab');
            }
            throw Error('Could not tab to ' + selector);
        }
        for (const [pill, value] of [['RbacGroup', 'Blue'], ['OSPlatform', 'Windows'], ['Severity', 'High'], ['DeviceName', 'A']]) {
            const trigger = '#filterPill' + pill;
            await tabTo(trigger);
            await press('Enter');
            assert.ok(await page.evaluate(() => !!document.activeElement.closest('#filterPopover')));
            await tabTo('#filterPopoverAllCheckbox');
            await press('Space');
            await tabTo('[data-option-value="' + value + '"]');
            await press('Space');
            await tabTo('#filterPopoverApplyButton');
            await press('Enter');
            assert.ok(await page.evaluate(s => document.activeElement.matches(s), trigger));
        }
        await tabTo('.detail-button');
        await press('Enter');
        await page.waitForSelector('td .evidence-indicator');
        await tabTo('td .evidence-indicator');
        await press('Enter');
        const evidence = await page.innerText('.evidence-tooltip.pinned');
        assert.match(evidence, /synthetic-file/);
        assert.match(evidence, /synthetic-key/);
        await press('Escape');
        await press('Escape');
        assert.ok(await page.evaluate(() => document.activeElement.matches('.detail-button')));
        await tabTo('#exportPdfButton', true);
        assert.match((await download(true)).text, /duplicate \(A\)/);
        await page.setViewportSize({ width: 375, height: 740 });
        await page.locator('.report-section.active .detail-button').first().tap();
        const indicator = page.locator('td .evidence-indicator').first();
        await indicator.tap();
        const box = await page.locator('.evidence-tooltip.pinned').boundingBox();
        assert.ok(box.x >= 0 && box.x + box.width <= 375 && box.y >= 0 && box.y + box.height <= 740);
        await page.route(origin + 'broken', route => route.fulfill({
            contentType: 'text/html', body: html.replace(bytes, '%%%')
        }));
        await page.goto(origin + 'broken');
        await page.waitForSelector('#dashboardStatus[data-status-kind="error"]');
        assert.match(await page.innerText('#dashboardStatus'), /data could not be loaded/);
        assert.equal(await page.isVisible('#emptyReport'), false);
        assert.equal(await page.isVisible('#statsSummary'), false);
        assert.deepEqual(errors, []);
        console.log('PASS reports, keyboard, touch and', downloads, 'real PDF downloads');
    } finally {
        await browser.close();
    }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
