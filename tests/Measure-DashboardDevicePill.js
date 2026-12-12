// Local diagnostic only. Pass baseline and candidate two-row synthetic SelfContained builds.
const assert = require('node:assert/strict');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

async function measure({ rows, devices }) {
    const seed = materializeRow(vulnerabilityData[0]);
    const ids = Array.from({ length: devices }, (_, i) => 'device-' + (i * 287 % devices));
    deviceFilterLabelByKey = new Map(ids.map(id => [id, id]));
    vulnerabilityData = Array.from({ length: rows }, (_, i) => {
        const id = ids[i % devices];
        return { ...seed, _index: i, _deviceFilterKey: id, DeviceId: id, DeviceName: id };
    });

    const compute = [], render = [], picker = [];
    const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
    for (let i = 0; i < 36; i++) {
        await frame();
        filterState = finalizeFilterState({ ...filterState, deviceNames: [ids[i % 2]] });
        const start = performance.now();
        applyFilters();
        const computed = performance.now();
        await frame();
        const rendered = performance.now();
        if (!currentFilterRenderRequest.completed || filteredData.length !== 20) throw Error('Unexpected filter result');
        const opened = performance.now();
        document.getElementById('filterPillDeviceName').click();
        document.getElementById('filterPopover').getBoundingClientRect();
        const laidOut = performance.now();
        if (activeFilterPopoverOptions.length !== devices) throw Error('Unexpected picker count');
        closeActiveFilterPopover();
        if (i >= 6) {
            compute.push(computed - start);
            render.push(rendered - start);
            picker.push(laidOut - opened);
        }
    }
    const median = samples => {
        samples.sort((a, b) => a - b);
        return Number(((samples[14] + samples[15]) / 2).toFixed(2));
    };
    return { rows, devices, computeMs: median(compute), throughRenderMs: median(render), pickerLayoutMs: median(picker) };
}

async function main() {
    assert.equal(process.argv.length, 4, 'Supply baseline and candidate synthetic SelfContained paths');
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
    try {
        console.log('Chromium', browser.version());
        const view = { report: 'active-vulnerabilities', filters: { startDate: '2026-01-01', endDate: '2026-01-02' } };
        for (const scale of [{ rows: 19677, devices: 1000 }, { rows: 98385, devices: 5000 }]) {
            for (const [index, file] of process.argv.slice(2).entries()) {
                const page = await browser.newPage();
                const url = pathToFileURL(file);
                url.searchParams.set('view', JSON.stringify(view));
                await page.route('**/*', route => route.request().url() === url.href ? route.continue() : route.abort());
                await page.goto(url.href);
                await page.waitForFunction(() => window._dashboardReady);
                assert.equal(await page.evaluate(() => vulnerabilityData.length), 2);
                console.log(index ? 'candidate' : 'baseline', await page.evaluate(measure, scale));
                await page.close();
            }
        }
    } finally {
        await browser.close();
    }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
