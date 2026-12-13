const assert = require('node:assert/strict');
const { loadDashboardHarness, createDocumentStub } = require('./helpers/dashboard-test-harness');

const document = createDocumentStub();
const counts = ['101', '20', '3', '0'];
const labels = ['Critical', 'High', 'Medium', 'Low'];
const ids = labels.map(label => `${label.toLowerCase()}Count`);
ids.forEach((id, index) => { document.getElementById(id).textContent = counts[index]; });
const scope = document.getElementById('scopeSummary');
scope.textContent = 'Original report scope';
document.body.appendChild = () => { throw new Error('Building a PDF header must not attach DOM.'); };
document.createElement = () => { throw new Error('Building a PDF header must not allocate DOM.'); };

const dashboard = loadDashboardHarness('module.exports = { capturePdfReportSnapshot, buildPdfReportHeader };', { document });
const snapshot = dashboard.capturePdfReportSnapshot('active-vulnerabilities');
scope.textContent = 'Changed scope';
ids.forEach(id => { document.getElementById(id).textContent = '9999'; });
for (const width of [540, 780]) {
    const header = dashboard.buildPdfReportHeader('Active Vulnerabilities', snapshot, width);
    assert.equal(header.stack[0].text, 'Vulnerability Dashboard - Active Vulnerabilities');
    assert.equal(header.stack[1].text, 'Original report scope');
    const cards = header.stack[2].columns;
    assert.deepEqual(Array.from(cards, card => card.stack[1].text), counts);
    assert.deepEqual(Array.from(cards, card => card.stack[2].text), labels);
    assert(cards.every(card => card.stack[0].svg.includes('linearGradient')));
    assert.equal(cards.reduce((sum, card) => sum + card.width, 0) + 3 * header.stack[2].columnGap, width);
}
console.log('PDF headers preserve the captured title, scope and severity counts without allocating DOM.');
