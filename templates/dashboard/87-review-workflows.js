// =============================================================================
// REMEDIATION WORKLIST AND PERIOD REVIEW
// =============================================================================

const REVIEW_WORKLIST_MAX_FINDINGS = 4000;
const REVIEW_PAGE_SIZE = 25;
const REVIEW_SEVERITY_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };
let reviewQueueResult = null;
let reviewQueuePage = 0;

function getReviewFindingIdentity(row) {
    return JSON.stringify([getDeviceIdentityKey(row), row.CveId, row.SoftwareVendor || '', row.SoftwareName || '', row.SoftwareVersion || '']);
}

function getReviewRiskSignals(row, asOf) {
    const support = String(row.EndOfSupportStatus || '').trim();
    const supportKey = support.toLowerCase().replace(/[\s_-]+/g, '');
    const known = isReportingDate(row.NvdKevDate) && row.NvdKevDate <= asOf;
    const exploit = row.IsExploitAvailable === true || ['ExploitIsVerified', 'ExploitIsPublic', 'ExploitIsInKit'].includes(row.ExploitabilityLevel);
    const unsupported = (isReportingDate(row.EndOfSupportDate) && row.EndOfSupportDate <= asOf) ||
        ['unsupported', 'endofsupport', 'endsupport', 'outofsupport', 'endoflife'].includes(supportKey);
    return { known, exploit, unsupported, support: support || (row.EndOfSupportDate ? `Ends ${row.EndOfSupportDate}` : 'Unknown') };
}

function buildReviewQueue(rows, asOf, { risk = '', minimumAge = 0, unsupportedOnly = false } = {}) {
    const findings = new Map();
    const asOfMs = parseYmdDateAsUtc(asOf).getTime();
    const ageCutoff = formatUtcDateAsYmd(new Date(asOfMs - minimumAge * 86400000));
    for (const row of rows) {
        if (!isVulnerabilityActiveOnDate(row, asOf)) continue;
        const first = row._firstSeenDate || '';
        if (minimumAge && (!first || first > ageCutoff)) continue;
        const signals = getReviewRiskSignals(row, asOf);
        if ((risk === 'known' && !signals.known) || (risk === 'exploit' && !signals.exploit) || (unsupportedOnly && !signals.unsupported)) continue;
        const key = getReviewFindingIdentity(row);
        const prior = findings.get(key);
        if (prior) {
            if (first && (!prior.first || first < prior.first)) prior.first = first;
            if (row._lastSeenDate < prior.row._lastSeenDate) continue;
            prior.row = row;
            prior.signals = signals;
        } else {
            if (findings.size === REVIEW_WORKLIST_MAX_FINDINGS) return null;
            findings.set(key, { key, row, first, signals });
        }
    }
    return Array.from(findings.values()).sort((a, b) =>
        Number(b.signals.known) - Number(a.signals.known) ||
        Number(b.signals.exploit) - Number(a.signals.exploit) ||
        (REVIEW_SEVERITY_RANK[b.row.VulnerabilitySeverityLevel] || 0) - (REVIEW_SEVERITY_RANK[a.row.VulnerabilitySeverityLevel] || 0) ||
        Number(b.signals.unsupported) - Number(a.signals.unsupported) ||
        (a.first || '9999').localeCompare(b.first || '9999') ||
        a.key.localeCompare(b.key));
}

function summarizeReviewQueue(findings) {
    const devices = new Set();
    const severityCounts = new Map([['Critical', 0], ['High', 0], ['Medium', 0], ['Low', 0], ['Other', 0]]);
    let oldestObservation = '';
    let enrichmentCount = 0;
    for (const { row, first, signals } of findings) {
        devices.add(getDeviceIdentityKey(row));
        const severity = severityCounts.has(row.VulnerabilitySeverityLevel) ? row.VulnerabilitySeverityLevel : 'Other';
        severityCounts.set(severity, severityCounts.get(severity) + 1);
        if (first && (!oldestObservation || first < oldestObservation)) oldestObservation = first;
        if (signals.known || signals.support !== 'Unknown' || row.EpssScore != null) enrichmentCount++;
    }
    return { deviceCount: devices.size, severityCounts, oldestObservation, enrichmentCount };
}

function getReviewUpdate(row) {
    const descriptor = buildRemediationDescriptor(row);
    return { action: getScopedRemediationDisplayTitle(descriptor), reference: getRemediationUpdateReferenceText(descriptor), url: getSafeExternalUrl(descriptor.updateUrl) };
}

function getReviewSignalText(signals) {
    const words = [];
    if (signals.known) words.push('Known exploited');
    if (signals.exploit) words.push('Exploit available');
    if (signals.unsupported) words.push('Out of support');
    return words.length ? words.join(' · ') : 'No priority signal recorded';
}

function reviewCsvCell(value) {
    const text = String(value ?? '');
    const sanitized = /^[\t\r\n]|^\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]/u.test(text) ? "'" + text : text;
    return '"' + sanitized.replace(/"/g, '""') + '"';
}

function createReviewQueueCsv(result) {
    const fields = [
        'Report date', 'Report scope (first row)', 'Device ID', 'Device', 'Device group', 'Finding identity', 'CVE',
        'Vendor', 'Software', 'Installed version', 'Severity', 'Earliest selected observation', 'Last vulnerable observation',
        'Known exploited date', 'Exploit evidence', 'EPSS', 'Support status', 'End of support date',
        'Recommended action', 'Update reference', 'Update URL'
    ];
    const lines = [fields.map(reviewCsvCell).join(',')];
    for (const [index, { key, row, first, signals }] of result.findings.entries()) {
        const update = getReviewUpdate(row);
        lines.push([
            result.asOf, index === 0 ? result.scope : '', row.DeviceId, row.DeviceName, row.RbacGroupName, key, row.CveId,
            row.SoftwareVendor, row.SoftwareName, row.SoftwareVersion, row.VulnerabilitySeverityLevel, first, row._lastSeenDate,
            signals.known ? row.NvdKevDate : 'Unknown', signals.exploit ? 'Recorded' : 'No signal recorded',
            row.EpssScore ?? 'Unknown', signals.support, row.EndOfSupportDate, update.action, update.reference, update.url
        ].map(reviewCsvCell).join(','));
    }
    return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

function renderReviewQueuePage() {
    if (!reviewQueueResult) return;
    const { findings, asOf, deviceCount, severityCounts, oldestObservation, enrichmentCount } = reviewQueueResult;
    const start = reviewQueuePage * REVIEW_PAGE_SIZE;
    const end = Math.min(start + REVIEW_PAGE_SIZE, findings.length);
    const body = document.getElementById('reviewQueueRows');
    body.innerHTML = findings.slice(start, end).map((finding, index) => {
        const { row, first, signals } = finding;
        const update = getReviewUpdate(row);
        const software = [row.SoftwareName, row.SoftwareVersion].filter(Boolean).join(' ');
        const reference = update.reference ? '<br>' + buildRemediationReferenceHtml(update.reference, update.url) : '';
        return `<tr><td>${escapeHtml(row.DeviceName || row.DeviceId || 'Unknown')}</td>`
            + `<td><button class="detail-button" type="button" aria-haspopup="dialog" data-review-finding="${start + index}">${escapeHtml(row.CveId)}</button></td>`
            + `<td>${escapeHtml(software)}</td><td>${escapeHtml(row.VulnerabilitySeverityLevel || 'Unknown')}</td>`
            + `<td>${escapeHtml(first || 'Unknown')}</td><td>${escapeHtml(getReviewSignalText(signals))}</td>`
            + `<td>${escapeHtml(update.action)}${reference}</td></tr>`;
    }).join('');
    const summary = document.getElementById('reviewQueueStatus');
    const range = findings.length ? `Showing ${start + 1}–${end}` : 'No matching findings';
    const scope = `${range} · ${findings.length.toLocaleString()} findings on ${deviceCount.toLocaleString()} devices as of ${asOf}`;
    const severity = Array.from(severityCounts)
        .filter(([, count]) => count > 0)
        .map(([label, count]) => `${label} ${count.toLocaleString()}`)
        .join(', ');
    summary.textContent = findings.length
        ? `${scope} · Severity ${severity} · Oldest observation ${oldestObservation || 'Unknown'} · ${enrichmentCount.toLocaleString()} findings have EPSS, support, or known-exploited data`
        : scope;
    document.getElementById('reviewQueuePrevious').setAttribute('aria-disabled', String(start === 0));
    document.getElementById('reviewQueueNext').setAttribute('aria-disabled', String(end === findings.length));
    document.getElementById('reviewQueueCsv').disabled = findings.length === 0;
}

function clearReviewQueue() {
    if (!reviewQueueResult) return;
    reviewQueueResult = null;
    document.getElementById('reviewQueueRows').replaceChildren();
    document.getElementById('reviewQueueStatus').textContent = 'Dashboard filters changed. Build the worklist for this scope.';
    document.getElementById('reviewQueuePrevious').setAttribute('aria-disabled', 'true');
    document.getElementById('reviewQueueNext').setAttribute('aria-disabled', 'true');
    document.getElementById('reviewQueueCsv').disabled = true;
}

function applyReviewQueue() {
    if (pdfExportInProgress) return;
    if (applyFiltersTimer) {
        clearTimeout(applyFiltersTimer);
        applyFiltersTimer = null;
        applyFilters();
    }
    clearReviewQueue();
    const state = filterState;
    const anchor = getReportingAnchorDate();
    const asOf = state.endDate && (!anchor || state.endDate < anchor) ? state.endDate : anchor;
    const summary = document.getElementById('reviewQueueStatus');
    if (!isReportingDate(asOf)) {
        summary.textContent = 'A vulnerability observation date is required to build a worklist.';
        return;
    }
    const risk = document.getElementById('reviewQueueRisk').value;
    const minimumAge = Number(document.getElementById('reviewQueueAge').value) || 0;
    const unsupportedOnly = document.getElementById('reviewQueueSupport').checked;
    const findings = buildReviewQueue(filteredData, asOf, { risk, minimumAge, unsupportedOnly });
    if (!findings) {
        summary.textContent = `This scope has over ${REVIEW_WORKLIST_MAX_FINDINGS.toLocaleString()} findings. Narrow the device, group, severity, or priority filters and build the worklist again.`;
        return;
    }
    const scope = JSON.stringify({ filters: buildUrlViewStatePayload(state).filters, risk, minimumAge, unsupportedOnly });
    reviewQueueResult = { asOf, findings, scope, ...summarizeReviewQueue(findings) };
    reviewQueuePage = 0;
    renderReviewQueuePage();
}

function attachReviewQueueEvents() {
    const form = document.getElementById('reviewQueueForm');
    if (!form) return;
    form.addEventListener('submit', event => { event.preventDefault(); applyReviewQueue(); });
    form.addEventListener('input', clearReviewQueue);
    document.getElementById('reviewQueuePrevious').addEventListener('click', () => {
        if (reviewQueueResult && reviewQueuePage > 0) { reviewQueuePage--; renderReviewQueuePage(); }
    });
    document.getElementById('reviewQueueNext').addEventListener('click', () => {
        if (reviewQueueResult && (reviewQueuePage + 1) * REVIEW_PAGE_SIZE < reviewQueueResult.findings.length) {
            reviewQueuePage++;
            renderReviewQueuePage();
        }
    });
    document.getElementById('reviewQueueRows').addEventListener('click', event => {
        const index = event.target.closest('[data-review-finding]')?.dataset.reviewFinding;
        const finding = reviewQueueResult?.findings[index];
        if (finding && !pdfExportInProgress) showDetails({ modalTitle: getReviewUpdate(finding.row).action, details: [finding.row] });
    });
    document.getElementById('reviewQueueCsv').addEventListener('click', () => {
        if (!reviewQueueResult?.findings.length || pdfExportInProgress) return;
        const url = URL.createObjectURL(new Blob([createReviewQueueCsv(reviewQueueResult)], { type: 'text/csv;charset=utf-8' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = `remediation-worklist-${reviewQueueResult.asOf}.csv`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
}

const REVIEW_COMPARISON_MAX_FINDINGS = 20000;
const REVIEW_COMPARISON_CLASSES = [
    ['newlyObserved', 'Newly observed'],
    ['continuing', 'Continuing'],
    ['inferredResolved', 'Inferred resolved'],
    ['reappeared', 'Reappeared'],
    ['noFollowUp', 'Absent with insufficient follow-up']
];
let reviewComparisonResult = null;
let reviewComparisonSelection = null;
let reviewSharedGeneration = '';

function matchesReviewFilters(row, state) {
    return state.hasDeviceNames && state.hasRbacGroups && state.hasDeviceTags && state.hasSeverities
        && state.hasOsPlatforms && matchesFilterStateNonDate(row, state);
}

function buildPeriodComparison(rows, baseline, comparison, state) {
    const matched = new Map();
    let firstObservation = '';
    let baselineObservations = 0;
    let comparisonObservations = 0;
    for (const row of rows) {
        const first = row._firstSeenDate;
        const last = row._lastSeenDate;
        if (first && (!firstObservation || first < firstObservation)) firstObservation = first;
        if (!first || !last || first > comparison || !matchesReviewFilters(row, state)) continue;

        const atBaseline = isVulnerabilityActiveOnDate(row, baseline);
        const atComparison = isVulnerabilityActiveOnDate(row, comparison);
        if (last === baseline) baselineObservations++;
        if (last === comparison) comparisonObservations++;
        if (!atBaseline && !atComparison) continue;

        const key = getReviewFindingIdentity(row);
        let finding = matched.get(key);
        if (!finding) {
            if (matched.size === REVIEW_COMPARISON_MAX_FINDINGS) return null;
            finding = { baseline: false, comparison: null, seenEarlier: false, laterDeviceActivity: false, device: getDeviceIdentityKey(row) };
            matched.set(key, finding);
        }
        if (atBaseline) {
            finding.baseline = true;
            const activity = row._machineLastSeenDate;
            if (activity > last && activity <= comparison && last < comparison) finding.laterDeviceActivity = true;
        }
        if (atComparison && (!finding.comparison || last >= finding.comparison._lastSeenDate)) finding.comparison = row;

    }

    if (Array.from(matched.values()).some(finding => !finding.baseline && finding.comparison)) {
        for (const row of rows) {
            if (!row._effectiveOpenEndDate || row._effectiveOpenEndDate >= baseline || !row._lastSeenDate ||
                row._lastSeenDate >= baseline || !matchesReviewFilters(row, state)) continue;
            const finding = matched.get(getReviewFindingIdentity(row));
            if (finding && !finding.baseline && finding.comparison) finding.seenEarlier = true;
        }
    }

    const counts = { newlyObserved: 0, continuing: 0, inferredResolved: 0, reappeared: 0, noFollowUp: 0 };
    const baselineDevices = new Set();
    const comparisonDevices = new Set();
    const priorities = new Map();
    for (const finding of matched.values()) {
        if (finding.baseline) baselineDevices.add(finding.device);
        const row = finding.comparison;
        if (row) {
            comparisonDevices.add(finding.device);
            if (finding.baseline) counts.continuing++;
            else if (finding.seenEarlier) counts.reappeared++;
            else counts.newlyObserved++;
            const risk = getReviewRiskSignals(row, comparison);
            if (risk.known || risk.exploit || risk.unsupported || REVIEW_SEVERITY_RANK[row.VulnerabilitySeverityLevel] >= 3) {
                const action = getReviewUpdate(row).action;
                let priority = priorities.get(action);
                if (!priority) {
                    priority = { action, known: 0, exploit: 0, findings: 0 };
                    priorities.set(action, priority);
                }
                priority.known += Number(risk.known);
                priority.exploit += Number(risk.exploit);
                priority.findings++;
            }
        } else if (finding.baseline) {
            if (finding.laterDeviceActivity) counts.inferredResolved++;
            else counts.noFollowUp++;
        }
    }
    let baselineOnly = 0;
    let comparisonOnly = 0;
    for (const id of baselineDevices) if (!comparisonDevices.has(id)) baselineOnly++;
    for (const id of comparisonDevices) if (!baselineDevices.has(id)) comparisonOnly++;
    return {
        counts, firstObservation, baselineObservations, comparisonObservations, baselineOnly, comparisonOnly,
        baseline: counts.continuing + counts.inferredResolved + counts.noFollowUp,
        comparison: counts.continuing + counts.reappeared + counts.newlyObserved,
        priorities: Array.from(priorities.values()).sort((a, b) =>
            b.known - a.known || b.exploit - a.exploit || b.findings - a.findings || a.action.localeCompare(b.action)).slice(0, 8)
    };
}

function clearPeriodComparison() {
    if (!reviewComparisonResult) return;
    reviewComparisonResult = null;
    document.getElementById('reviewComparisonRows').replaceChildren();
    document.getElementById('reviewComparisonPriorities').replaceChildren();
    document.getElementById('reviewComparisonCoverage').textContent = '';
    document.getElementById('reviewComparisonStatus').textContent = 'Dates or dashboard filters changed. Run the comparison again.';
    document.getElementById('reviewComparisonPdf').disabled = true;
}

function parseReviewComparisonSelection(input, rolling, anchor = getReportingAnchorDate()) {
    if (!input || typeof input !== 'object') return null;
    let { baseline, comparison } = input;
    if (rolling && isReportingDate(anchor) && [input.baselineOffset, input.comparisonOffset].every(value =>
        Number.isSafeInteger(value) && value >= -3660 && value <= 3660)) {
        baseline = addDaysYmd(anchor, input.baselineOffset);
        comparison = addDaysYmd(anchor, input.comparisonOffset);
    }
    return isReportingDate(baseline) && isReportingDate(comparison) && baseline < comparison ? { baseline, comparison } : null;
}

function buildReviewComparisonLink(rolling) {
    if (!reviewComparisonSelection || !rolling) return reviewComparisonSelection;
    const { baseline, comparison } = reviewComparisonSelection;
    const anchor = getReportingAnchorDate();
    const anchorMs = parseYmdDateAsUtc(anchor).getTime();
    const baselineOffset = (parseYmdDateAsUtc(baseline).getTime() - anchorMs) / 86400000;
    const comparisonOffset = (parseYmdDateAsUtc(comparison).getTime() - anchorMs) / 86400000;
    return { baseline, comparison, baselineOffset, comparisonOffset };
}

function renderPeriodComparison() {
    if (pdfExportInProgress) return;
    clearPeriodComparison();
    const status = document.getElementById('reviewComparisonStatus');
    const dates = parseReviewComparisonSelection({
        baseline: document.getElementById('reviewComparisonBaseline').value,
        comparison: document.getElementById('reviewComparisonDate').value
    });
    if (!dates) {
        status.textContent = 'Choose a valid baseline date before the comparison date.';
        return;
    }
    reviewComparisonSelection = dates;
    syncUrlViewState();
    const data = buildPeriodComparison(vulnerabilityData, dates.baseline, dates.comparison, filterState);
    if (!data) {
        status.textContent = `More than ${REVIEW_COMPARISON_MAX_FINDINGS.toLocaleString()} findings match this review. Narrow the device, group or severity filters.`;
        return;
    }
    const anchor = getReportingAnchorDate();
    const coverage = [];
    if (data.firstObservation && anchor) {
        coverage.push(`Vulnerability observations span ${data.firstObservation} through ${anchor}. Point-in-time counts use recorded observation windows.`);
        if (dates.baseline < data.firstObservation || dates.comparison > anchor) coverage.push('A selected date is outside the available observation history.');
    } else coverage.push('Observation history dates are unavailable.');
    const missingDailyEvidence = [[dates.baseline, data.baselineObservations], [dates.comparison, data.comparisonObservations]]
        .filter(([date, count]) => count === 0 && date !== dataQualityMeta.vulnerabilitySnapshotDate)
        .map(([date]) => date);
    if (missingDailyEvidence.length) coverage.push(`No direct in-scope observations on ${missingDailyEvidence.join(' or ')}. Daily snapshot coverage is unavailable.`);
    if (reviewSharedGeneration && dataQualityMeta.generatedOnUtc && reviewSharedGeneration !== dataQualityMeta.generatedOnUtc) {
        coverage.push('The dashboard has refreshed since this view was shared.');
    }
    status.textContent = `${data.baseline.toLocaleString()} findings on ${dates.baseline} · ${data.comparison.toLocaleString()} findings on ${dates.comparison}`;
    document.getElementById('reviewComparisonCoverage').textContent = coverage.join(' ');
    document.getElementById('reviewComparisonRows').innerHTML = REVIEW_COMPARISON_CLASSES.map(([key, label]) =>
        `<tr><th scope="row">${label}</th><td>${data.counts[key].toLocaleString()}</td></tr>`).join('')
        + `<tr><th scope="row">Devices with findings only at baseline</th><td>${data.baselineOnly.toLocaleString()}</td></tr>`
        + `<tr><th scope="row">Devices with findings only at comparison</th><td>${data.comparisonOnly.toLocaleString()}</td></tr>`;
    document.getElementById('reviewComparisonPriorities').innerHTML = data.priorities.map(priority =>
        `<li>${escapeHtml(priority.action)} · ${priority.findings.toLocaleString()} findings · ${priority.known.toLocaleString()} known exploited</li>`).join('');
    reviewComparisonResult = {
        dates, data, coverage: coverage.join(' '), health: getDashboardDataHealthText(),
        scope: ['filterRbacGroup', 'filterDeviceTags', 'filterDeviceName', 'filterOSPlatform', 'filterSeverity']
            .map(id => getExportFilterText(id, 'All')).join(' · ')
    };
    document.getElementById('reviewComparisonPdf').disabled = false;
}

async function exportReviewComparisonPdf() {
    const snapshot = reviewComparisonResult;
    const button = document.getElementById('reviewComparisonPdf');
    if (!snapshot || button.disabled || pdfExportInProgress) return;
    button.disabled = true;
    const unlock = lockDashboardForPdf();
    try {
        await ensurePdfExportRuntimeLoaded();
        await loadPdfLibraries();
        const { data, dates, coverage, health, scope } = snapshot;
        const content = [
            { text: 'Vulnerability period review', fontSize: 20, bold: true, margin: [0, 0, 0, 10] },
            `${dates.baseline} to ${dates.comparison} · ${data.baseline} to ${data.comparison} findings`,
            { text: `Scope · ${scope}`, margin: [0, 4] },
            { text: health, margin: [0, 4] },
            { text: coverage, margin: [0, 4, 0, 10] },
            {
                table: { widths: ['*', 70], body: [
                    ...REVIEW_COMPARISON_CLASSES.map(([key, label]) => [label, String(data.counts[key])]),
                    ['Devices with findings only at baseline', String(data.baselineOnly)],
                    ['Devices with findings only at comparison', String(data.comparisonOnly)]
                ] }
            },
            { text: 'Unresolved priorities', bold: true, margin: [0, 12, 0, 4] }
        ];
        if (data.priorities.length) {
            content.push({ ul: data.priorities.map(item => `${item.action} · ${item.findings} findings · ${item.known} known exploited`) });
        } else {
            content.push('No matching priority findings.');
        }
        await downloadPdfDocument(pdfMake.createPdf({ pageSize: 'A4', content }), `vulnerability-review-${dates.comparison}.pdf`);
    } catch (error) {
        setDashboardStatus('Failed to export the period review: ' + error.message, 'error');
    } finally {
        unlock();
        button.disabled = !reviewComparisonResult;
    }
}

function attachPeriodComparisonEvents() {
    const form = document.getElementById('reviewComparisonForm');
    if (!form) return;
    const baselineInput = document.getElementById('reviewComparisonBaseline');
    const comparisonInput = document.getElementById('reviewComparisonDate');
    const latest = filterState.endDate || getReportingAnchorDate();
    baselineInput.value = reviewComparisonSelection?.baseline || addDaysYmd(latest, -7);
    comparisonInput.value = reviewComparisonSelection?.comparison || latest;
    if (reviewComparisonSelection) {
        document.getElementById('reviewComparisonPanel').open = true;
        window.addEventListener('dashboard-ready', renderPeriodComparison, { once: true });
    }
    form.addEventListener('submit', event => { event.preventDefault(); renderPeriodComparison(); });
    form.addEventListener('input', () => {
        clearPeriodComparison();
        reviewComparisonSelection = null;
        syncUrlViewState();
    });
    document.getElementById('reviewComparisonPdf').addEventListener('click', exportReviewComparisonPdf);
}
