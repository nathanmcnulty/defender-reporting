// =============================================================================
// ACTIVE VULNERABILITIES CHART
// =============================================================================

/**
 * Render the main vulnerability chart with custom styling
 */
function renderChart() {
    const canvas = document.getElementById('vulnerabilityChart');
    if (!canvas) return;
    
    const { startDate, endDate } = filterState;
    if (!prepareReportChart(canvas, chartInstance)) {
        chartInstance = null;
        return;
    }
    const context = canvas.getContext('2d');


    // Check chart data cache — reuse sweep-line result when filter state is unchanged
    const cacheKey = filterState.key + '|' + mostRecentLastSeenDate;
    let sortedDates, severityCounts, totalCounts, deviceCounts;

    if (chartDataCacheKey === cacheKey && chartDataCache) {
        sortedDates = chartDataCache.sortedDates;
        severityCounts = chartDataCache.severityCounts;
        totalCounts = chartDataCache.totalCounts;
        deviceCounts = chartDataCache.deviceCounts;
    } else {
        chartDataCache = buildActiveChartSeries(filteredData, startDate, endDate);
        chartDataCacheKey = cacheKey;
        sortedDates = chartDataCache.sortedDates;
        severityCounts = chartDataCache.severityCounts;
        totalCounts = chartDataCache.totalCounts;
        deviceCounts = chartDataCache.deviceCounts;
    }

    describeReportChart(canvas, `Active findings started at ${totalCounts[0]} and ended at ${totalCounts.at(-1)} across ${deviceCounts.at(-1)} devices on the final day.`);
    const cutoffIndex = sortedDates.findIndex(date => date > mostRecentLastSeenDate);
    const dataArrays = [severityCounts.Critical, severityCounts.High, severityCounts.Medium, severityCounts.Low, totalCounts, deviceCounts];
    const tooltipFooter = tooltipItems => {
        const dateIndex = tooltipItems[0]?.dataIndex;
        return cutoffIndex !== -1 && dateIndex >= cutoffIndex
            ? '\n⚠ Projected data (no recent scans)'
            : '';
    };

    if (chartInstance && chartInstance.data.datasets.length === dataArrays.length) {
        chartInstance.data.labels = sortedDates;
        chartInstance.options.plugins.tooltip.callbacks.footer = tooltipFooter;
        dataArrays.forEach((arr, idx) => {
            chartInstance.data.datasets[idx].data = arr;
            chartInstance.data.datasets[idx].segment = createSegmentStyle(cutoffIndex);
        });
        chartInstance.update('none');
    } else {
        if (chartInstance) chartInstance.destroy();
        try {
            chartInstance = new Chart(context, {
            type: 'line',
            data: {
                labels: sortedDates,
                datasets: [
                    {
                        label: 'Critical',
                        data: severityCounts.Critical,
                        borderColor: '#d13438',
                        backgroundColor: 'rgba(209, 52, 56, 0.3)',
                        tension: 0.3,
                        yAxisID: 'y',
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex)
                    },
                    {
                        label: 'High',
                        data: severityCounts.High,
                        borderColor: '#ff6b35',
                        backgroundColor: 'rgba(255, 107, 53, 0.3)',
                        tension: 0.3,
                        yAxisID: 'y',
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex)
                    },
                    {
                        label: 'Medium',
                        data: severityCounts.Medium,
                        borderColor: '#ffa500',
                        backgroundColor: 'rgba(255, 165, 0, 0.3)',
                        tension: 0.3,
                        yAxisID: 'y',
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex)
                    },
                    {
                        label: 'Low',
                        data: severityCounts.Low,
                        borderColor: '#4caf50',
                        backgroundColor: 'rgba(76, 175, 80, 0.3)',
                        tension: 0.3,
                        yAxisID: 'y',
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex)
                    },
                    {
                        label: 'Total',
                        data: totalCounts,
                        borderColor: '#9c27b0',
                        backgroundColor: 'rgba(156, 39, 176, 0.3)',
                        tension: 0.3,
                        yAxisID: 'y',
                        borderWidth: 3,
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex),
                        hidden: true
                    },
                    {
                        label: 'Devices',
                        data: deviceCounts,
                        borderColor: '#000000',
                        backgroundColor: 'rgba(0, 0, 0, 0.2)',
                        tension: 0.3,
                        yAxisID: 'y1',
                        borderWidth: 2,
                        fill: true,
                        pointRadius: 0,
                        pointHoverRadius: 6,
                        segment: createSegmentStyle(cutoffIndex)
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: 'index',
                    intersect: false
                },
                plugins: {
                    title: {
                        display: true,
                        text: 'Open Vulnerabilities Over Time',
                        font: { size: 16 }
                    },
                    legend: {
                        position: 'top'
                    },
                    tooltip: {
                        mode: 'index',
                        intersect: false,
                        callbacks: {
                            footer: tooltipFooter
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        stacked: false,
                        title: {
                            display: true,
                            text: 'Vulnerabilities'
                        },
                        position: 'left'
                    },
                    y1: {
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: 'Devices'
                        },
                        position: 'right',
                        grid: {
                            drawOnChartArea: false
                        }
                    }
                }
            }
        });
        } catch (error) {
            console.error('Error creating vulnerability chart:', error);
        }
    }
}

// =============================================================================
// ACTIVE VULNERABILITIES TABLE
// =============================================================================

function getRemediationTableData() {
    const cache = getAggregateCache();
    if (cache.remediationTableData) return cache.remediationTableData;

    const remediationMap = {};
    const activeRows = getActiveRowsForCurrentSelection();
    const remediationDescriptors = new Array(activeRows.length);
    const versionBucketsByBaseKey = new Map();

    const formatCache = new Map();
    const formatPart = (text) => {
        if (!text) return 'Unknown';
        let result = formatCache.get(text);
        if (result === undefined) {
            result = text.split('_').map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase()).join(' ');
            formatCache.set(text, result);
        }
        return result;
    };

    for (let i = 0, len = activeRows.length; i < len; i++) {
        const v = activeRows[i];
        const remediation = buildRemediationDescriptor(v);
        const vendor = formatPart(v.SoftwareVendor);
        const software = formatPart(v.SoftwareName);
        const baseKey = `${vendor}|${software}|${remediation.key}`;
        const canSplitByOsVersion = shouldSplitRemediationByOsVersion(software, v.OSPlatform);
        remediationDescriptors[i] = remediation;
        if (!canSplitByOsVersion) continue;
        const versionBucket = normalizeOsVersionGroupingLabel(v.OSPlatform, getReportOsVersion(v));
        if (!versionBucket) {
            continue;
        }

        let versionBuckets = versionBucketsByBaseKey.get(baseKey);
        if (!versionBuckets) {
            versionBuckets = new Set();
            versionBucketsByBaseKey.set(baseKey, versionBuckets);
        }

        versionBuckets.add(versionBucket);
    }

    for (let i = 0, len = activeRows.length; i < len; i++) {
        const v = activeRows[i];
        const remediation = remediationDescriptors[i];
        const compactRemediation = getCompactRemediationTitle(remediation);
        const vendor = formatPart(v.SoftwareVendor);
        const software = formatPart(v.SoftwareName);
        const baseKey = `${vendor}|${software}|${remediation.key}`;
        const splitByVersion = (versionBucketsByBaseKey.get(baseKey)?.size || 0) > 1;
        const softwareLabel = splitByVersion ? getVersionAwareSoftwareLabel(software, v.OSPlatform, getReportOsVersion(v), true) : software;
        const key = softwareLabel !== software ? `${baseKey}|${softwareLabel}` : baseKey;

        if (!remediationMap[key]) {
            remediationMap[key] = {
                vendor: vendor,
                software: softwareLabel,
                remediationDescriptor: remediation,
                descriptorObservationMap: new Map(),
                remediation: compactRemediation,
                modalTitle: remediation.title,
                updateEntryMap: new Map(),
                devices: new Set(),
                vulnerabilities: new Set(),
                exploits: new Set(),
                kits: new Set(),
                details: [],
                _modalCache: null
            };
        }

        const entry = remediationMap[key];
        observeRemediationDescriptor(entry, remediation);
        addRemediationUpdateEntry(entry.updateEntryMap, remediation);
        entry.devices.add(v.DeviceId || v.DeviceName);
        entry.vulnerabilities.add(v.CveId);

        if (v.ExploitabilityLevel === 'ExploitIsVerified' || v.ExploitabilityLevel === 'ExploitIsPublic' || v.ExploitabilityLevel === 'ExploitIsInKit') {
            entry.exploits.add(v.CveId);
        }

        if (v.ExploitabilityLevel === 'ExploitIsInKit') {
            entry.kits.add(v.CveId);
        }

        entry.details.push(v);
    }

    const mergedRemediationMap = mergeRemediationObjectBuckets(remediationMap, mergeActiveRemediationBuckets);

    cache.remediationTableData = Object.values(mergedRemediationMap)
        .map(data => {
            data.remediationDescriptor = getDominantRemediationDescriptor(data) || data.remediationDescriptor;
            data.updateEntries = finalizeRemediationUpdateEntries(data.updateEntryMap);
            data.updateUrl = getSingleRemediationUpdateUrlFromEntries(data.updateEntries) || data.remediationDescriptor.updateUrl;
            data.remediation = getActiveRemediationTableTitle(data.remediationDescriptor);
            const modalBaseTitle = data.software && data.software !== 'Unknown'
                ? `${data.software}: ${data.remediation}`
                : getScopedRemediationDisplayTitle(data.remediationDescriptor);
            data.modalTitle = getRemediationTitleWithReferenceSuffix(modalBaseTitle, data.updateEntries);
            data.remediationHtml = buildRemediationTitleCellHtml(data.remediation);
            const updateDisplay = buildSeparatedRemediationUpdateDisplay(data.remediation, data.remediationDescriptor, data.updateEntries);
            data.updateValue = updateDisplay.value;
            data.updateHtml = updateDisplay.html;
            delete data.descriptorObservationMap;
            delete data.updateEntryMap;
            return data;
        })
        .sort((a, b) => b.vulnerabilities.size - a.vulnerabilities.size);

    return cache.remediationTableData;
}

function getRemediationDetailsData() {
    const cache = getAggregateCache();
    if (cache.remediationDetailsData) return cache.remediationDetailsData;

    const remediationByDate = {};
    const remediationRows = getInferredResolutionRows();

    remediationRows.forEach(v => {
        const lastSeenDate = v._remediationDate;
        const remediation = buildRemediationDescriptor(v);
        const key = `${lastSeenDate}|${remediation.key}`;

        if (!remediationByDate[key]) {
            remediationByDate[key] = {
                date: lastSeenDate,
                remediationDescriptor: remediation,
                descriptorObservationMap: new Map(),
                remediation: remediation.title,
                updateEntryMap: new Map(),
                devices: new Set(),
                vulnerabilities: new Set(),
                details: [],
                _modalCache: null
            };
        }

        observeRemediationDescriptor(remediationByDate[key], remediation);
        addRemediationUpdateEntry(remediationByDate[key].updateEntryMap, remediation);
        remediationByDate[key].devices.add(getDeviceIdentityKey(v));
        remediationByDate[key].vulnerabilities.add(v.CveId);
        remediationByDate[key].details.push(v);
    });

    const mergedRemediationByDate = mergeRemediationObjectBuckets(remediationByDate, mergeRemediationDetailsBuckets);

    cache.remediationDetailsData = Object.values(mergedRemediationByDate)
        .map(data => {
            data.remediationDescriptor = getDominantRemediationDescriptor(data) || data.remediationDescriptor;
            data.updateEntries = finalizeRemediationUpdateEntries(data.updateEntryMap);
            data.updateUrl = getSingleRemediationUpdateUrlFromEntries(data.updateEntries) || data.remediationDescriptor.updateUrl;
            data.remediation = getScopedRemediationDisplayTitle(data.remediationDescriptor);
            data.remediationHtml = buildRemediationTitleCellHtml(data.remediation);
            const updateDisplay = buildSeparatedRemediationUpdateDisplay(data.remediation, data.remediationDescriptor, data.updateEntries);
            data.updateValue = updateDisplay.value;
            data.updateHtml = updateDisplay.html;
            delete data.descriptorObservationMap;
            delete data.updateEntryMap;
            return data;
        })
        .sort((a, b) => b.date.localeCompare(a.date));

    return cache.remediationDetailsData;
}

function getRemediationChartData() {
    const { startDate, endDate } = filterState;
    if (!startDate || !endDate) {
        return null;
    }

    const cache = getAggregateCache();
    const cacheKey = filterState.key + '|' + mostRecentLastSeenDate;
    if (cache.remediationChartDataKey === cacheKey && cache.remediationChartData) {
        return cache.remediationChartData;
    }

    const sortedDates = generateDateRange(startDate, endDate);
    const severityCounts = createEmptySeveritySeries();
    const totalRemediationCounts = [];
    const deviceCounts = [];
    const remediationIndex = new Map();

    getInferredResolutionRows().forEach(v => {
        const lastSeenDate = v._remediationDate;
        if (!remediationIndex.has(lastSeenDate)) remediationIndex.set(lastSeenDate, []);
        remediationIndex.get(lastSeenDate).push(v);
    });

    sortedDates.forEach(date => {
        if (date > mostRecentLastSeenDate) {
            severityCounts.Critical.push(0);
            severityCounts.High.push(0);
            severityCounts.Medium.push(0);
            severityCounts.Low.push(0);
            totalRemediationCounts.push(0);
            deviceCounts.push(0);
            return;
        }

        const vulnsOnDate = remediationIndex.get(date);
        if (!vulnsOnDate) {
            severityCounts.Critical.push(0);
            severityCounts.High.push(0);
            severityCounts.Medium.push(0);
            severityCounts.Low.push(0);
            totalRemediationCounts.push(0);
            deviceCounts.push(0);
            return;
        }

        const remediationsOnDate = new Set();
        const devicesOnDate = new Set();
        const severityRemediations = createEmptySeverityCounts();

        vulnsOnDate.forEach(v => {
            remediationsOnDate.add(v._index);
            devicesOnDate.add(getDeviceIdentityKey(v));
            if (severityRemediations[v.VulnerabilitySeverityLevel] !== undefined) {
                severityRemediations[v.VulnerabilitySeverityLevel]++;
            }
        });

        severityCounts.Critical.push(severityRemediations.Critical);
        severityCounts.High.push(severityRemediations.High);
        severityCounts.Medium.push(severityRemediations.Medium);
        severityCounts.Low.push(severityRemediations.Low);
        totalRemediationCounts.push(remediationsOnDate.size);
        deviceCounts.push(devicesOnDate.size);
    });

    cache.remediationChartDataKey = cacheKey;
    cache.remediationChartData = {
        sortedDates,
        severityCounts,
        totalRemediationCounts,
        deviceCounts
    };

    return cache.remediationChartData;
}

function countImpactGroupIdentities(activeRows, variants, variantIds, groupCount, identityKey, pairs) {
    const identities = new Map();
    const stride = activeRows.length + 1;
    for (let index = 0; index < activeRows.length; index++) {
        const key = identityKey(activeRows[index]);
        let id = identities.get(key);
        if (id === undefined) {
            id = identities.size;
            identities.set(key, id);
        }
        pairs[index] = variants[variantIds[index]].bucket.group.id * stride + id;
    }
    // Numeric pairs preserve exact distinct counts without keeping two Sets
    // per bucket or duplicating their contents when advisory families merge.
    pairs.sort();
    const counts = new Uint32Array(groupCount);
    let previous = -1;
    for (const pair of pairs) {
        if (pair !== previous) {
            counts[Math.floor(pair / stride)]++;
            previous = pair;
        }
    }
    return counts;
}

function getImpactAnalysisData() {
    const cache = getAggregateCache();
    if (cache.impactData) return cache.impactData;

    const activeRows = getActiveRowsForCurrentSelection();
    const descriptorContexts = new Map();
    const versionsByBaseKey = new Map();
    const variants = [];
    const variantIds = new Uint32Array(activeRows.length);

    for (let index = 0; index < activeRows.length; index++) {
        const row = activeRows[index];
        const descriptor = buildRemediationDescriptor(row);
        let context = descriptorContexts.get(descriptor);
        if (!context) {
            const software = formatSoftwarePart(row.SoftwareName);
            context = {
                software,
                split: shouldSplitRemediationByOsVersion(software, row.OSPlatform),
                baseName: getScopedRemediationDisplayTitle(descriptor),
                versions: new Map()
            };
            descriptorContexts.set(descriptor, context);
        }
        const version = context.split ? getReportOsVersion(row) : null;
        let variant = context.versions.get(version);
        if (!variant) {
            variant = {
                id: variants.length, count: 0, descriptor, context,
                platform: row.OSPlatform, version
            };
            context.versions.set(version, variant);
            variants.push(variant);
            if (context.split) {
                const label = normalizeOsVersionGroupingLabel(row.OSPlatform, version);
                if (label) {
                    let labels = versionsByBaseKey.get(descriptor.key);
                    if (!labels) {
                        labels = new Set();
                        versionsByBaseKey.set(descriptor.key, labels);
                    }
                    labels.add(label);
                }
            }
        }
        variant.count++;
        variantIds[index] = variant.id;
    }

    const buckets = new Map();
    for (const variant of variants) {
        const { descriptor, context, platform, version, count } = variant;
        const split = (versionsByBaseKey.get(descriptor.key)?.size || 0) > 1;
        const name = getVersionAwareImpactDisplayName(descriptor, context.software, platform, version, split);
        const rawKey = name === context.baseName ? descriptor.key : `${descriptor.key}|${name}`;
        let bucket = buckets.get(rawKey);
        if (!bucket) {
            bucket = { name, remediationDescriptor: descriptor, variants: [] };
            buckets.set(rawKey, bucket);
        }
        observeRemediationDescriptor(bucket, descriptor, count);
        bucket.variants.push(variant);
        variant.bucket = bucket;
    }

    const groups = new Map();
    for (const [key, bucket] of buckets) {
        const mergedKey = getRemediationAdvisoryFamilyMergeKey(bucket, key);
        let group = groups.get(mergedKey);
        if (!group) {
            group = { id: groups.size, key: mergedKey, buckets: [] };
            groups.set(mergedKey, group);
        }
        group.buckets.push(bucket);
        bucket.group = group;
    }

    if (groups.size * (activeRows.length + 1) > Number.MAX_SAFE_INTEGER) {
        throw new RangeError('Impact Analysis has too many active findings to rank in this browser.');
    }
    // Reuse the numeric pair buffer for the second count.
    const pairs = new Float64Array(activeRows.length);
    const deviceCounts = countImpactGroupIdentities(activeRows, variants, variantIds, groups.size, getDeviceIdentityKey, pairs);
    const cveCounts = countImpactGroupIdentities(activeRows, variants, variantIds, groups.size, row => row.CveId, pairs);
    const score = group => deviceCounts[group.id] * cveCounts[group.id];
    const winners = Array.from(groups.values()).sort((a, b) => score(b) - score(a)).slice(0, 25);

    const top25 = winners.map(group => {
        const first = group.buckets[0];
        const descriptor = {
            remediationDescriptor: first.remediationDescriptor,
            descriptorObservationMap: new Map()
        };
        const updateEntryMap = new Map();
        for (const bucket of group.buckets) {
            mergeDescriptorObservationMaps(descriptor.descriptorObservationMap, bucket.descriptorObservationMap);
            if (shouldPreferRemediationDescriptor(bucket.remediationDescriptor, descriptor.remediationDescriptor)) {
                descriptor.remediationDescriptor = bucket.remediationDescriptor;
            }
            const bucketUpdates = new Map();
            for (const variant of bucket.variants) addRemediationUpdateEntry(bucketUpdates, variant.descriptor);
            mergeRemediationUpdateEntryMaps(updateEntryMap, bucketUpdates);
        }
        const dominant = getDominantRemediationDescriptor(descriptor) || descriptor.remediationDescriptor;
        const name = first.name || getScopedRemediationDisplayTitle(dominant);
        const updates = finalizeRemediationUpdateEntries(updateEntryMap);
        const updateDisplay = buildSeparatedRemediationUpdateDisplay(name, dominant, updates);
        const result = {
            key: group.key,
            name,
            nameHtml: buildRemediationTitleCellHtml(name),
            updateEntries: updates,
            updateValue: updateDisplay.value,
            updateHtml: updateDisplay.html,
            impact: score(group),
            deviceCount: deviceCounts[group.id],
            cveCount: cveCounts[group.id],
            vulnerabilities: []
        };
        group.winner = result;
        return result;
    });

    const top25VulnIds = new Set();
    for (let index = 0; index < activeRows.length; index++) {
        const item = variants[variantIds[index]].bucket.group.winner;
        if (item) {
            const row = activeRows[index];
            item.vulnerabilities.push(row);
            top25VulnIds.add(row._index);
        }
    }
    cache.impactData = { top25, top25VulnIds };
    return cache.impactData;
}

function getImpactAnalysisTableData() {
    const cache = getAggregateCache();
    if (cache.impactAnalysisTableData) return cache.impactAnalysisTableData;

    const { top25 } = getImpactAnalysisData();
    cache.impactAnalysisTableData = top25.map((item, index) => {
        return {
            rank: index + 1,
            name: item.name,
            nameHtml: item.nameHtml || escapeHtml(item.name),
            updateValue: item.updateValue || '',
            updateHtml: item.updateHtml || '-',
            devices: item.deviceCount,
            cveIds: item.cveCount,
            impact: item.impact,
            findings: item.vulnerabilities.length,
            details: item
        };
    });

    return cache.impactAnalysisTableData;
}

function getImpactChartData() {
    const { startDate, endDate } = filterState;
    if (!startDate || !endDate) {
        return null;
    }

    const cache = getAggregateCache();
    const cacheKey = filterState.key + '|' + mostRecentLastSeenDate;
    if (cache.impactChartDataKey === cacheKey && cache.impactChartData) {
        return cache.impactChartData;
    }

    const { top25VulnIds } = getImpactAnalysisData();
    const sortedDates = generateDateRange(startDate, endDate);
    const series = buildImpactChartSeries(filteredData, top25VulnIds, sortedDates);

    cache.impactChartDataKey = cacheKey;
    cache.impactChartData = {
        sortedDates,
        ...series
    };

    return cache.impactChartData;
}

function updateTableSortState(tableId, activeColumnIndex, ascending) {
    const headers = document.querySelectorAll(`#${tableId} thead th`);
    headers.forEach((header, index) => {
        header.setAttribute(
            'aria-sort',
            index === activeColumnIndex ? (ascending ? 'ascending' : 'descending') : 'none'
        );
    });
}

/**
 * Render the remediation table
 */
let remediationTablePager = null;

function getRemediationTablePager() {
    if (!remediationTablePager) {
        remediationTablePager = new PaginatedRenderer({
            containerId: 'remediationTableBody',
            scrollInfoId: 'remediationScrollInfo',
            pageSize: TABLE_PAGE_SIZE,
            emptyStateHtml: '<tr><td colspan="8">No matching results.</td></tr>',
            allItemsLabel: 'rows',
            appendRange: appendRemediationRows
        });
    }

    return remediationTablePager;
}

function renderTable() {
    remediationAllData = getRemediationTableData().slice();
    renderRemediationTablePage();
}

/**
 * Render remediation table (initial load or full refresh)
 */
function renderRemediationTablePage() {
    const pager = getRemediationTablePager();
    const state = pager.render({
        items: remediationAllData,
        expanded: remediationExpanded
    });
    remediationLoadedCount = state.loadedCount;
}

/**
 * Create a remediation table row
 */
function createRemediationRow(rem, index) {
    const row = document.createElement('tr');
    row.dataset.rowIndex = String(index);
    row.innerHTML = `
        <td><button type="button" class="detail-button" aria-haspopup="dialog" aria-label="Details for ${escapeHtml(rem.vendor || "Details")} · ${escapeHtml(rem.software)} · ${escapeHtml(rem.remediation)}">${escapeHtml(rem.vendor || "Details")}</button></td>
        <td>${escapeHtml(rem.software)}</td>
        <td>${rem.remediationHtml}</td>
        <td class="update-details-column">${rem.updateHtml}</td>
        <td>${rem.devices.size}</td>
        <td>${rem.vulnerabilities.size}</td>
        <td>${rem.exploits.size}</td>
        <td>${rem.kits.size}</td>
    `;
    return row;
}

function appendRemediationRows(tbody, rows, startIdx, endIdx) {
    const fragment = document.createDocumentFragment();
    for (let i = startIdx; i < endIdx; i++) {
        fragment.appendChild(createRemediationRow(rows[i], i));
    }
    tbody.appendChild(fragment);
}

/**
 * Load more remediation rows on scroll
 */
function loadMoreRemediationRows() {
    const state = getRemediationTablePager().loadMore();
    remediationLoadedCount = state.loadedCount;
}

/**
 * Update remediation scroll info
 */
function updateRemediationScrollInfo() {
    getRemediationTablePager().updateScrollInfo();
}

/**
 * Expand/collapse all remediation rows
 */
function expandAllRemediationRows() {
    remediationExpanded = !remediationExpanded;
    renderRemediationTablePage();
}

/**
 * Sort the remediation table by column
 * @param {number} columnIndex - The column index to sort by
 */
function sortTable(columnIndex) {
    sortDirection[columnIndex] = !sortDirection[columnIndex];
    const ascending = sortDirection[columnIndex];

    remediationAllData.sort((a, b) => {
        let aValue, bValue;
        switch(columnIndex) {
            case 0: aValue = a.vendor; bValue = b.vendor; break;
            case 1: aValue = a.software; bValue = b.software; break;
            case 2: aValue = a.remediation; bValue = b.remediation; break;
            case 3: aValue = a.updateValue || ''; bValue = b.updateValue || ''; break;
            case 4: aValue = a.devices.size; bValue = b.devices.size; break;
            case 5: aValue = a.vulnerabilities.size; bValue = b.vulnerabilities.size; break;
            case 6: aValue = a.exploits.size; bValue = b.exploits.size; break;
            case 7: aValue = a.kits.size; bValue = b.kits.size; break;
        }

        if (aValue < bValue) return ascending ? -1 : 1;
        if (aValue > bValue) return ascending ? 1 : -1;
        return 0;
    });

    // Reset scroll and re-render
    remediationLoadedCount = 0;
    renderRemediationTablePage();
    updateTableSortState('remediationTable', columnIndex, ascending);
}
