// =============================================================================
// PDF EXPORT
// =============================================================================

// Track whether PDF libraries have been loaded
let pdfLibrariesLoaded = false;

const PDF_MAX_REPORT_ITEMS = 4000;
const PDF_MAX_REPORT_TEXT = 250000;
const PDF_SCOPE_LIMIT_MESSAGE = 'This report is too large to export. Narrow the date range, device groups, or devices and try again.';

function getPdfReportRows(report) {
    switch (report) {
        case 'active-vulnerabilities': return remediationAllData;
        case 'remediation-activity': return remediationDetailsAllData;
        case 'impact-analysis': return impactAnalysisAllData;
        case 'devices-by-remediation': return devicesByRemediationAllData;
        case 'remediations-by-device': return remediationsByDeviceAllData;
        default: throw new Error('The selected report is unavailable for PDF export.');
    }
}

function getPdfReportItemCount(report, rows) {
    let count = rows.length;
    if (report === 'devices-by-remediation') {
        for (const row of rows) {
            count += row.devices.size + row.cveDetails.size;
            if (count > PDF_MAX_REPORT_ITEMS) break;
        }
    } else if (report === 'remediations-by-device') {
        for (const row of rows) {
            count += row.remediationCount;
            if (count > PDF_MAX_REPORT_ITEMS) break;
        }
    }
    return count;
}

function getPdfUpdateReferences(entries, fallback = '') {
    return (entries || []).map(entry => entry?.referenceText).filter(Boolean).join(', ') || fallback || '-';
}

function buildPdfReportData(report, reportSection) {
    const items = getPdfReportRows(report);
    if (getPdfReportItemCount(report, items) > PDF_MAX_REPORT_ITEMS) throw new RangeError(PDF_SCOPE_LIMIT_MESSAGE);
    let textLength = 0;
    const addText = value => {
        const text = String(value ?? '').trim();
        textLength += text.length;
        if (textLength > PDF_MAX_REPORT_TEXT) throw new RangeError(PDF_SCOPE_LIMIT_MESSAGE);
        return text;
    };
    const textRow = values => values.map(addText);

    if (report === 'devices-by-remediation') {
        return {
            headers: ['Name', 'IP Address', 'Device Group', 'Tags'],
            widths: [180, 85, 160, '*'],
            cards: items.map(item => {
                const metadata = [];
                if (item.osPlatform && item.osPlatform !== 'Unknown') metadata.push(`Platform: ${item.osPlatform}`);
                let published = '';
                const cves = [];
                for (const details of item.cveDetails.values()) {
                    if (details.publishedDate) {
                        const date = formatDateYMD(details.publishedDate);
                        if (date !== '-' && date > published) published = date;
                    }
                    if (details.cveId) cves.push(details);
                }
                if (published) metadata.push(`Published: ${published}`);
                for (const entry of item.updateEntries || []) {
                    if (entry?.referenceText) metadata.push(`Patch: ${entry.referenceText}`);
                }
                const severityOrder = { Critical: 1, High: 2, Medium: 3, Low: 4 };
                cves.sort((a, b) => (severityOrder[a.severityLevel] || 5) - (severityOrder[b.severityLevel] || 5) || a.cveId.localeCompare(b.cveId));
                const devices = Array.from(item.devices.values()).sort((a, b) => a.DeviceName.localeCompare(b.DeviceName));
                return {
                    title: addText(item.title),
                    metadata: textRow(metadata),
                    counts: textRow([`Devices: ${item.deviceCount}`, `CVEs: ${item.cveCount}`]),
                    cves: textRow(cves.map(entry => formatCveDisplayId(entry.cveId))),
                    rows: devices.map(device => textRow(getDevicesByRemediationDeviceCells(device)))
                };
            })
        };
    }

    if (report === 'remediations-by-device') {
        return {
            headers: ['Remediation', 'Update Details', 'Severities', 'CVEs', 'Published'],
            widths: ['*', 140, 200, 50, 80],
            cards: items.map((summary, index) => {
                const item = getDeviceRemediationDisplay(summary);
                return {
                    title: addText(`${index + 1}. ${item.deviceName}`),
                    metadata: textRow([`IP: ${item.ipAddress}`, `Group: ${item.rbacGroupName}`, `Tags: ${item.machineTags.join(', ') || '(No Tags)'}`]),
                    counts: textRow([`Remediations: ${item.remediationCount}`, `CVEs: ${item.cveCount}`]),
                    cves: [],
                    rows: getSortedDeviceRemediations(item.remediations).map(rem => {
                        const fallback = rem.patchReference || (rem.updateName !== 'Unknown' ? rem.updateName : '');
                        const severities = ['Critical', 'High', 'Medium', 'Low']
                            .filter(severity => rem.severities[severity] > 0)
                            .map(severity => `${severity}: ${rem.severities[severity]}`).join(', ');
                        return textRow([rem.title, getPdfUpdateReferences(rem.updateEntries, fallback), severities, rem.cveCount, rem.mostRecentDate]);
                    })
                };
            })
        };
    }

    const headers = Array.from(reportSection.querySelector('table')?.querySelectorAll('thead th') || [], element => element.textContent.trim());
    const rows = items.map(item => {
        const update = item.updateValue ? getPdfUpdateReferences(item.updateEntries, item.updateValue) : '-';
        switch (report) {
            case 'active-vulnerabilities':
                return textRow([item.vendor || 'Details', item.software, item.remediation, update, item.devices.size,
                    item.vulnerabilities.size, item.exploits.size, item.kits.size]);
            case 'remediation-activity':
                return textRow([item.date, item.remediation, update, item.devices.size, item.vulnerabilities.size, item.details.length]);
            case 'impact-analysis':
                return textRow([item.rank, item.name, update, item.devices, item.cveIds, item.impact, item.findings]);
        }
    });
    if (rows.length && rows[0].length !== headers.length) throw new Error('The report has an inconsistent number of columns.');
    return { headers, rows };
}

function capturePdfReportSnapshot(selectedReport) {
    const section = document.getElementById(selectedReport + '-section');
    if (!section) throw new Error('The selected report is unavailable.');
    const stats = document.querySelector('.container').querySelector('.stats-summary');
    const canvas = filterState.startDate && filterState.endDate ? section.querySelector('.chart-container canvas') : null;
    const chart = canvas && typeof Chart !== 'undefined' && Chart.getChart?.(canvas);
    if (chart) {
        // Finish the selected chart at its current data, even on the first frame.
        chart.stop();
        chart.update('none');
    }
    return {
        data: buildPdfReportData(selectedReport, section),
        stats: stats.cloneNode(true),
        scope: document.getElementById('scopeSummary')?.textContent,
        chartImage: chart ? canvas.toDataURL('image/png') : null
    };
}

function appendPdfStats(headerDiv, snapshot) {
    const statsClone = snapshot.stats;
    if (snapshot.scope) {
        const scope = document.createElement('p');
        scope.textContent = snapshot.scope;
        headerDiv.appendChild(scope);
    }
    headerDiv.appendChild(statsClone);
}

async function capturePdfHeaderImage(headerDiv) {
    document.body.appendChild(headerDiv);
    try {
        const head = headerDiv.ownerDocument?.head || document.head;
        const canvas = await html2canvas(headerDiv, {
            scale: 2.5,
            backgroundColor: '#ffffff',
            // html2canvas clones the document, even for a small target. Keep the
            // header's layout/style context without cloning visited report DOM.
            ignoreElements: element => !element.contains(headerDiv)
                && !headerDiv.contains(element) && !head?.contains(element)
        });
        try {
            return canvas.toDataURL('image/png');
        } finally {
            // The encoded image stands on its own. Release the temporary bitmap
            // before the next export or report render uses the same renderer.
            canvas.width = 0;
            canvas.height = 0;
        }
    } finally {
        document.body.removeChild(headerDiv);
    }
}

function hasPdfLibrariesAvailable() {
    return typeof pdfMake !== 'undefined'
        && typeof pdfMake.createPdf === 'function'
        && typeof html2canvas === 'function';
}

function resetPdfLibraryLoadState() {
    pdfLibrariesLoaded = false;
    if ((dashboardConfig.pdfExportBundleMode || 'embedded') === 'external') {
        unloadExternalScript(dashboardConfig.pdfExportBundleUrl);
    }
}

/**
 * Load PDF libraries on demand.
 * The embedded bundle contains html2canvas + pdfmake + vfs_fonts.
 */
function loadPdfLibraries() {
    if (pdfLibrariesLoaded) {
        return Promise.resolve();
    }

    if (pdfLibrariesLoadPromise) {
        return pdfLibrariesLoadPromise;
    }

    pdfLibrariesLoadPromise = new Promise((resolve, reject) => {
        try {
            const pdfBundleMode = dashboardConfig.pdfExportBundleMode || 'embedded';
            if (pdfBundleMode === 'external') {
                loadExternalScript(dashboardConfig.pdfExportBundleUrl)
                    .then(() => {
                        if (!hasPdfLibrariesAvailable()) {
                            resetPdfLibraryLoadState();
                            throw new Error('PDF export bundle did not initialize correctly.');
                        }
                        pdfLibrariesLoaded = true;
                        logDebug('PDF libraries loaded successfully');
                        resolve();
                    })
                    .catch(error => {
                        resetPdfLibraryLoadState();
                        reject(error);
                    });
                return;
            }

            if (typeof window.__inflateEmbeddedScript !== 'function') {
                throw new Error('Embedded script inflater is unavailable');
            }

            window.__inflateEmbeddedScript('pdfExportBundleLib');

            // Wait for pdfMake to be available (it may take a moment to initialize)
            let attempts = 0;
            const checkPdfMake = setInterval(() => {
                attempts++;
                if (hasPdfLibrariesAvailable()) {
                    clearInterval(checkPdfMake);
                    pdfLibrariesLoaded = true;
                    logDebug('PDF libraries loaded successfully');
                    resolve();
                } else if (attempts > 50) { // 5 seconds timeout
                    clearInterval(checkPdfMake);
                    reject(new Error('PDF export bundle failed to initialize after 5 seconds'));
                }
            }, 100);
        } catch (error) {
            resetPdfLibraryLoadState();
            console.error('Failed to load PDF libraries:', error);
            reject(error);
        }
    }).catch(error => {
        if (!hasPdfLibrariesAvailable()) {
            resetPdfLibraryLoadState();
        }
        pdfLibrariesLoadPromise = null;
        throw error;
    });

    return pdfLibrariesLoadPromise;
}

/**
 * Export current view to PDF using pdfmake
 */
/**
 * Expand all data for the active report before PDF export
 * @param {string} selectedReport - The report type identifier
 * @returns {boolean} The previous expansion state
 */
function getReportExpansionState(selectedReport) {
    const expansionStates = {
        'active-vulnerabilities': remediationExpanded,
        'remediation-activity': remediationDetailsExpanded,
        'impact-analysis': impactAnalysisExpanded,
        'devices-by-remediation': devicesByRemediationExpanded,
        'remediations-by-device': remediationsByDeviceExpanded
    };
    return {
        wasExpanded: Boolean(expansionStates[selectedReport]),
        forceFullDevicesByRemediationRows
    };
}

function expandReportForPdf(selectedReport) {
    const previousState = getReportExpansionState(selectedReport);
    
    switch (selectedReport) {
        case 'active-vulnerabilities':
            if (!remediationExpanded) {
                remediationExpanded = true;
                renderRemediationTablePage();
            }
            break;
        case 'remediation-activity':
            if (!remediationDetailsExpanded) {
                remediationDetailsExpanded = true;
                renderRemediationDetailsTablePage();
            }
            break;
        case 'impact-analysis':
            if (!impactAnalysisExpanded) {
                impactAnalysisExpanded = true;
                renderImpactAnalysisTablePage();
            }
            break;
        case 'devices-by-remediation':
            forceFullDevicesByRemediationRows = true;
            if (!devicesByRemediationExpanded) {
                devicesByRemediationExpanded = true;
            }
            renderDevicesByRemediationTablePage();
            break;
        case 'remediations-by-device':
            if (!remediationsByDeviceExpanded) {
                remediationsByDeviceExpanded = true;
                renderRemediationsByDeviceTablePage();
            }
            break;
    }
    
    return previousState;
}

/**
 * Restore report to previous expansion state
 * @param {string} selectedReport - The report type identifier
 * @param {boolean} wasExpanded - The previous expansion state
 */
function restoreReportState(selectedReport, previousState) {
    const state = typeof previousState === 'object' && previousState !== null
        ? previousState
        : {
            wasExpanded: Boolean(previousState),
            forceFullDevicesByRemediationRows
        };
    
    switch (selectedReport) {
        case 'active-vulnerabilities':
            if (state.wasExpanded) return;
            remediationExpanded = false;
            renderRemediationTablePage();
            break;
        case 'remediation-activity':
            if (state.wasExpanded) return;
            remediationDetailsExpanded = false;
            renderRemediationDetailsTablePage();
            break;
        case 'impact-analysis':
            if (state.wasExpanded) return;
            impactAnalysisExpanded = false;
            renderImpactAnalysisTablePage();
            break;
        case 'devices-by-remediation':
            forceFullDevicesByRemediationRows = state.forceFullDevicesByRemediationRows;
            devicesByRemediationExpanded = state.wasExpanded;
            renderDevicesByRemediationTablePage();
            break;
        case 'remediations-by-device':
            if (state.wasExpanded) return;
            remediationsByDeviceExpanded = false;
            renderRemediationsByDeviceTablePage();
            break;
    }
}

/**
 * Export card-based report layouts using visual capture
 * @param {string} selectedReport - The report type
 * @param {string} reportName - Display name for the report
 * @returns {Object} PDF document definition
 */
async function exportCardBasedReportToPdf(selectedReport, reportName, snapshot = capturePdfReportSnapshot(selectedReport)) {
    
    // Capture title and stats as image
    const headerDiv = document.createElement('div');
    headerDiv.style.backgroundColor = 'white';
    headerDiv.style.padding = '20px';
    headerDiv.style.fontFamily = 'Arial, sans-serif';
    headerDiv.style.width = '1000px';
    
    const title = document.createElement('h1');
    title.textContent = `🛡️ Vulnerability Dashboard - ${reportName}`;
    title.style.fontSize = '36px';
    title.style.color = '#0078d4';
    title.style.marginBottom = '20px';
    headerDiv.appendChild(title);
    
    appendPdfStats(headerDiv, snapshot);
    
    const headerImg = await capturePdfHeaderImage(headerDiv);
    
    const { cards, headers, widths } = snapshot.data;
    const docContent = [
        {
            image: headerImg,
            width: 780,
            margin: [0, 0, 0, 15]
        }
    ];
    
    // Render each scoped card as structured PDF content
    const isDevicesByRemediation = selectedReport === 'devices-by-remediation';
    
    for (let i = 0; i < cards.length; i++) {
        const card = cards[i];
        
        const { title: headerText, metadata: detailsParts, counts: statsLine, cves: cveList } = card;
        const tableHeaders = headers.map(text => ({ text, fontSize: 9, bold: true, fillColor: '#f0f0f0' }));
        const tableBody = card.rows.map(row => row.map(text => ({ text, fontSize: 9 })));

        // Build PDF content for this card
        const cardContent = [];
        
        // Card header
        cardContent.push({
            text: headerText,
            fontSize: 13,
            bold: true,
            color: '#0078d4',
            margin: [0, i > 0 ? 12 : 0, 0, 4]
        });
        
        if (detailsParts.length > 0) {
            cardContent.push({
                text: detailsParts.join('  |  '),
                fontSize: 9,
                color: '#666666',
                margin: [0, 0, 0, 3]
            });
        }
        
        if (statsLine.length > 0) {
            cardContent.push({
                text: statsLine.join('  |  '),
                fontSize: 9,
                margin: [0, 0, 0, 3]
            });
        }
        
        if (isDevicesByRemediation && cveList.length > 0) {
            cardContent.push({
                text: 'CVEs: ' + cveList.join(', '),
                fontSize: 8,
                color: '#333333',
                margin: [0, 0, 0, 4]
            });
        }

        // Table
        if (tableBody.length > 0 && tableHeaders.length > 0) {
            cardContent.push({
                table: {
                    headerRows: 1,
                    widths,
                    body: [tableHeaders, ...tableBody]
                },
                layout: {
                    hLineWidth: () => 0.5,
                    vLineWidth: () => 0.5,
                    hLineColor: () => '#dddddd',
                    vLineColor: () => '#dddddd',
                    paddingLeft: () => 4,
                    paddingRight: () => 4,
                    paddingTop: () => 3,
                    paddingBottom: () => 3
                },
                margin: [0, 0, 0, 8]
            });
        }
        
        docContent.push(...cardContent);
    }

    if (cards.length === 0) docContent.push({ text: 'No matching results.' });
    
    return {
        pageSize: 'A4',
        pageOrientation: 'landscape',
        pageMargins: [20, 20, 20, 20],
        content: docContent
    };
}

/**
 * Export the scoped rows using the report table layout
 * @param {string} selectedReport - The report type
 * @param {string} reportName - Display name for the report
 * @returns {Object} PDF document definition
 */
async function exportTableBasedReportToPdf(selectedReport, reportName, snapshot = capturePdfReportSnapshot(selectedReport)) {
    
    // Capture title and stats as image
    const headerDiv = document.createElement('div');
    headerDiv.style.backgroundColor = 'white';
    headerDiv.style.padding = '0';
    headerDiv.style.fontFamily = 'Arial, sans-serif';
    headerDiv.style.width = '1000px';
    
    const title = document.createElement('h1');
    title.textContent = `🛡️ Vulnerability Dashboard - ${reportName}`;
    title.style.fontSize = '36px';
    title.style.color = '#0078d4';
    title.style.marginBottom = '20px';
    headerDiv.appendChild(title);
    
    appendPdfStats(headerDiv, snapshot);
    
    const headerImg = await capturePdfHeaderImage(headerDiv);
    
    // Capture chart as image
    const chartImg = snapshot.chartImage;
    
    const { headers, rows } = snapshot.data;
    const tableHeaders = headers.map(text => ({
        text, style: 'tableHeader', fillColor: '#0078d4', color: '#ffffff'
    }));
    const tableBody = rows.map((row, index) => row.map(text => ({
        text, fillColor: index % 2 === 0 ? '#f9f9f9' : '#ffffff'
    })));
    if (tableBody.length === 0 && tableHeaders.length > 0) {
        const columns = tableHeaders.length;
        tableBody.push([{ text: 'No matching results.', colSpan: columns }, ...Array.from({ length: columns - 1 }, () => ({}))]);
    }

    const docDefinition = {
        pageSize: 'A4',
        pageOrientation: 'portrait',
        pageMargins: [25, 25, 25, 25],
        content: [
            {
                image: headerImg,
                width: 540,
                margin: [0, 0, 0, 12]
            }
        ],
        styles: {
            tableHeader: {
                bold: true,
                fontSize: 11,
                color: 'white',
                fillColor: '#0078d4'
            }
        }
    };
    
    if (chartImg) {
        docDefinition.content.push({
            table: {
                body: [[{
                    image: chartImg,
                    width: 540
                }]]
            },
            layout: {
                hLineWidth: () => 1,
                vLineWidth: () => 1,
                hLineColor: () => '#cccccc',
                vLineColor: () => '#cccccc',
                paddingLeft: () => 0,
                paddingRight: () => 0,
                paddingTop: () => 0,
                paddingBottom: () => 0
            },
            margin: [0, 0, 0, 12]
        });
    }
    
    if (tableBody.length > 0) {
        let columnWidths;
        switch (selectedReport) {
            case 'active-vulnerabilities':
                columnWidths = [60, 70, '*', 92, 40, 40, 40, 30];
                break;
            case 'remediation-activity':
                columnWidths = [55, '*', 92, 60, 69, 69];
                break;
            case 'impact-analysis':
                columnWidths = [31, '*', 86, 39, 39, 57, 45];
                break;
            default:
                columnWidths = Array(tableHeaders.length).fill('*');
                break;
        }
        
        docDefinition.content.push({
            table: {
                headerRows: 1,
                widths: columnWidths,
                body: [tableHeaders, ...tableBody]
            },
            layout: {
                fillColor: (rowIndex) => rowIndex === 0 ? '#0078d4' : null,
                hLineWidth: () => 0.5,
                vLineWidth: () => 0.5,
                hLineColor: () => '#dddddd',
                vLineColor: () => '#dddddd',
                paddingLeft: () => 6,
                paddingRight: () => 6,
                paddingTop: () => 5,
                paddingBottom: () => 5
            },
            fontSize: 10,
            margin: [0, 0, 0, 12]
        });
    }
    
    return docDefinition;
}

function shouldSkipPdfPageWarning() {
    return Boolean(window.__skipPdfExportPageWarning || dashboardConfig.skipPdfExportPageWarning);
}

function estimateTableBasedPdfPageCount(selectedReport) {
    let rowCount = 0;

    switch (selectedReport) {
        case 'active-vulnerabilities':
            rowCount = remediationAllData.length;
            break;
        case 'remediation-activity':
            rowCount = remediationDetailsAllData.length;
            break;
        case 'impact-analysis':
            rowCount = impactAnalysisAllData.length;
            break;
        default:
            rowCount = 0;
            break;
    }

    if (rowCount <= 0) {
        return 1;
    }

    const rowsPerPage = selectedReport === 'active-vulnerabilities' ? 26 : 30;
    return 2 + Math.ceil(rowCount / rowsPerPage);
}

function estimateCardBasedPdfPageCount(selectedReport) {
    const estimatedFromData = estimateCardBasedPdfPageCountFromData(selectedReport);
    if (Number.isFinite(estimatedFromData) && estimatedFromData > 0) {
        return estimatedFromData;
    }

    const activeSection = document.querySelector('.report-section.active');
    const cards = activeSection ? Array.from(activeSection.querySelectorAll('.remediation-card')) : [];

    if (cards.length === 0) {
        return 1;
    }

    const rowsPerPage = selectedReport === 'devices-by-remediation' ? 14 : 10;
    let pageCount = 2;

    cards.forEach(card => {
        const rowCount = card.querySelectorAll('.devices-table tbody tr').length;
        const cveBadgeCount = card.querySelectorAll('.cve-severity-badge').length;
        const supplementalRows = cveBadgeCount > 15
            ? 2
            : (cveBadgeCount > 0 ? 1 : 0);
        const estimatedRows = Math.max(1, rowCount + supplementalRows);
        pageCount += Math.max(1, Math.ceil(estimatedRows / rowsPerPage));
    });

    return pageCount;
}

function estimateCardBasedPdfPageCountFromData(selectedReport) {
    const reportRows = selectedReport === 'devices-by-remediation'
        ? devicesByRemediationAllData
        : selectedReport === 'remediations-by-device'
            ? remediationsByDeviceAllData
            : [];

    if (!Array.isArray(reportRows) || reportRows.length === 0) {
        return null;
    }

    const rowsPerPage = selectedReport === 'devices-by-remediation' ? 14 : 10;
    let pageCount = 2;

    reportRows.forEach(row => {
        let rowCount = 0;
        let cveBadgeCount = 0;

        if (selectedReport === 'devices-by-remediation') {
            rowCount = Number(row.deviceCount) || (row.devices instanceof Map ? row.devices.size : 0);
            cveBadgeCount = Number(row.cveCount) || (row.cveDetails instanceof Map ? row.cveDetails.size : 0);
        } else {
            rowCount = Number(row.remediationCount) || (row.remediations instanceof Map ? row.remediations.size : 0);
            cveBadgeCount = Number(row.cveCount) || 0;
        }

        const supplementalRows = cveBadgeCount > 15
            ? 2
            : (cveBadgeCount > 0 ? 1 : 0);
        const estimatedRows = Math.max(1, rowCount + supplementalRows);
        pageCount += Math.max(1, Math.ceil(estimatedRows / rowsPerPage));
    });

    return pageCount;
}

function estimatePdfPageCount(selectedReport) {
    if (selectedReport === 'devices-by-remediation' || selectedReport === 'remediations-by-device') {
        return estimateCardBasedPdfPageCount(selectedReport);
    }

    return estimateTableBasedPdfPageCount(selectedReport);
}

function getPdfPageCount(pdfDoc) {
    return new Promise(resolve => {
        let settled = false;
        const finish = (value) => {
            if (settled) {
                return;
            }

            settled = true;
            resolve(Number.isFinite(value) && value > 0 ? value : null);
        };

        try {
            if (!pdfDoc || typeof pdfDoc._getPages !== 'function') {
                finish(null);
                return;
            }

            const timeoutHandle = window.setTimeout(() => finish(null), PDF_PAGE_COUNT_TIMEOUT_MS);
            pdfDoc._getPages({}, (pages) => {
                window.clearTimeout(timeoutHandle);

                if (Array.isArray(pages)) {
                    finish(pages.length);
                    return;
                }

                if (pages && typeof pages.length === 'number') {
                    finish(pages.length);
                    return;
                }

                if (typeof pages === 'number') {
                    finish(pages);
                    return;
                }

                finish(null);
            });
        } catch (error) {
            logDebug('Unable to calculate PDF page count', error);
            finish(null);
        }
    });
}

async function resolvePdfPageCount(selectedReport, pdfDoc) {
    const exactPageCount = await getPdfPageCount(pdfDoc);
    if (Number.isFinite(exactPageCount) && exactPageCount > 0) {
        return {
            pageCount: exactPageCount,
            exact: true
        };
    }

    return {
        pageCount: estimatePdfPageCount(selectedReport),
        exact: false
    };
}

async function maybeConfirmLargePdfExport(selectedReport, reportName, pdfDoc) {
    if (shouldSkipPdfPageWarning()) {
        return true;
    }

    const { pageCount, exact } = await resolvePdfPageCount(selectedReport, pdfDoc);
    if (!Number.isFinite(pageCount) || pageCount <= PDF_EXPORT_PAGE_WARNING_THRESHOLD) {
        return true;
    }

    const countDescription = exact
        ? `${pageCount} pages`
        : `about ${pageCount} pages`;

    return window.confirm(
        `PDF export warning: ${reportName} is expected to generate ${countDescription}, which exceeds the ${PDF_EXPORT_PAGE_WARNING_THRESHOLD}-page warning threshold.\n\nLarge exports can take longer to build and may use significant memory.\n\nSelect OK to continue or Cancel to stop the export.`
    );
}

function ensurePdfReportDataReady(selectedReport) {
    if (!initializedReports.has(selectedReport) || dirtyReports.has(selectedReport)) {
        renderReport(selectedReport, true);
    }
}

async function downloadPdfDocument(pdfDoc, fileName) {
    let timeoutId;
    try {
        await new Promise((resolve, reject) => {
            timeoutId = setTimeout(() => reject(new Error('PDF download did not complete within 5 minutes.')), 300000);
            const result = pdfDoc.download(fileName, resolve);
            if (result && typeof result.then === 'function') result.then(resolve, reject);
        });
    } finally {
        clearTimeout(timeoutId);
    }
}

async function exportToPDF() {
    const button = document.querySelector('.export-pdf-btn');
    if (!button || button.disabled) return;
    if (document.getElementById('reportSelector')?.value !== activeReportId) {
        setDashboardStatus('Wait for the selected report to finish loading before exporting PDF.', 'info');
        return;
    }
    const originalButtonText = button.textContent;
    let progressDiv;
    let selectedReport;
    let unlockDashboard;

    const updateProgress = (percent, text) => {
        const fill = progressDiv.querySelector('.pdf-progress-fill');
        const label = progressDiv.querySelector('.pdf-progress-text');
        if (fill) fill.style.width = Math.max(0, Math.min(100, percent)) + '%';
        if (label) label.textContent = text + ' ' + Math.round(percent) + '%';
    };

    try {
        button.disabled = true;
        // A just-applied filter may still be waiting for its debounce timer.
        // Flush it before taking ownership; queued report renders then see the
        // same filter state as the export and cannot restore an older scope.
        if (applyFiltersTimer) {
            clearTimeout(applyFiltersTimer);
            applyFiltersTimer = null;
            applyFilters();
        }
        unlockDashboard = lockDashboardForPdf();
        const selector = document.getElementById('reportSelector');
        selectedReport = selector.value;
        const reportName = selector.options[selector.selectedIndex].text;
        progressDiv = document.createElement('div');
        progressDiv.className = 'pdf-export-progress';
        progressDiv.innerHTML = '<div class="pdf-progress-container"><div class="pdf-progress-fill" style="width: 0%"></div></div><div class="pdf-progress-text">Loading libraries... 0%</div>';
        document.body.appendChild(progressDiv);
        updateProgress(5, 'Loading libraries...');
        button.textContent = '📄 Loading libraries...';
        setDashboardStatus('Preparing PDF export...');
        const dateRangeText = formatDateBounds(filterState);
        const dataHealthText = getDashboardDataHealthText();
        const coverageText = getDashboardCoverageText();
        const deviceGroupsText = getExportFilterText('filterRbacGroup', 'All Groups');
        const deviceTagsText = getExportFilterText('filterDeviceTags', 'All Tags');
        const deviceNamesText = getExportFilterText('filterDeviceName', 'All Devices');
        const osPlatformsText = getExportFilterText('filterOSPlatform', 'All Platforms');
        const severitiesText = getExportFilterText('filterSeverity', 'All Severities');
        const capturedRemediationMode = remediationReportMode;
        const remediationModeSummary = isRemediationScopeReport(selectedReport)
            ? getRemediationReportModeSummaryText(filterState) : null;
        ensurePdfReportDataReady(selectedReport);
        if (getPdfReportItemCount(selectedReport, getPdfReportRows(selectedReport)) > PDF_MAX_REPORT_ITEMS) {
            throw new RangeError(PDF_SCOPE_LIMIT_MESSAGE);
        }
        const shouldContinuePreflight = await maybeConfirmLargePdfExport(selectedReport, reportName);
        if (!shouldContinuePreflight) {
            setDashboardStatus('PDF export canceled.', 'info');
            return;
        }

        const snapshot = capturePdfReportSnapshot(selectedReport);
        await loadPdfLibraries();
        updateProgress(20, 'Libraries loaded.');
        updateProgress(35, 'Generating PDF...');
        button.textContent = '📄 Generating PDF...';
        document.body.classList.add('pdf-export-active');
        const fileName = `Vulnerability_Dashboard_${reportName.replace(/\s+/g, '_')}_${new Date().toISOString().split('T')[0]}.pdf`;
        
        // Choose export strategy based on report type
        let docDefinition;
        if (selectedReport === 'devices-by-remediation' || selectedReport === 'remediations-by-device') {
            docDefinition = await exportCardBasedReportToPdf(selectedReport, reportName, snapshot);
        } else {
            docDefinition = await exportTableBasedReportToPdf(selectedReport, reportName, snapshot);
        }
        
        updateProgress(70, 'Adding filters...');
        
        // Add filter information  
        
        const filterContent = [];
        
        filterContent.push({
            text: 'Applied Filters',
            fontSize: 13,
            bold: true,
            color: '#0078d4',
            margin: [0, 10, 0, 5]
        });
        
        filterContent.push({
            text: [
                { text: 'Date Range: ', bold: true },
                { text: dateRangeText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });

        if (remediationModeSummary !== null) {
            filterContent.push({
                text: [
                    { text: 'Include historical findings: ', bold: true },
                    { text: capturedRemediationMode === REMEDIATION_REPORT_MODE_RANGE ? 'Yes' : 'No' }
                ],
                margin: [0, 2, 0, 2],
                fontSize: 10
            }, {
                text: remediationModeSummary,
                margin: [0, 2, 0, 2],
                fontSize: 10
            });
        }

        filterContent.push({
            text: [
                { text: 'Groups: ', bold: true },
                { text: deviceGroupsText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });

        filterContent.push({
            text: [
                { text: 'Tags: ', bold: true },
                { text: deviceTagsText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });
        
        filterContent.push({
            text: [
                { text: 'Devices: ', bold: true },
                { text: deviceNamesText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });
        
        filterContent.push({
            text: [
                { text: 'OS Platforms: ', bold: true },
                { text: osPlatformsText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });
        
        filterContent.push({
            text: [
                { text: 'Severities: ', bold: true },
                { text: severitiesText }
            ],
            margin: [0, 2, 0, 2],
            fontSize: 10
        });
        
        filterContent.push(
            { text: dataHealthText, margin: [0, 4, 0, 2], fontSize: 10 },
            { text: coverageText, margin: [0, 2, 0, 2], fontSize: 10 }
        );
        if (selectedReport === 'remediation-activity') {
            filterContent.push({
                text: INFERRED_RESOLUTION_NOTE,
                margin: [0, 4, 0, 2],
                fontSize: 10
            });
        }
        if (selectedReport === 'impact-analysis') {
            filterContent.push({
                text: 'Impact score is distinct devices multiplied by distinct CVEs. Finding rows count matching observations.',
                margin: [0, 4, 0, 2],
                fontSize: 10
            });
        }
        docDefinition.content.push(...filterContent);

        updateProgress(80, 'Creating PDF...');
        const pdfDoc = pdfMake.createPdf(docDefinition);

        updateProgress(90, 'Downloading PDF...');
        await downloadPdfDocument(pdfDoc, fileName);
        updateProgress(100, 'Complete!');
        clearDashboardStatus();
    } catch (err) {
        if (err.message !== PDF_SCOPE_LIMIT_MESSAGE) console.error('PDF generation failed:', err);
        setDashboardStatus(err.message === PDF_SCOPE_LIMIT_MESSAGE ? err.message : 'Failed to generate PDF: ' + err.message, 'error');
    } finally {
        if (unlockDashboard) unlockDashboard();
        document.body.classList.remove('pdf-export-active');
        button.disabled = false;
        button.textContent = originalButtonText;
        if (progressDiv) progressDiv.remove();
    }
}
