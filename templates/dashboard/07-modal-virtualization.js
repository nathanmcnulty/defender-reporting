// =============================================================================
// VIRTUAL SCROLL FOR MODALS
// =============================================================================

/**
 * Lightweight virtual scroll for modal table bodies.
 * Only renders visible rows + a buffer, swapping rows on scroll.
 */
class VirtualModalTable {
    /**
     * @param {HTMLElement} scrollContainer - The scrollable parent (.modal-content)
     * @param {HTMLElement} tbody - The <tbody> element to virtualize
     * @param {Array} items - Source items for the virtualized table
     * @param {Function} rowBuilder - Builds a <tr> HTML string for an item
     * @param {number} rowHeight - Estimated row height in px
     */
    constructor(scrollContainer, tbody, items, rowBuilder, rowHeight = 36) {
        this.container = scrollContainer;
        this.tbody = tbody;
        this.items = items;
        this.rowBuilder = rowBuilder;
        this.rowHeight = rowHeight;
        this.bufferRows = 20;
        this.renderedStart = -1;
        this.renderedEnd = -1;
        this.renderPending = false;
        this.destroyed = false;

        // Spacer rows for maintaining scroll height
        this.topSpacer = document.createElement('tr');
        this.bottomSpacer = document.createElement('tr');
        this.topSpacer.className = 'virtual-spacer';
        this.bottomSpacer.className = 'virtual-spacer';

        this._onScroll = this._onScroll.bind(this);
        this.container.addEventListener('scroll', this._onScroll, { passive: true });

        this.render();
    }

    _onScroll() {
        if (this.destroyed || this.renderPending) {
            return;
        }

        this.renderPending = true;
        requestAnimationFrame(() => {
            this.renderPending = false;
            if (this.destroyed) return;
            this.render();
        });
    }

    render() {
        if (this.destroyed) return;
        const totalRows = this.items.length;
        if (totalRows === 0) return;

        const totalHeight = totalRows * this.rowHeight;
        const scrollTop = this.container.scrollTop;
        const viewHeight = this.container.clientHeight;

        // Find the table's offset relative to scroll container
        const tableRect = this.tbody.parentElement.getBoundingClientRect();
        const containerRect = this.container.getBoundingClientRect();
        const tableOffset = tableRect.top - containerRect.top + this.container.scrollTop;

        // Visible range within this table
        const relativeTop = Math.max(0, scrollTop - tableOffset);
        const relativeBottom = relativeTop + viewHeight;

        let startIdx = Math.floor(relativeTop / this.rowHeight) - this.bufferRows;
        let endIdx = Math.ceil(relativeBottom / this.rowHeight) + this.bufferRows;
        startIdx = Math.max(0, startIdx);
        endIdx = Math.min(totalRows, endIdx);

        // Skip re-render if range hasn't changed
        if (startIdx === this.renderedStart && endIdx === this.renderedEnd) return;
        this.renderedStart = startIdx;
        this.renderedEnd = endIdx;

        // Build visible rows
        const fragment = document.createDocumentFragment();

        // Top spacer
        const topH = startIdx * this.rowHeight;
        this.topSpacer.innerHTML = `<td colspan="99" class="virtual-spacer-cell" style="height:${topH}px;"></td>`;
        fragment.appendChild(this.topSpacer);

        // Visible rows
        const template = document.createElement('template');
        template.innerHTML = this.items.slice(startIdx, endIdx).map(this.rowBuilder).join('');
        fragment.appendChild(template.content);

        // Bottom spacer
        const bottomH = (totalRows - endIdx) * this.rowHeight;
        this.bottomSpacer.innerHTML = `<td colspan="99" class="virtual-spacer-cell" style="height:${bottomH}px;"></td>`;
        fragment.appendChild(this.bottomSpacer);

        this.tbody.innerHTML = '';
        this.tbody.appendChild(fragment);
    }

    destroy() {
        if (this.destroyed) return;
        this.destroyed = true;
        this.container.removeEventListener('scroll', this._onScroll);
        this.items = [];
        this.rowBuilder = null;
    }
}

const PAGED_TABLE_PAGE_SIZE = 50;

function attachPagedTable(tbody, items, renderRows, label, tableContainer) {
    const pageSize = PAGED_TABLE_PAGE_SIZE;
    const pageCount = Math.ceil(items.length / pageSize);
    const navigation = document.createElement('form');
    navigation.className = 'evidence-page-controls';
    navigation.setAttribute('aria-label', label);
    const previous = document.createElement('button');
    previous.type = 'button';
    previous.textContent = 'Previous';
    const next = document.createElement('button');
    next.type = 'button';
    next.textContent = 'Next';
    const inputLabel = document.createElement('label');
    inputLabel.textContent = 'Page ';
    const input = document.createElement('input');
    input.type = 'number';
    input.min = '1';
    input.max = String(pageCount);
    input.required = true;
    inputLabel.appendChild(input);
    const go = document.createElement('button');
    go.type = 'submit';
    go.textContent = 'Go to page';
    const status = document.createElement('span');
    status.setAttribute('role', 'status');
    navigation.append(previous, inputLabel, go, next, status);
    tableContainer.before(navigation);

    let page = 1;
    const render = requestedPage => {
        page = Math.max(1, Math.min(pageCount, requestedPage));
        const start = (page - 1) * pageSize;
        const end = Math.min(start + pageSize, items.length);
        tbody.innerHTML = renderRows(items.slice(start, end));
        previous.setAttribute('aria-disabled', String(page === 1));
        next.setAttribute('aria-disabled', String(page === pageCount));
        input.value = String(page);
        status.textContent = `Page ${page} of ${pageCount}, rows ${start + 1}–${end} of ${items.length}`;
    };
    previous.addEventListener('click', () => { if (page > 1) render(page - 1); });
    next.addEventListener('click', () => { if (page < pageCount) render(page + 1); });
    navigation.addEventListener('submit', event => {
        event.preventDefault();
        if (Number.isInteger(input.valueAsNumber)) render(input.valueAsNumber);
    });
    render(1);
    return { destroy() { navigation.remove(); } };
}

// Track active virtual tables so we can clean up when modal closes
let activeVirtualTables = [];
let activeDevicesByRemediationVirtualTables = [];

function destroyManagedVirtualTables(registry) {
    registry.forEach(vt => vt.destroy());
    registry.length = 0;
}

function attachManagedVirtualTables(scrollContainer, vtRowData, registry) {
    for (const [vtId, config] of Object.entries(vtRowData)) {
        const tbody = scrollContainer.querySelector(`tbody[data-vt-id="${vtId}"]`);
        if (!tbody) {
            continue;
        }

        if (config.items.length > VIRTUAL_SCROLL_THRESHOLD) {
            registry.push(new VirtualModalTable(
                scrollContainer,
                tbody,
                config.items,
                config.rowBuilder,
                config.rowHeight || 36
            ));
        } else {
            tbody.innerHTML = config.items.map(config.rowBuilder).join('');
        }
    }
}