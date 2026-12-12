// =============================================================================
// PAGE INITIALIZATION
// =============================================================================

window.addEventListener('DOMContentLoaded', function() {
    initEvidenceTooltips();
    init().catch(error => {
        console.error('Dashboard initialization failed:', error);
        document.querySelectorAll('.report-section, .stats-summary, .filter-toolbar').forEach(element => {
            element.style.display = 'none';
        });
        setDashboardStatus(dashboardDataLoaded
            ? 'The dashboard could not start. Check the required scripts and reload.'
            : 'Dashboard data could not be loaded. Check the report files and reload. Hosted reports require an HTTP host.', 'error');
    });
});