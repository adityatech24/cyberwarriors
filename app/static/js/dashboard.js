/**
 * EvidenceShield AI — Dashboard Charts
 * Text color floor: #94a3b8 (--es-text-muted). Nothing below this value.
 */

// ── Chart.js global defaults ─────────────────────────────────────────────
// Set before any chart is instantiated so all charts inherit these.
if (typeof Chart !== 'undefined') {
  Chart.defaults.color          = '#cbd5e1';   // axis labels, legend text
  Chart.defaults.borderColor    = 'rgba(148,163,184,0.18)';
  Chart.defaults.font.family    = '-apple-system,"Segoe UI",system-ui,sans-serif';
  Chart.defaults.font.size      = 12;
}

function initDashboardCharts(sevLabels, sevCounts, mediaLabels, mediaCounts) {
  // ── Risk Distribution Bar Chart ────────────────────────────────────────
  const riskCtx = document.getElementById('riskChart');
  if (riskCtx) {
    new Chart(riskCtx, {
      type: 'bar',
      data: {
        labels: sevLabels,
        datasets: [{
          label: 'Analyses',
          data: sevCounts,
          backgroundColor: [
            'rgba(198,40,40,0.8)',
            'rgba(230,81,0,0.8)',
            'rgba(21,101,192,0.8)',
            'rgba(55,71,79,0.8)',
            'rgba(46,125,50,0.8)',
          ],
          borderColor: [
            '#c62828', '#e65100', '#1565c0', '#37474f', '#2e7d32'
          ],
          borderWidth: 1,
          borderRadius: 4,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#161b2e',
            borderColor: '#1e2a45',
            borderWidth: 1,
            titleColor: '#f1f5f9',    /* was #e6edf3 — brightened */
            bodyColor:  '#cbd5e1',    /* was #8b949e — fixed */
            padding: 8,
          }
        },
        scales: {
          x: {
            grid: { color: 'rgba(148,163,184,0.12)' },
            ticks: { color: '#cbd5e1' }   /* was #8b949e */
          },
          y: {
            grid: { color: 'rgba(148,163,184,0.12)' },
            ticks: { color: '#cbd5e1', stepSize: 1 },  /* was #8b949e */
            beginAtZero: true
          }
        }
      }
    });
  }

  // ── Media Type Doughnut Chart ──────────────────────────────────────────
  const mediaCtx = document.getElementById('mediaChart');
  if (mediaCtx) {
    const total = mediaCounts.reduce((a, b) => a + b, 0);
    if (total > 0) {
      new Chart(mediaCtx, {
        type: 'doughnut',
        data: {
          labels: mediaLabels,
          datasets: [{
            data: mediaCounts,
            backgroundColor: [
              'rgba(57,73,171,0.8)',
              'rgba(0,121,107,0.8)',
              'rgba(106,27,154,0.8)',
            ],
            borderColor: ['#3949ab', '#00796b', '#6a1b9a'],
            borderWidth: 2,
            hoverOffset: 4,
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: true,
          plugins: {
            legend: {
              position: 'bottom',
              labels: {
                color:    '#cbd5e1',   /* was #8b949e */
                boxWidth: 12,
                padding:  12,
                font: { size: 12 }
              }
            },
            tooltip: {
              backgroundColor: '#161b2e',
              borderColor: '#1e2a45',
              borderWidth: 1,
              titleColor: '#f1f5f9',   /* was #e6edf3 */
              bodyColor:  '#cbd5e1',   /* was #8b949e */
              padding: 8,
            }
          },
          cutout: '60%',
        }
      });
    }
  }
}
