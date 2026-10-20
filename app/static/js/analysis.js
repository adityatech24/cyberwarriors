/**
 * EvidenceShield AI — General Analysis Utilities
 */

// Auto-dismiss flash alerts after 6 seconds
document.addEventListener('DOMContentLoaded', function () {
  setTimeout(function () {
    document.querySelectorAll('.alert.alert-dismissible').forEach(function (el) {
      if (el && !el.dataset.pinned) {
        const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
        if (bsAlert) bsAlert.close();
      }
    });
  }, 6000);

  // Highlight active sidebar link by exact pathname
  const path = window.location.pathname;
  document.querySelectorAll('.sidebar-nav .nav-link').forEach(function (link) {
    if (link.getAttribute('href') === path) {
      link.classList.add('active');
    }
  });

  // Hash copy button: copy SHA-256 to clipboard on click
  document.querySelectorAll('[data-copy-hash]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const hash = btn.dataset.copyHash;
      if (navigator.clipboard) {
        navigator.clipboard.writeText(hash).then(function () {
          btn.textContent = 'Copied!';
          setTimeout(function () { btn.textContent = 'Copy'; }, 1500);
        });
      }
    });
  });
});
