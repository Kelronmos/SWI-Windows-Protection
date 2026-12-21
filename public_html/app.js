(() => {
  'use strict';

  const btn = document.getElementById('run-gate-check');
  const resultsEl = document.getElementById('gate-results');
  if (!btn || !resultsEl) return;

  const checks = [
    {
      label: 'Status endpoint (/api/status.php)',
      url: './api/status.php',
      verify: (status, body) =>
        status === 200 &&
        body &&
        body.device_binding &&
        body.device_binding.website_is_device_binding_proof === false,
      expectText: 'HTTP 200 & website_is_device_binding_proof=false',
    },
    {
      label: 'Device check (/api/device-check.php)',
      url: './api/device-check.php',
      verify: (status, body) =>
        status === 200 &&
        body &&
        body.detection_state === 'DETECTED_ONLY' &&
        body.cryptographically_verified === false,
      expectText: 'HTTP 200 & DETECTED_ONLY / unverified',
    },
    {
      label: 'Child protection gate (/api/child-protection.php)',
      url: './api/child-protection.php',
      verify: (status, body) => status === 403 && body && body.status === 'DISABLED',
      expectText: 'HTTP 403 DISABLED',
    },
    {
      label: 'Police ingest gate (/api/police-ingest.php)',
      url: './api/police-ingest.php',
      verify: (status, body) => status === 503 && body && body.status === 'DISABLED_NOT_CONFIGURED',
      expectText: 'HTTP 503 DISABLED_NOT_CONFIGURED',
    },
  ];

  function renderRow(label, ok, detail) {
    const row = document.createElement('div');
    row.className = 'gate-item ' + (ok ? 'pass' : 'fail');

    const name = document.createElement('strong');
    name.textContent = label;

    const status = document.createElement('span');
    status.textContent = detail;

    row.appendChild(name);
    row.appendChild(status);
    resultsEl.appendChild(row);
  }

  btn.addEventListener('click', async () => {
    btn.disabled = true;
    resultsEl.textContent = '';

    for (const check of checks) {
      try {
        const res = await fetch(check.url, { headers: { Accept: 'application/json' }, cache: 'no-store' });
        let body = null;
        try {
          body = await res.json();
        } catch {
          body = null;
        }
        const ok = Boolean(check.verify(res.status, body));
        renderRow(check.label, ok, ok ? 'PASS (' + check.expectText + ')' : 'CHECK (HTTP ' + res.status + ')');
      } catch {
        renderRow(check.label, false, 'UNREACHABLE (requires PHP-enabled Hostinger server)');
      }
    }

    btn.disabled = false;
  });
})();
