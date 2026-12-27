import { AUTH_MODE_LABELS, type AdminAuthMode } from './auth.ts';

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderLoginHtml(opts: {
  nonce: string;
  proxyHost: string;
  proxyPort: number;
}): string {
  const n = escapeHtml(opts.nonce);
  const relay = `${escapeHtml(opts.proxyHost)}:${opts.proxyPort}`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>kaze Admin — Sign In</title>
  <style nonce="${n}">
    :root {
      --bg: #0f1419; --panel: #161d24; --panel-2: #0b1015; --border: #27323f;
      --text: #e6edf3; --muted: #8b98a6; --accent: #3b82f6; --danger: #fca5a5;
    }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 24px; max-width: 420px; width: 100%; }
    h1 { margin: 0 0 6px 0; font-size: 1.15rem; }
    .meta { color: var(--muted); font-size: 0.85rem; margin: 0 0 18px 0; }
    form { display: flex; flex-direction: column; gap: 12px; }
    label { display: flex; flex-direction: column; gap: 6px; font-size: 0.85rem; color: var(--muted); }
    input[type="password"] { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 9px 10px; font: inherit; }
    button { cursor: pointer; font: inherit; border-radius: 6px; border: 1px solid var(--accent); padding: 9px 14px; background: var(--accent); color: #fff; font-weight: 600; }
    #loginError { color: var(--danger); font-size: 0.85rem; min-height: 1.2em; margin: 0; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <main class="card">
    <h1>kaze Admin</h1>
    <p class="meta">Relay: <code>${relay}</code> &middot; Local Session Login</p>
    <form id="loginForm">
      <label>Admin UI Password
        <input id="passwordInput" name="password" type="password" required autocomplete="current-password" />
      </label>
      <p id="loginError" role="alert"></p>
      <button type="submit">Sign In</button>
    </form>
  </main>
  <script nonce="${n}">
    document.getElementById('loginForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const errEl = document.getElementById('loginError');
      errEl.textContent = '';
      const password = document.getElementById('passwordInput').value;
      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password }),
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          errEl.textContent = (data.error && data.error.message) || ('HTTP ' + res.status);
          return;
        }
        window.location.reload();
      } catch (err) {
        errEl.textContent = err && err.message ? err.message : 'Login failed';
      }
    });
  </script>
</body>
</html>`;
}

export function renderAdminHtml(opts: {
  nonce: string;
  actor: string;
  authMode: AdminAuthMode;
  proxyHost: string;
  proxyPort: number;
}): string {
  const n = escapeHtml(opts.nonce);
  const actor = escapeHtml(opts.actor);
  const authBadge = escapeHtml(AUTH_MODE_LABELS[opts.authMode]);
  const relay = `${escapeHtml(opts.proxyHost)}:${opts.proxyPort}`;
  const logoutBtnHtml = opts.authMode === 'local-bearer'
    ? '<button id="logoutBtn" type="button">Sign Out</button>'
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>kaze Admin</title>
  <style nonce="${n}">
    :root {
      --bg: #0f1419; --panel: #161d24; --panel-2: #0b1015; --border: #27323f;
      --text: #e6edf3; --muted: #8b98a6; --accent: #3b82f6;
      --danger: #dc2626; --ok: #16a34a; --warn: #d97706;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel); }
    .brand { font-weight: 700; font-size: 1.05rem; letter-spacing: 0.02em; }
    .meta { color: var(--muted); font-size: 0.84rem; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 4px; }
    .pill { padding: 3px 9px; border-radius: 999px; font-size: 0.77rem; font-weight: 600; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); }
    .pill.ok { color: #86efac; border-color: #166534; background: #052e16; }
    .pill.danger { color: #fca5a5; border-color: #991b1b; background: #450a0a; }
    .pill.warn { color: #fcd34d; border-color: #92400e; background: #451a03; }
    .pill.info { color: #93c5fd; border-color: #1d4ed8; background: #172554; }
    main { max-width: 1220px; margin: 20px auto; padding: 0 16px 48px; }
    .tabs { display: flex; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 10px; flex-wrap: wrap; align-items: center; }
    .spacer { margin-left: auto; }
    button { cursor: pointer; font: inherit; border-radius: 6px; border: 1px solid var(--border); padding: 7px 12px; background: var(--panel); color: var(--text); }
    button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
    button.danger { background: var(--danger); border-color: var(--danger); color: #fff; font-weight: 600; }
    button.tab.active { background: #233042; border-color: var(--accent); }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; overflow-x: auto; }
    .card-title { margin: 0 0 12px 0; font-size: 1rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
    .filters { display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-end; margin-bottom: 12px; }
    label { display: flex; flex-direction: column; gap: 4px; font-size: 0.82rem; color: var(--muted); }
    .check-label { flex-direction: row; align-items: center; gap: 8px; padding-top: 18px; color: var(--text); }
    .submit-cell { display: flex; align-items: flex-end; }
    input[type="text"], input[type="number"], select { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 9px; font: inherit; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; white-space: nowrap; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.81rem; }
    .modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.72); display: flex; align-items: center; justify-content: center; padding: 16px; z-index: 50; }
    .modal { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 20px; max-width: 620px; width: 100%; }
    .modal-note { color: var(--muted); font-size: 0.88rem; }
    .secret-box { background: var(--panel-2); border: 1px solid var(--warn); border-radius: 6px; padding: 10px; word-break: break-all; margin: 12px 0; font-family: ui-monospace, monospace; user-select: all; }
    .row-actions { display: flex; gap: 6px; flex-wrap: wrap; }
    .top-hosts { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; align-items: center; }
    .summary-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
    .telemetry-note { color: var(--muted); font-size: 0.82rem; margin: -4px 0 12px 0; line-height: 1.45; }
    .link-btn { background: transparent; border: 1px solid transparent; padding: 2px 6px; color: #93c5fd; border-radius: 4px; text-align: left; }
    .link-btn:hover { background: #1e293b; border-color: var(--border); }
    .chip-btn { padding: 3px 9px; border-radius: 999px; font-size: 0.77rem; font-weight: 600; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); }
    .chip-btn.warn { color: #fcd34d; border-color: #92400e; background: #451a03; }
    .chip-btn:hover { border-color: var(--accent); }
    .caller-sub { color: var(--muted); font-size: 0.77rem; margin-left: 4px; }
    .muted { color: var(--muted); font-size: 0.82rem; }
    #notice { margin-bottom: 12px; font-size: 0.86rem; color: #93c5fd; min-height: 1.2em; }
    .hidden, [hidden] { display: none !important; }
  </style>
</head>
<body>
  <header>
    <div>
      <div class="brand">kaze Admin <span class="pill info">${authBadge}</span></div>
      <div class="meta">
        <span>Relay: <code>${relay}</code></span>
        <span>Operator: <code>${actor}</code></span>
        <span id="syncPill" class="pill warn">Sync: loading...</span>
        <span id="activeLeasesPill" class="pill">Active leases: -</span>
        <span id="traffic24hPill" class="pill">24h: - allows / - denies</span>
        <span id="bytes24hPill" class="pill">24h bytes: -</span>
      </div>
    </div>
    <div class="row-actions">
      ${logoutBtnHtml}
      <button id="killSwitchBtn" class="danger" type="button">Kill-Switch: loading...</button>
    </div>
  </header>

  <main>
    <div id="notice" role="status"></div>
    <div class="tabs">
      <button class="tab active" data-tab="callers" type="button">Callers</button>
      <button class="tab" data-tab="leases" type="button">Leases &amp; Audit</button>
      <button class="tab" data-tab="traffic" type="button">Traffic &amp; Denies</button>
      <button id="refreshBtn" class="spacer" type="button">Refresh</button>
    </div>

    <section id="tab-callers">
      <div class="card">
        <h3 class="card-title">Create Caller API Token</h3>
        <form id="createCallerForm" class="grid">
          <label>Name <input name="name" type="text" required placeholder="agent-name" /></label>
          <label>Default TTL (s) <input name="default_ttl_sec" type="number" value="900" min="60" max="7200" /></label>
          <label>Max TTL (s) <input name="max_ttl_sec" type="number" value="7200" min="60" max="7200" /></label>
          <label>Max Active Leases <input name="max_active_leases" type="number" value="3" min="1" max="50" /></label>
          <label>Max Mints / Hr <input name="max_mints_per_hour" type="number" value="20" min="1" max="500" /></label>
          <label>Allowed Domains (comma-sep, optional) <input name="allowed_domains" type="text" placeholder="example.com, *.example.com" /></label>
          <label class="check-label">
            <input name="allow_http_80" type="checkbox" /> Allow port 80
          </label>
          <div class="submit-cell">
            <button type="submit" class="primary">Create Caller</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h3 class="card-title">Callers</h3>
        <table>
          <thead>
            <tr><th>ID</th><th>Name</th><th>Status</th><th>TTL (def/max)</th><th>Limits</th><th>Port 80</th><th>Domains</th><th>Actions</th></tr>
          </thead>
          <tbody id="callersBody"></tbody>
        </table>
      </div>
    </section>

    <section id="tab-leases" class="hidden" hidden>
      <div class="card">
        <h3 class="card-title">Leases</h3>
        <table>
          <thead>
            <tr><th>Lease ID</th><th>Caller</th><th>Status</th><th>Expires</th><th>Port 80</th><th>Reason</th><th>Actions</th></tr>
          </thead>
          <tbody id="leasesBody"></tbody>
        </table>
      </div>

      <div class="card">
        <h3 class="card-title">Recent Control-Plane Audit Events</h3>
        <table>
          <thead>
            <tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail</th></tr>
          </thead>
          <tbody id="auditBody"></tbody>
        </table>
      </div>
    </section>

    <section id="tab-traffic" class="hidden" hidden>
      <div class="card">
        <h3 class="card-title">Live Traffic &amp; Denies</h3>
        <p class="telemetry-note">
          Per-connection <code>allow_connect</code> and <code>deny_*</code> events record caller, lease, and target <code>host:port</code> (plus <code>resolved_ip</code> on SSRF denies).
          Byte totals (<code>observer_stats</code>) are 10s incremental aggregates per caller + lease from GOST <code>handler.observer</code>, not per-connection.
          Inner HTTPS paths, headers, and bodies remain end-to-end encrypted (no TLS MITM).
        </p>
        <div class="filters">
          <label>Caller
            <select id="filterCaller">
              <option value="">All callers</option>
            </select>
          </label>
          <label>Lease ID
            <input id="filterLease" type="text" placeholder="all leases (paste ID)" />
          </label>
          <label>Recent Lease
            <select id="filterLeaseSelect">
              <option value="">Pick recent lease...</option>
            </select>
          </label>
          <label>Verdict / Event
            <select id="filterVerdict">
              <option value="">All</option>
              <option value="allow">allow</option>
              <option value="deny">deny (all)</option>
              <option value="deny_ssrf">deny_ssrf</option>
              <option value="deny_port">deny_port</option>
              <option value="deny_domain">deny_domain</option>
              <option value="deny_auth">deny_auth</option>
              <option value="deny_killswitch">deny_killswitch</option>
              <option value="observer_stats">observer_stats</option>
            </select>
          </label>
          <label>Target Host
            <input id="filterHost" type="text" placeholder="substring, e.g. api.example.invalid" />
          </label>
          <label>Limit
            <select id="filterLimit">
              <option value="50">50</option>
              <option value="100" selected>100</option>
              <option value="200">200</option>
              <option value="500">500</option>
            </select>
          </label>
          <button id="applyTrafficFilterBtn" class="primary" type="button">Apply</button>
          <button id="clearTrafficFiltersBtn" type="button">Clear filters</button>
          <button id="autoRefreshBtn" type="button">Auto-refresh: Off</button>
        </div>
        <div id="trafficSummaryBar" class="summary-bar"></div>
        <div id="topHostsBar" class="top-hosts"></div>
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Caller</th>
              <th>Lease ID</th>
              <th>Target</th>
              <th>Resolved IP</th>
              <th>Verdict</th>
              <th>Detail / Bytes</th>
            </tr>
          </thead>
          <tbody id="trafficBody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <div id="tokenModal" class="modal-backdrop hidden" hidden role="dialog" aria-modal="true" aria-labelledby="tokenModalTitle">
    <div class="modal">
      <h3 id="tokenModalTitle" class="card-title">Caller API Token (Shown Once)</h3>
      <p class="modal-note">Copy this token now. It is hashed with HKDF-HMAC-SHA256 in D1 and cannot be retrieved again.</p>
      <div id="tokenSecretBox" class="secret-box"></div>
      <div class="row-actions">
        <button id="copyTokenBtn" class="primary" type="button">Copy Token</button>
        <button id="closeModalBtn" type="button">Close</button>
      </div>
    </div>
  </div>

  <script nonce="${n}">
    let killSwitchActive = false;
    let autoRefreshTimer = null;
    let callersById = new Map();
    let knownCallers = [];
    let knownLeases = [];

    async function api(method, path, body) {
      const headers = {};
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetch(path, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error((data.error && data.error.message) || ('HTTP ' + res.status));
      return data;
    }

    function setNotice(msg) {
      document.getElementById('notice').textContent = msg;
    }

    function fmtTime(sec) {
      if (!sec) return '-';
      return new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
    }

    function fmtBytes(n) {
      const v = Number(n || 0);
      if (v < 1024) return v + ' B';
      if (v < 1048576) return (v / 1024).toFixed(1) + ' KiB';
      if (v < 1073741824) return (v / 1048576).toFixed(2) + ' MiB';
      return (v / 1073741824).toFixed(2) + ' GiB';
    }

    function clearEl(el) {
      while (el.firstChild) el.removeChild(el.firstChild);
    }

    function td(text, isCode) {
      const cell = document.createElement('td');
      if (isCode) {
        const c = document.createElement('code');
        c.textContent = text;
        cell.appendChild(c);
      } else {
        cell.textContent = text;
      }
      return cell;
    }

    function callerCell(callerId, explicitName) {
      const cell = document.createElement('td');
      if (!callerId) {
        cell.textContent = '-';
        return cell;
      }
      const name = explicitName || callersById.get(callerId) || '';
      if (name) {
        const strong = document.createElement('span');
        strong.textContent = name;
        cell.appendChild(strong);
        const sub = document.createElement('code');
        sub.className = 'caller-sub';
        sub.textContent = '(' + callerId + ')';
        cell.appendChild(sub);
      } else {
        const c = document.createElement('code');
        c.textContent = callerId;
        cell.appendChild(c);
      }
      return cell;
    }

    function verdictBadge(ev) {
      const cell = document.createElement('td');
      const span = document.createElement('span');
      const label = ev.event || ev.verdict || '-';
      if (ev.event === 'observer_stats') {
        span.className = 'pill info';
      } else if (ev.verdict === 'deny' || String(ev.event).startsWith('deny_')) {
        span.className = 'pill danger';
      } else {
        span.className = 'pill ok';
      }
      span.textContent = label;
      cell.appendChild(span);
      return cell;
    }

    function switchTab(tabName) {
      document.querySelectorAll('button.tab').forEach((b) => {
        b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
      });
      for (const name of ['callers', 'leases', 'traffic']) {
        const sec = document.getElementById('tab-' + name);
        const hide = tabName !== name;
        sec.classList.toggle('hidden', hide);
        sec.hidden = hide;
      }
    }

    function syncLeasePickerToInput() {
      const leaseVal = document.getElementById('filterLease').value.trim();
      const picker = document.getElementById('filterLeaseSelect');
      let matched = false;
      for (const opt of picker.options) {
        if (opt.value && opt.value === leaseVal) {
          matched = true;
          break;
        }
      }
      picker.value = matched ? leaseVal : '';
    }

    function populateCallerDropdown(callers) {
      const sel = document.getElementById('filterCaller');
      const prev = sel.value;
      clearEl(sel);

      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = 'All callers';
      sel.appendChild(allOpt);

      let foundPrev = prev === '';
      for (const c of callers) {
        const opt = document.createElement('option');
        opt.value = c.caller_id;
        opt.textContent = c.name + ' (' + c.caller_id + ')';
        sel.appendChild(opt);
        if (c.caller_id === prev) foundPrev = true;
      }
      if (!foundPrev && prev) {
        const extra = document.createElement('option');
        extra.value = prev;
        extra.textContent = prev;
        sel.appendChild(extra);
      }
      sel.value = prev;
    }

    function populateLeaseDropdown(leases) {
      const picker = document.getElementById('filterLeaseSelect');
      clearEl(picker);

      const defaultOpt = document.createElement('option');
      defaultOpt.value = '';
      defaultOpt.textContent = 'Pick recent lease...';
      picker.appendChild(defaultOpt);

      for (const l of leases.slice(0, 50)) {
        const opt = document.createElement('option');
        opt.value = l.lease_id;
        const cName = callersById.get(l.caller_id) || l.caller_id;
        opt.textContent = l.lease_id + ' — ' + cName + ' (' + l.status + ')';
        picker.appendChild(opt);
      }
      syncLeasePickerToInput();
    }

    function openTrafficForCaller(callerId) {
      const sel = document.getElementById('filterCaller');
      let exists = false;
      for (const opt of sel.options) {
        if (opt.value === callerId) {
          exists = true;
          break;
        }
      }
      if (!exists && callerId) {
        const opt = document.createElement('option');
        opt.value = callerId;
        opt.textContent = (callersById.get(callerId) ? callersById.get(callerId) + ' (' + callerId + ')' : callerId);
        sel.appendChild(opt);
      }
      sel.value = callerId;
      document.getElementById('filterLease').value = '';
      document.getElementById('filterVerdict').value = '';
      document.getElementById('filterHost').value = '';
      syncLeasePickerToInput();
      switchTab('traffic');
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    }

    function openTrafficForLease(leaseId) {
      document.getElementById('filterCaller').value = '';
      document.getElementById('filterLease').value = leaseId;
      document.getElementById('filterVerdict').value = '';
      document.getElementById('filterHost').value = '';
      syncLeasePickerToInput();
      switchTab('traffic');
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    }

    async function refreshTraffic() {
      const caller = document.getElementById('filterCaller').value.trim();
      const lease = document.getElementById('filterLease').value.trim();
      const verdict = document.getElementById('filterVerdict').value;
      const host = document.getElementById('filterHost').value.trim();
      const limit = document.getElementById('filterLimit').value || '100';
      const qs = new URLSearchParams({ limit });
      if (caller) qs.set('caller_id', caller);
      if (lease) qs.set('lease_id', lease);
      if (verdict) qs.set('verdict', verdict);
      if (host) qs.set('host', host);

      const hasFilter = Boolean(caller || lease || verdict || host);
      const res = await api('GET', '/api/admin/traffic?' + qs.toString());
      const sum = res.summary_24h || { total_allows: 0, total_denies: 0, bytes_in: 0, bytes_out: 0, top_hosts: [] };

      const prefix = hasFilter ? '24h (filtered): ' : '24h: ';
      const tPill = document.getElementById('traffic24hPill');
      tPill.textContent = prefix + sum.total_allows + ' allows / ' + sum.total_denies + ' denies';
      tPill.className = sum.total_denies > 0 ? 'pill warn' : 'pill ok';
      document.getElementById('bytes24hPill').textContent =
        (hasFilter ? '24h bytes (filtered): ' : '24h bytes: ') + fmtBytes(sum.bytes_in) + ' in / ' + fmtBytes(sum.bytes_out) + ' out';

      const summaryBar = document.getElementById('trafficSummaryBar');
      clearEl(summaryBar);
      const scopeLbl = document.createElement('span');
      scopeLbl.className = 'muted';
      scopeLbl.textContent = hasFilter ? 'Filtered 24h totals:' : '24h totals (all traffic):';
      summaryBar.appendChild(scopeLbl);
      const allowChip = document.createElement('span');
      allowChip.className = 'pill ok';
      allowChip.textContent = sum.total_allows + ' allows';
      summaryBar.appendChild(allowChip);
      const denyChip = document.createElement('span');
      denyChip.className = sum.total_denies > 0 ? 'pill danger' : 'pill';
      denyChip.textContent = sum.total_denies + ' denies';
      summaryBar.appendChild(denyChip);
      const bytesChip = document.createElement('span');
      bytesChip.className = 'pill info';
      bytesChip.textContent = fmtBytes(sum.bytes_in) + ' in / ' + fmtBytes(sum.bytes_out) + ' out (10s observer)';
      summaryBar.appendChild(bytesChip);
      const rowsChip = document.createElement('span');
      rowsChip.className = 'muted';
      rowsChip.textContent = 'Showing ' + (res.events || []).length + ' event(s)';
      summaryBar.appendChild(rowsChip);

      const topBar = document.getElementById('topHostsBar');
      clearEl(topBar);
      if (Array.isArray(sum.top_hosts) && sum.top_hosts.length > 0) {
        const lbl = document.createElement('span');
        lbl.className = 'muted';
        lbl.textContent = hasFilter ? '24h top hosts (filtered):' : '24h top hosts:';
        topBar.appendChild(lbl);
        for (const h of sum.top_hosts) {
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = h.denies > 0 ? 'chip-btn warn' : 'chip-btn';
          chip.textContent = h.target_host + ' (' + h.count + ')';
          chip.title = 'Filter by host ' + h.target_host;
          chip.addEventListener('click', () => {
            document.getElementById('filterHost').value = h.target_host;
            refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
          });
          topBar.appendChild(chip);
        }
      }

      const tbody = document.getElementById('trafficBody');
      clearEl(tbody);
      const events = res.events || [];
      if (events.length === 0) {
        const tr = document.createElement('tr');
        const emptyTd = document.createElement('td');
        emptyTd.colSpan = 7;
        emptyTd.className = 'muted';
        emptyTd.textContent = hasFilter
          ? 'No traffic events match the active filters.'
          : 'No traffic events recorded yet.';
        tr.appendChild(emptyTd);
        tbody.appendChild(tr);
        return;
      }

      for (const ev of events) {
        const tr = document.createElement('tr');
        tr.appendChild(td(fmtTime(ev.ts), false));
        tr.appendChild(callerCell(ev.caller_id, ev.caller_name));

        const leaseTd = document.createElement('td');
        if (ev.lease_id) {
          const leaseBtn = document.createElement('button');
          leaseBtn.type = 'button';
          leaseBtn.className = 'link-btn';
          leaseBtn.setAttribute('data-filter-lease', ev.lease_id);
          leaseBtn.title = 'Filter traffic to lease ' + ev.lease_id;
          const codeEl = document.createElement('code');
          codeEl.textContent = ev.lease_id;
          leaseBtn.appendChild(codeEl);
          leaseBtn.addEventListener('click', () => openTrafficForLease(ev.lease_id));
          leaseTd.appendChild(leaseBtn);
        } else {
          leaseTd.textContent = '-';
        }
        tr.appendChild(leaseTd);

        const target = ev.target_host
          ? (ev.target_port ? ev.target_host + ':' + ev.target_port : ev.target_host)
          : '-';
        tr.appendChild(td(target, true));
        tr.appendChild(td(ev.resolved_ip || '-', Boolean(ev.resolved_ip)));
        tr.appendChild(verdictBadge(ev));

        const parts = [];
        if (ev.bytes_in || ev.bytes_out) {
          parts.push(fmtBytes(ev.bytes_in) + ' in / ' + fmtBytes(ev.bytes_out) + ' out');
        }
        if (ev.detail) {
          parts.push(ev.detail);
        }
        tr.appendChild(td(parts.length > 0 ? parts.join(' · ') : '-', false));
        tbody.appendChild(tr);
      }
    }

    async function refreshAll() {
      try {
        const [status, callersRes, leasesRes, auditRes] = await Promise.all([
          api('GET', '/api/admin/status'),
          api('GET', '/api/admin/callers'),
          api('GET', '/api/admin/leases?include_expired=true'),
          api('GET', '/api/admin/audit?limit=40'),
        ]);

        knownCallers = callersRes.callers || [];
        knownLeases = leasesRes.leases || [];
        callersById = new Map(knownCallers.map((c) => [c.caller_id, c.name]));
        populateCallerDropdown(knownCallers);
        populateLeaseDropdown(knownLeases);

        killSwitchActive = !!status.kill_switch_active;
        const ksBtn = document.getElementById('killSwitchBtn');
        ksBtn.textContent = killSwitchActive ? 'KILL-SWITCH ACTIVE (Click to Resume)' : 'Engage Global Kill-Switch';
        ksBtn.className = killSwitchActive ? 'primary' : 'danger';

        const syncPill = document.getElementById('syncPill');
        if (status.data_plane_sync_age_seconds === null) {
          syncPill.textContent = 'Sync: never';
          syncPill.className = 'pill warn';
        } else {
          syncPill.textContent = 'Sync: ' + status.data_plane_sync_age_seconds + 's ago';
          syncPill.className = status.data_plane_sync_age_seconds <= 300 ? 'pill ok' : 'pill danger';
        }
        document.getElementById('activeLeasesPill').textContent = 'Active leases: ' + status.active_lease_count;

        const cBody = document.getElementById('callersBody');
        clearEl(cBody);
        for (const c of knownCallers) {
          const tr = document.createElement('tr');
          tr.appendChild(td(c.caller_id, true));
          tr.appendChild(td(c.name, false));
          tr.appendChild(td(c.revoked_at ? 'revoked' : (c.enabled ? 'enabled' : 'disabled'), false));
          tr.appendChild(td(c.default_ttl_sec + 's / ' + c.max_ttl_sec + 's', false));
          tr.appendChild(td(c.max_active_leases + ' active / ' + c.max_mints_per_hour + '/hr', false));
          tr.appendChild(td(c.allow_http_80 ? 'yes' : 'no', false));
          tr.appendChild(td((c.allowed_domains && c.allowed_domains.length) ? c.allowed_domains.join(', ') : '*', false));
          const actTd = document.createElement('td');
          const wrap = document.createElement('div');
          wrap.className = 'row-actions';

          const trafficBtn = document.createElement('button');
          trafficBtn.type = 'button';
          trafficBtn.setAttribute('data-action', 'caller-traffic');
          trafficBtn.setAttribute('data-caller-id', c.caller_id);
          trafficBtn.textContent = 'Traffic';
          trafficBtn.addEventListener('click', () => openTrafficForCaller(c.caller_id));
          wrap.appendChild(trafficBtn);

          if (!c.revoked_at) {
            const toggleBtn = document.createElement('button');
            toggleBtn.type = 'button';
            toggleBtn.textContent = c.enabled ? 'Disable' : 'Enable';
            toggleBtn.addEventListener('click', async () => {
              await api('PATCH', '/api/admin/callers/' + encodeURIComponent(c.caller_id), { enabled: !c.enabled });
              setNotice('Updated caller ' + c.name);
              await refreshAll();
            });
            wrap.appendChild(toggleBtn);
            const revBtn = document.createElement('button');
            revBtn.type = 'button';
            revBtn.className = 'danger';
            revBtn.textContent = 'Revoke';
            revBtn.addEventListener('click', async () => {
              if (!confirm('Permanently revoke caller ' + c.name + ' and all active leases?')) return;
              await api('DELETE', '/api/admin/callers/' + encodeURIComponent(c.caller_id));
              setNotice('Revoked caller ' + c.name);
              await refreshAll();
            });
            wrap.appendChild(revBtn);
          }
          actTd.appendChild(wrap);
          tr.appendChild(actTd);
          cBody.appendChild(tr);
        }

        const lBody = document.getElementById('leasesBody');
        clearEl(lBody);
        for (const l of knownLeases) {
          const tr = document.createElement('tr');
          tr.appendChild(td(l.lease_id, true));
          tr.appendChild(callerCell(l.caller_id, ''));
          tr.appendChild(td(l.status, false));
          tr.appendChild(td(fmtTime(l.expires_at), false));
          tr.appendChild(td(l.allow_http_80 ? 'yes' : 'no', false));
          tr.appendChild(td(l.reason || '-', false));
          const actTd = document.createElement('td');
          const wrap = document.createElement('div');
          wrap.className = 'row-actions';

          const trafficBtn = document.createElement('button');
          trafficBtn.type = 'button';
          trafficBtn.setAttribute('data-action', 'lease-traffic');
          trafficBtn.setAttribute('data-lease-id', l.lease_id);
          trafficBtn.textContent = 'Traffic';
          trafficBtn.addEventListener('click', () => openTrafficForLease(l.lease_id));
          wrap.appendChild(trafficBtn);

          if (l.status === 'active') {
            const revBtn = document.createElement('button');
            revBtn.type = 'button';
            revBtn.className = 'danger';
            revBtn.textContent = 'Revoke';
            revBtn.addEventListener('click', async () => {
              await api('DELETE', '/api/admin/leases/' + encodeURIComponent(l.lease_id));
              setNotice('Revoked lease ' + l.lease_id + ' (new connections blocked within <=10s; existing tunnels drain at 120s idle).');
              await refreshAll();
            });
            wrap.appendChild(revBtn);
          }
          actTd.appendChild(wrap);
          tr.appendChild(actTd);
          lBody.appendChild(tr);
        }

        const aBody = document.getElementById('auditBody');
        clearEl(aBody);
        for (const e of (auditRes.events || [])) {
          const tr = document.createElement('tr');
          tr.appendChild(td(fmtTime(e.ts), false));
          tr.appendChild(td(e.actor_kind + ':' + e.actor_id, true));
          tr.appendChild(td(e.action, true));
          tr.appendChild(td(e.target_id || '-', true));
          tr.appendChild(td(e.outcome, false));
          tr.appendChild(td(e.detail || '-', false));
          aBody.appendChild(tr);
        }

        await refreshTraffic();
      } catch (err) {
        setNotice('Error: ' + err.message);
      }
    }

    document.querySelectorAll('button.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchTab(btn.getAttribute('data-tab'));
      });
    });

    function openTokenModal(token) {
      const modal = document.getElementById('tokenModal');
      document.getElementById('tokenSecretBox').textContent = token;
      modal.classList.remove('hidden');
      modal.hidden = false;
      const copyBtn = document.getElementById('copyTokenBtn');
      if (copyBtn) copyBtn.focus();
    }

    function closeTokenModal() {
      const modal = document.getElementById('tokenModal');
      document.getElementById('tokenSecretBox').textContent = '';
      modal.classList.add('hidden');
      modal.hidden = true;
    }

    document.getElementById('refreshBtn').addEventListener('click', refreshAll);
    document.getElementById('applyTrafficFilterBtn').addEventListener('click', () => {
      syncLeasePickerToInput();
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    document.getElementById('clearTrafficFiltersBtn').addEventListener('click', () => {
      document.getElementById('filterCaller').value = '';
      document.getElementById('filterLease').value = '';
      document.getElementById('filterLeaseSelect').value = '';
      document.getElementById('filterVerdict').value = '';
      document.getElementById('filterHost').value = '';
      document.getElementById('filterLimit').value = '100';
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    document.getElementById('filterCaller').addEventListener('change', () => {
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    document.getElementById('filterLeaseSelect').addEventListener('change', (ev) => {
      document.getElementById('filterLease').value = ev.currentTarget.value;
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    document.getElementById('filterVerdict').addEventListener('change', () => {
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    document.getElementById('filterLimit').addEventListener('change', () => {
      refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
    });

    for (const inputId of ['filterLease', 'filterHost']) {
      document.getElementById(inputId).addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          syncLeasePickerToInput();
          refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
        }
      });
    }

    document.getElementById('autoRefreshBtn').addEventListener('click', (ev) => {
      const btn = ev.currentTarget;
      if (autoRefreshTimer) {
        clearInterval(autoRefreshTimer);
        autoRefreshTimer = null;
        btn.textContent = 'Auto-refresh: Off';
        btn.classList.remove('primary');
      } else {
        autoRefreshTimer = setInterval(() => {
          refreshTraffic().catch((err) => setNotice('Error: ' + err.message));
        }, 10000);
        btn.textContent = 'Auto-refresh: 10s';
        btn.classList.add('primary');
      }
    });

    document.getElementById('killSwitchBtn').addEventListener('click', async () => {
      const next = !killSwitchActive;
      const msg = next
        ? 'ENGAGE GLOBAL KILL-SWITCH? All active proxy tunnels will be severed and new leases blocked.'
        : 'Disable global kill-switch and resume proxy traffic?';
      if (!confirm(msg)) return;
      await api('PUT', '/api/admin/kill-switch', { enabled: next, reason: next ? 'admin-ui' : 'resumed' });
      setNotice(next ? 'Global kill-switch ENGAGED.' : 'Global kill-switch disabled.');
      await refreshAll();
    });

    document.getElementById('createCallerForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const domainsStr = String(fd.get('allowed_domains') || '').trim();
      const body = {
        name: String(fd.get('name') || '').trim(),
        default_ttl_sec: Number(fd.get('default_ttl_sec')),
        max_ttl_sec: Number(fd.get('max_ttl_sec')),
        max_active_leases: Number(fd.get('max_active_leases')),
        max_mints_per_hour: Number(fd.get('max_mints_per_hour')),
        allow_http_80: fd.get('allow_http_80') === 'on',
      };
      if (domainsStr) {
        body.allowed_domains = domainsStr.split(',').map((s) => s.trim()).filter(Boolean);
      }
      try {
        const res = await api('POST', '/api/admin/callers', body);
        const mintedToken = typeof res.api_token === 'string' && res.api_token
          ? res.api_token
          : (typeof res.token === 'string' ? res.token : '');
        if (!mintedToken) {
          throw new Error('Control plane did not return caller API token');
        }
        openTokenModal(mintedToken);
        ev.target.reset();
        setNotice('Created caller ' + (res.caller && res.caller.name ? res.caller.name : body.name));
        await refreshAll();
      } catch (err) {
        setNotice('Error: ' + err.message);
      }
    });

    document.getElementById('copyTokenBtn').addEventListener('click', async () => {
      const txt = document.getElementById('tokenSecretBox').textContent || '';
      if (!txt) return;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(txt);
          setNotice('Copied caller token to clipboard.');
          return;
        }
      } catch {
        // Fall back to selection copy below
      }
      try {
        const ta = document.createElement('textarea');
        ta.value = txt;
        ta.setAttribute('readonly', '');
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        setNotice(ok ? 'Copied caller token to clipboard.' : 'Select and copy the token manually.');
      } catch {
        setNotice('Select and copy the token manually.');
      }
    });

    document.getElementById('closeModalBtn').addEventListener('click', closeTokenModal);

    document.getElementById('tokenModal').addEventListener('click', (ev) => {
      if (ev.target === ev.currentTarget) closeTokenModal();
    });

    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        const modal = document.getElementById('tokenModal');
        if (modal && !modal.hidden && !modal.classList.contains('hidden')) {
          closeTokenModal();
        }
      }
    });

    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/auth/logout', {});
          window.location.reload();
        } catch (err) {
          setNotice('Error: ' + err.message);
        }
      });
    }

    refreshAll();
  </script>
</body>
</html>`;
}
