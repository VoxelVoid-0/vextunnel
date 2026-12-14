(function () {
  'use strict';

  var SPEED_MIN_SCALE = 10240; // 10 KiB/s floor prevents idle noise from spiking the chart
  var CONC_MIN_SCALE = 10;
  var HIST_MAX = 30;
  var PAGE_LIMIT = 25;
  var POLL_MS = 3000;
  var GiB = 1073741824;
  var SVG_NS = 'http://www.w3.org/2000/svg';

  var boot = { base_path: '/', csrf_token: '', username: 'admin' };
  try {
    var bootEl = document.getElementById('vt-boot');
    if (bootEl && bootEl.textContent) {
      boot = JSON.parse(bootEl.textContent);
    }
  } catch (e) {}

  var basePrefix = (boot.base_path && boot.base_path !== '/') ? boot.base_path.replace(/\/+$/, '') : '';

  var state = {
    csrfToken: boot.csrf_token || '',
    username: boot.username || 'admin',
    view: 'overview',
    pollTimer: null,
    toastTimer: null,
    searchTimer: null,
    allUsers: [],
    users: [],
    usersTotal: 0,
    usersOffset: 0,
    usersRefreshing: false,
    userFilter: { q: '', group: '', status: '', protocol: '', sort: 'newest' },
    infoUsername: null,
    sessions: [],
    sessFilter: { q: '', proto: '' },
    logTab: 'daemon',
    daemonLogs: [],
    daemonFilter: { level: '', q: '' },
    auditLogs: [],
    auditFilter: { username: '', q: '' },
    editPendingFirstUse: false,
    confirmFn: null,
    speedMode: 'tunnel',
    privacyMasked: false,
    sidebarExpanded: false,
    overviewRefreshing: false,
    lastSys: null,
    history: {
      tunUp: [],
      tunDown: [],
      nicTx: [],
      nicRx: [],
      conc: [],
      cpu: [],
      ram: [],
      swap: [],
      disk: []
    }
  };

  try {
    state.privacyMasked = localStorage.getItem('vt-privacy-mask') === '1';
    state.sidebarExpanded = localStorage.getItem('vex_sidebar_expanded') === 'true';
  } catch (e) {}

  function byId(id) { return document.getElementById(id); }

  function setText(id, val) {
    var n = byId(id);
    if (n) n.textContent = (val === undefined || val === null) ? '' : String(val);
  }

  function clearNode(n) {
    if (!n) return;
    while (n.firstChild) n.removeChild(n.firstChild);
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(msg, isErr) {
    var box = byId('toast-box');
    if (!box) return;
    box.textContent = msg;
    box.classList.toggle('is-err', Boolean(isErr));
    box.classList.remove('is-hidden');
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () {
      box.classList.add('is-hidden');
    }, 3200);
  }

  function fallbackCopy(text) {
    var area = document.createElement('textarea');
    area.className = 'clip-fallback';
    area.value = text;
    area.setAttribute('readonly', '');
    document.body.appendChild(area);
    try { area.focus({ preventScroll: true }); } catch (e) { area.focus(); }
    area.select();
    try { area.setSelectionRange(0, area.value.length); } catch (e) {}
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(area);
    return ok;
  }

  function copyText(text, label) {
    if (!text) return;
    var okMsg = label || 'Copied to clipboard';
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        showToast(okMsg, false);
      }, function () {
        var ok = fallbackCopy(text);
        showToast(ok ? okMsg : 'Copy failed — copy manually', !ok);
      });
      return;
    }
    if (fallbackCopy(text)) {
      showToast(okMsg, false);
    } else {
      showToast('Copy failed — copy manually', true);
    }
  }

  function generateCSPRNGPassword(len) {
    var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*';
    var size = len || 16;
    var arr = new Uint32Array(size);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (var k = 0; k < size; k++) arr[k] = Math.floor(Math.random() * 65536);
    }
    var out = '';
    for (var i = 0; i < size; i++) {
      out += chars.charAt(arr[i] % chars.length);
    }
    return out;
  }

  function formatBytes(bytes) {
    var n = Number(bytes || 0);
    if (!isFinite(n) || n <= 0) return '0 B';
    var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    var idx = 0;
    while (n >= 1024 && idx < units.length - 1) {
      n /= 1024;
      idx++;
    }
    return (idx === 0 ? String(Math.round(n)) : n.toFixed(idx >= 3 ? 2 : 1)) + ' ' + units[idx];
  }

  function formatBPS(bps) {
    return formatBytes(bps) + '/s';
  }

  function formatMiB(mib) {
    var n = Number(mib || 0);
    if (!isFinite(n) || n <= 0) return '0 MiB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' GiB';
    return Math.round(n) + ' MiB';
  }

  function stripScheme(raw) {
    return String(raw || '').trim().replace(/^[a-z]+:\/\//i, '').replace(/\/+$/, '');
  }

  function protoPillClass(proto) {
    var p = String(proto || 'ssh').toLowerCase();
    if (p.indexOf('vless') === 0) return 'pill pill-mono pill-vless';
    if (p === 'ssh') return 'pill pill-mono pill-ssh';
    return 'pill pill-mono';
  }

  function pushHist(arr, val) {
    var n = Number(val || 0);
    if (!isFinite(n) || n < 0) n = 0;
    arr.push(n);
    if (arr.length > HIST_MAX) arr.shift();
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var d = Math.floor(s / 86400);
    var h = Math.floor((s % 86400) / 3600);
    var m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + (s % 60) + 's';
    return s + 's';
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  }

  function isMutating(method) {
    return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
  }

  function apiFetch(path, opts) {
    var options = opts || {};
    var method = (options.method || 'GET').toUpperCase();
    var headers = { 'Accept': 'application/json' };
    if (isMutating(method)) {
      headers['Content-Type'] = 'application/json';
      headers['X-Vex-CSRF'] = state.csrfToken;
    }
    var reqInit = {
      method: method,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: headers
    };
    if (options.body !== undefined) {
      reqInit.body = JSON.stringify(options.body);
    } else if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      reqInit.body = '{}';
    }

    return fetch(basePrefix + path, reqInit).then(function (res) {
      if (res.status === 401) {
        window.location.replace(basePrefix + '/');
        return Promise.reject(new Error('Session expired'));
      }
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          var errMsg = (data && data.error) ? data.error : ('HTTP ' + res.status);
          throw new Error(errMsg);
        }
        return data;
      });
    });
  }

  /* Theme & Auth */
  function toggleTheme() {
    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (isLight) {
      document.documentElement.removeAttribute('data-theme');
      try { localStorage.setItem('vt-theme', 'dark'); } catch (e) {}
    } else {
      document.documentElement.setAttribute('data-theme', 'light');
      try { localStorage.setItem('vt-theme', 'light'); } catch (e) {}
    }
  }

  function applySidebarState() {
    if (state.sidebarExpanded) {
      document.documentElement.setAttribute('data-sidebar', 'expanded');
    } else {
      document.documentElement.removeAttribute('data-sidebar');
    }
    var btn = byId('sidebar-toggle-btn');
    if (btn) {
      btn.setAttribute('aria-expanded', state.sidebarExpanded ? 'true' : 'false');
      btn.setAttribute('title', state.sidebarExpanded ? 'Collapse sidebar' : 'Expand sidebar');
    }
  }

  function toggleSidebar() {
    state.sidebarExpanded = !state.sidebarExpanded;
    try { localStorage.setItem('vex_sidebar_expanded', state.sidebarExpanded ? 'true' : 'false'); } catch (e) {}
    applySidebarState();
  }

  function doLogout() {
    apiFetch('/api/auth/logout', { method: 'POST' })
      .catch(function () {})
      .finally(function () {
        window.location.replace(basePrefix + '/');
      });
  }

  /* Navigation & Smart 3s Poller */
  function switchView(view) {
    state.view = view;
    var panes = ['overview', 'users', 'sessions', 'logs', 'settings'];
    for (var i = 0; i < panes.length; i++) {
      var p = byId('view-' + panes[i]);
      if (p) p.classList.toggle('is-hidden', panes[i] !== view);
    }
    var navBtns = document.querySelectorAll('[data-nav]');
    for (var j = 0; j < navBtns.length; j++) {
      navBtns[j].classList.toggle('is-active', navBtns[j].getAttribute('data-nav') === view);
    }

    restartPoller();

    if (view === 'overview') {
      loadOverview();
    } else if (view === 'users') {
      loadGroups();
      loadUsers();
    } else if (view === 'sessions') {
      loadLiveSessions();
    } else if (view === 'logs') {
      loadActiveLogsTab();
    } else if (view === 'settings') {
      loadPortalBranding();
      loadAdminSessions();
    }
  }

  function stopPoller() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function restartPoller() {
    stopPoller();
    var dot = byId('poll-dot');
    if (document.visibilityState === 'hidden') {
      if (dot) dot.classList.add('is-paused');
      return;
    }
    if (dot) dot.classList.remove('is-paused');
    if (state.view === 'overview' || state.view === 'sessions') {
      state.pollTimer = setInterval(function () {
        if (document.visibilityState === 'hidden') return;
        if (state.view === 'overview') loadOverview();
        else if (state.view === 'sessions') loadLiveSessions();
      }, POLL_MS);
    }
  }

  /* 1. OVERVIEW VIEW — ZERO-CLUTTER 4-ROW LAYOUT & PURE-SVG CHARTS */
  function formatPct(rawPct, avail) {
    if (!avail) return 'N/A';
    var pct = Math.max(0, Math.min(100, Number(rawPct || 0)));
    return (pct < 10 && pct > 0 ? pct.toFixed(1) : pct.toFixed(0)) + '%';
  }

  function arrayMax(arr) {
    var m = 0;
    if (!arr) return 0;
    for (var i = 0; i < arr.length; i++) {
      if (arr[i] > m) m = arr[i];
    }
    return m;
  }

  function renderSparkline(lineId, areaId, values, width, height, scaleMax, padY, opts) {
    var lineEl = byId(lineId);
    var areaEl = byId(areaId);
    if (!lineEl) return;

    var options = opts || {};
    var baseY = height - padY;
    if (!values || !values.length) {
      lineEl.setAttribute('d', 'M 0 ' + baseY.toFixed(1) + ' L ' + width + ' ' + baseY.toFixed(1));
      if (areaEl) areaEl.setAttribute('d', '');
      return;
    }

    var pts = values.length === 1 ? [values[0], values[0]] : values;
    var maxVal = scaleMax > 0 ? scaleMax : Math.max(1, arrayMax(pts) * 1.15);

    var usableH = Math.max(4, height - padY * 2);
    var stepX = width / Math.max(1, pts.length - 1);
    var coords = [];
    for (var i = 0; i < pts.length; i++) {
      var clamped = Math.max(0, Math.min(maxVal, pts[i]));
      var x = i * stepX;
      var y = padY + usableH * (1 - clamped / maxVal);
      coords.push({ x: x, y: y });
    }

    var d = 'M ' + coords[0].x.toFixed(1) + ' ' + coords[0].y.toFixed(1);
    if (coords.length === 2) {
      d += ' L ' + coords[1].x.toFixed(1) + ' ' + coords[1].y.toFixed(1);
    } else {
      for (var j = 1; j < coords.length - 1; j++) {
        var mx = (coords[j].x + coords[j + 1].x) / 2;
        var my = (coords[j].y + coords[j + 1].y) / 2;
        d += ' Q ' + coords[j].x.toFixed(1) + ' ' + coords[j].y.toFixed(1) + ' ' + mx.toFixed(1) + ' ' + my.toFixed(1);
      }
      var last = coords[coords.length - 1];
      d += ' L ' + last.x.toFixed(1) + ' ' + last.y.toFixed(1);
    }

    lineEl.setAttribute('d', d);
    if (options.percentTone) {
      var latest = pts[pts.length - 1];
      lineEl.classList.toggle('is-warn', latest >= 75 && latest < 90);
      lineEl.classList.toggle('is-danger', latest >= 90);
    }
    if (areaEl) {
      var lastPt = coords[coords.length - 1];
      areaEl.setAttribute('d', d + ' L ' + lastPt.x.toFixed(1) + ' ' + height + ' L 0 ' + height + ' Z');
    }
  }

  function renderSpeedCard() {
    var sys = state.lastSys || {};
    var h = sys.host || {};
    var db = sys.db || {};
    var isNic = state.speedMode === 'nic';

    var segBtns = document.querySelectorAll('[data-speed-mode]');
    for (var i = 0; i < segBtns.length; i++) {
      segBtns[i].classList.toggle('is-active', segBtns[i].getAttribute('data-speed-mode') === state.speedMode);
    }

    var upHist = isNic ? state.history.nicTx : state.history.tunUp;
    var downHist = isNic ? state.history.nicRx : state.history.tunDown;
    var upPeak = arrayMax(upHist);
    var downPeak = arrayMax(downHist);
    var windowPeak = Math.max(upPeak, downPeak);
    var scaleMax = windowPeak > SPEED_MIN_SCALE ? (windowPeak * 1.18) : SPEED_MIN_SCALE;

    setText('ov-speed-scale', formatBPS(scaleMax));

    if (isNic) {
      setText('ov-speed-up', h.net_available ? formatBPS(h.net_tx_bps) : 'N/A');
      setText('ov-speed-down', h.net_available ? formatBPS(h.net_rx_bps) : 'N/A');
      setText('ov-sent-lbl', 'Sent (NIC TX)');
      setText('ov-recv-lbl', 'Received (NIC RX)');
      setText('ov-sent-val', h.net_available ? formatBytes(h.net_tx_bytes) : 'N/A');
      setText('ov-recv-val', h.net_available ? formatBytes(h.net_rx_bytes) : 'N/A');
      setText('ov-peak-lbl', 'Peak (NIC)');
      setText('ov-peak-val', h.net_available ? formatBPS(windowPeak) : 'N/A');
    } else {
      setText('ov-speed-up', formatBPS(sys.live_up_bps));
      setText('ov-speed-down', formatBPS(sys.live_down_bps));
      setText('ov-sent-lbl', 'Sent');
      setText('ov-recv-lbl', 'Received');
      setText('ov-sent-val', formatBytes(db.total_up_bytes));
      setText('ov-recv-val', formatBytes(db.total_down_bytes));
      setText('ov-peak-lbl', 'Peak');
      setText('ov-peak-val', formatBPS(windowPeak));
    }

    renderSparkline('spark-down-line', 'spark-down-area', downHist, 600, 180, scaleMax, 6);
    renderSparkline('spark-up-line', 'spark-up-area', upHist, 600, 180, scaleMax, 6);
  }

  function renderEndpointsCard() {
    var sys = state.lastSys || {};
    var h = sys.host || {};
    var masked = state.privacyMasked;
    var eyeBtn = byId('privacy-mask-btn');
    if (eyeBtn) eyeBtn.classList.toggle('is-masked', masked);

    var pubHost = sys.public_host ? String(sys.public_host).trim() : '';
    var ipv4 = h.host_ipv4 ? String(h.host_ipv4).trim() : '';
    var ipScope = h.host_ipv4_scope ? String(h.host_ipv4_scope).trim().toLowerCase() : '';
    var portalDisplay = '';
    if (sys.portal_url) {
      portalDisplay = stripScheme(sys.portal_url);
    } else if (sys.portal_enabled && pubHost) {
      portalDisplay = pubHost;
    }

    setText('ov-ep-public-host', pubHost ? (masked ? '•••••' : pubHost) : 'Not set');
    setText('ov-ep-ipv4-lbl', ipScope === 'private' ? 'LAN' : 'IPv4');
    setText('ov-ep-ipv4', ipv4 ? (masked ? '•••••' : ipv4) : 'Unavailable');
    if (!sys.portal_enabled && !portalDisplay) {
      setText('ov-ep-portal', 'Disabled');
    } else if (!portalDisplay) {
      setText('ov-ep-portal', 'Local');
    } else {
      setText('ov-ep-portal', masked ? '•••••' : portalDisplay);
    }
  }

  function renderConcurrency(sys) {
    var dev = Number(sys.active_devices || 0);
    var tcp = Number(sys.active_tcp_conns || 0);
    var udp = Number(sys.active_udp_streams || 0);
    var total = tcp + udp;

    setText('ov-active-devices', dev + (dev === 1 ? ' Device' : ' Devices'));
    setText('ov-active-total', total);
    setText('ov-active-tcp', tcp);
    setText('ov-active-udp', udp);

    var tcpBar = byId('conc-tcp-bar');
    var udpBar = byId('conc-udp-bar');
    if (total <= 0) {
      if (tcpBar) { tcpBar.setAttribute('x', '0'); tcpBar.setAttribute('width', '0'); }
      if (udpBar) { udpBar.setAttribute('x', '0'); udpBar.setAttribute('width', '0'); }
    } else {
      var tcpPct = (tcp / total) * 100;
      var udpPct = Math.max(0, 100 - tcpPct);
      if (tcpBar) {
        tcpBar.setAttribute('x', '0');
        tcpBar.setAttribute('width', tcpPct.toFixed(2));
      }
      if (udpBar) {
        udpBar.setAttribute('x', tcpPct.toFixed(2));
        udpBar.setAttribute('width', udpPct.toFixed(2));
      }
    }

    var peakConc = arrayMax(state.history.conc);
    var concMuted = peakConc <= 0;
    var concLine = byId('spark-conc-line');
    var concArea = byId('spark-conc-area');
    if (concLine) {
      concLine.classList.toggle('is-muted', concMuted);
      concLine.classList.toggle('is-cy', !concMuted);
    }
    if (concArea) concArea.classList.toggle('is-muted', concMuted);
    var concScale = Math.max(CONC_MIN_SCALE, peakConc * 1.2);
    renderSparkline('spark-conc-line', 'spark-conc-area', state.history.conc, 240, 40, concScale, 3);
  }

  function listenerAllowsSSH(ln) {
    if (!ln || !ln.enabled) return false;
    var protos = ln.protocols || [];
    if (!protos.length) return true;
    for (var i = 0; i < protos.length; i++) {
      if (String(protos[i]).toLowerCase() === 'ssh') return true;
    }
    return false;
  }

  function renderServicesStrip(sys) {
    var grid = byId('ov-services-grid');
    clearNode(grid);
    if (!grid) return;

    var listeners = sys.listeners || [];
    var vless = sys.vless || {};
    var hasSSHWS = false;
    var hasSSHWSS = false;
    var hasEnabledWSS = false;

    for (var i = 0; i < listeners.length; i++) {
      var ln = listeners[i];
      if (!ln || !ln.enabled) continue;
      var mode = String(ln.mode || '').toLowerCase();
      if (mode === 'ws' && listenerAllowsSSH(ln)) hasSSHWS = true;
      if (mode === 'wss') {
        hasEnabledWSS = true;
        if (listenerAllowsSSH(ln)) hasSSHWSS = true;
      }
    }

    var tlsOK = listeners.length === 0 || hasEnabledWSS;
    var services = [
      { name: 'SSH-WS', detail: 'SSH over WebSocket (:80)', on: hasSSHWS },
      { name: 'SSH-WSS', detail: 'SSH over TLS WebSocket (:443)', on: hasSSHWSS },
      { name: 'VLESS-TCP', detail: 'VLESS TCP+TLS', on: Boolean(vless.enabled && vless.allow_tcp_tls && tlsOK) },
      { name: 'VLESS-WS', detail: 'VLESS WebSocket+TLS', on: Boolean(vless.enabled && vless.allow_ws_tls && tlsOK) },
      { name: 'UDP', detail: 'UDP Mux / UDPGW', on: Boolean((vless.enabled && vless.udp_enabled) || hasSSHWS || hasSSHWSS) },
      { name: 'Portal', detail: 'Subscription Portal', on: Boolean(sys.portal_enabled) }
    ];

    var activeCount = 0;
    for (var j = 0; j < services.length; j++) {
      var svc = services[j];
      if (svc.on) activeCount++;
      var pill = el('span', 'svc-pill' + (svc.on ? ' is-on' : ''));
      pill.setAttribute('title', svc.detail + ' — ' + (svc.on ? 'Running' : 'Off'));
      pill.appendChild(el('span', 'svc-dot'));
      pill.appendChild(el('span', '', svc.name));
      grid.appendChild(pill);
    }

    setText('ov-services-count', activeCount + '/' + services.length);
  }

  function loadOverview() {
    var dot = byId('poll-dot');
    return apiFetch('/api/v1/system')
      .then(function (sys) {
        if (dot) dot.classList.remove('is-err');
        state.lastSys = sys;
        var h = sys.host || {};
        var db = sys.db || {};
        var v = sys.vless || {};
        var verLabel = sys.version ? ('v' + String(sys.version).replace(/^v/, '')) : 'dev';

        setText('ov-core-version', 'VexTunnel ' + verLabel);
        setText('ov-hostname', h.hostname || 'localhost');

        var daemonUp = formatDuration(sys.uptime_sec);
        var hostUp = h.uptime || '—';
        setText('ov-uptime-meta', 'Daemon up ' + daemonUp + ' · Host up ' + hostUp);
        var upMetaEl = byId('ov-uptime-meta');
        if (upMetaEl) {
          upMetaEl.setAttribute('title',
            (h.os || 'linux') + '/' + (h.arch || 'amd64') +
            ' · Kernel ' + (h.kernel || '—') +
            ' · ws_path ' + (v.ws_path || '/vless') +
            ' · max_streams ' + (v.max_streams_per_user || 0)
          );
        }

        var cpuModel = h.cpu_model || ((h.arch || 'cpu') + ' (' + (h.cpus || 1) + 'c)');
        var cpuCard = byId('kpi-card-cpu');
        if (cpuCard) {
          cpuCard.setAttribute('title',
            cpuModel + ' · ' + (h.os || 'linux') + ' (' + (h.arch || 'amd64') + ') · Kernel ' + (h.kernel || '—')
          );
        }

        setText('ov-go-runtime', 'Go ' + Number(h.go_heap_alloc_mib || 0).toFixed(1) + ' MiB · ' + (h.go_goroutines || 0) + ' gr');

        // Continuous rolling histories for Tunnel, Host NIC, Concurrency, and Host KPIs
        pushHist(state.history.tunUp, sys.live_up_bps);
        pushHist(state.history.tunDown, sys.live_down_bps);
        pushHist(state.history.nicTx, h.net_available ? h.net_tx_bps : 0);
        pushHist(state.history.nicRx, h.net_available ? h.net_rx_bps : 0);
        pushHist(state.history.conc, Number(sys.active_tcp_conns || 0) + Number(sys.active_udp_streams || 0));

        var cpuAvail = h.cpu_available !== false;
        var cpuPct = cpuAvail ? Math.max(0, Math.min(100, Number(h.cpu_percent || 0))) : 0;
        setText('ss-cpu-pct', formatPct(cpuPct, cpuAvail));
        setText('ss-cpu-sub', (h.cpus || 1) + ((h.cpus || 1) === 1 ? ' Core' : ' Cores'));
        pushHist(state.history.cpu, cpuPct);
        renderSparkline('spark-cpu-line', 'spark-cpu-area', state.history.cpu, 240, 28, 100, 2, { percentTone: true });

        var ramAvail = Boolean(h.ram_available);
        var ramPct = ramAvail ? Math.max(0, Math.min(100, Number(h.ram_used_pct || 0))) : 0;
        setText('ss-ram-pct', formatPct(ramPct, ramAvail));
        setText('ss-ram-sub', ramAvail ? (formatMiB(h.ram_used_mib) + ' / ' + formatMiB(h.ram_total_mib)) : 'Unavailable');
        pushHist(state.history.ram, ramPct);
        renderSparkline('spark-ram-line', 'spark-ram-area', state.history.ram, 240, 28, 100, 2, { percentTone: true });

        var swapTotal = Number(h.swap_total_bytes || 0);
        var swapUsed = Number(h.swap_used_bytes || 0);
        var swapPct = swapTotal > 0 ? Math.max(0, Math.min(100, (swapUsed / swapTotal) * 100)) : 0;
        var swapMuted = swapTotal <= 0 || swapPct <= 0;
        setText('ss-swap-pct', formatPct(swapPct, true));
        setText('ss-swap-sub', swapTotal > 0 ? (formatBytes(swapUsed) + ' / ' + formatBytes(swapTotal)) : 'Off');
        var swapValEl = byId('ss-swap-pct');
        if (swapValEl) swapValEl.classList.toggle('is-muted', swapMuted);
        var swapLine = byId('spark-swap-line');
        var swapArea = byId('spark-swap-area');
        if (swapLine) {
          swapLine.classList.toggle('is-muted', swapMuted);
          swapLine.classList.toggle('is-em', !swapMuted);
          if (swapMuted) swapLine.classList.remove('is-warn', 'is-danger');
        }
        if (swapArea) swapArea.classList.toggle('is-muted', swapMuted);
        pushHist(state.history.swap, swapPct);
        renderSparkline('spark-swap-line', 'spark-swap-area', state.history.swap, 240, 28, 100, 2, { percentTone: !swapMuted });

        var diskAvail = Boolean(h.disk_available);
        var diskPct = diskAvail ? Math.max(0, Math.min(100, Number(h.disk_used_pct || 0))) : 0;
        setText('ss-disk-pct', formatPct(diskPct, diskAvail));
        setText('ss-disk-sub', diskAvail ? (Number(h.disk_used_gib || 0).toFixed(1) + ' / ' + Number(h.disk_total_gib || 0).toFixed(1) + ' GiB') : 'Unavailable');
        pushHist(state.history.disk, diskPct);
        renderSparkline('spark-disk-line', 'spark-disk-area', state.history.disk, 240, 28, 100, 2, { percentTone: true });

        renderSpeedCard();
        renderConcurrency(sys);
        renderEndpointsCard();
        renderServicesStrip(sys);

        setText('ov-persisted-total', 'Persisted: ' + formatBytes(db.total_used_bytes));
        setText('hc-total', db.total_users || 0);
        setText('hc-active', db.active_users || 0);
        setText('hc-depleting', db.depleting_users || 0);
        var expN = Number(db.expired_users || 0);
        var exhN = Number(db.exhausted_users || 0);
        var lckN = Number(db.locked_users || 0);
        setText('hc-issues', expN + exhN + lckN);
        setText('hc-issues-meta', expN + ' exp · ' + exhN + ' exh · ' + lckN + ' lck');
        var issuesTile = byId('hc-issues-tile');
        if (issuesTile) {
          var jumpTarget = 'expired';
          if (expN === 0 && lckN > 0) jumpTarget = 'locked';
          else if (expN === 0 && exhN > 0) jumpTarget = 'exhausted';
          issuesTile.setAttribute('data-jump-status', jumpTarget);
        }

        setText('nav-users-count', db.total_users || 0);
        setText('nav-sessions-count', sys.active_sessions || 0);
      })
      .catch(function () {
        if (dot) dot.classList.add('is-err');
      });
  }

  function createSQLiteBackup(btn) {
    if (btn) btn.disabled = true;
    apiFetch('/api/v1/backup', { method: 'POST', body: {} })
      .then(function (res) {
        showToast('SQLite backup created: ' + (res.file || 'ok'), false);
        if (state.view === 'logs' && state.logTab === 'audit') loadAuditLogs();
      })
      .catch(function (err) { showToast('Backup failed: ' + err.message, true); })
      .finally(function () { if (btn) btn.disabled = false; });
  }

  function triggerOverviewRefresh() {
    if (state.overviewRefreshing) return;
    state.overviewRefreshing = true;
    var btn = byId('ov-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = loadOverview();
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.overviewRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') {
      p.then(finish, finish);
    } else {
      finish();
    }
  }

  function refreshActiveView() {
    if (state.view === 'overview') triggerOverviewRefresh();
    else if (state.view === 'users') triggerUsersRefresh();
    else if (state.view === 'sessions') loadLiveSessions();
    else if (state.view === 'logs') loadActiveLogsTab();
    else if (state.view === 'settings') { loadPortalBranding(); loadAdminSessions(); }
  }

  /* 2. USERS VIEW — WAVE 2 HIGH-DENSITY TABLE & INFO MODAL */
  function svgNode(tag, attrs) {
    var n = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i++) {
        n.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    return n;
  }

  function makeActionSVG(kind) {
    var svg = svgNode('svg', {
      width: 14,
      height: 14,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': 2,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    if (kind === 'qr') {
      svg.appendChild(svgNode('rect', { x: 3, y: 3, width: 7, height: 7, rx: 1 }));
      svg.appendChild(svgNode('rect', { x: 14, y: 3, width: 7, height: 7, rx: 1 }));
      svg.appendChild(svgNode('rect', { x: 3, y: 14, width: 7, height: 7, rx: 1 }));
      svg.appendChild(svgNode('path', { d: 'M14 14h3v3h-3z' }));
      svg.appendChild(svgNode('path', { d: 'M20 14v3h-1' }));
      svg.appendChild(svgNode('path', { d: 'M14 20h7' }));
    } else if (kind === 'info') {
      svg.appendChild(svgNode('circle', { cx: 12, cy: 12, r: 9 }));
      svg.appendChild(svgNode('line', { x1: 12, y1: 16, x2: 12, y2: 12 }));
      svg.appendChild(svgNode('line', { x1: 12, y1: 8, x2: 12.01, y2: 8 }));
    } else if (kind === 'reset') {
      svg.appendChild(svgNode('polyline', { points: '1 4 1 10 7 10' }));
      svg.appendChild(svgNode('path', { d: 'M3.51 15a9 9 0 1 0 2.13-9.36L1 10' }));
    } else if (kind === 'edit') {
      svg.appendChild(svgNode('path', { d: 'M12 20h9' }));
      svg.appendChild(svgNode('path', { d: 'M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z' }));
    } else if (kind === 'delete') {
      svg.appendChild(svgNode('polyline', { points: '3 6 5 6 21 6' }));
      svg.appendChild(svgNode('path', { d: 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6' }));
      svg.appendChild(svgNode('path', { d: 'M10 11v6' }));
      svg.appendChild(svgNode('path', { d: 'M14 11v6' }));
      svg.appendChild(svgNode('path', { d: 'M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2' }));
    } else if (kind === 'copy') {
      svg.appendChild(svgNode('rect', { x: 9, y: 9, width: 13, height: 13, rx: 2 }));
      svg.appendChild(svgNode('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }));
    }
    return svg;
  }

  function normalizeUserStatusFilter(st) {
    var s = String(st || '').trim().toLowerCase();
    if (s === 'expired' || s === 'exhausted') return 'expired_exhausted';
    return s;
  }

  function isUserOnline(u) {
    return Number((u && u.active_devices) || 0) > 0;
  }

  function userEffectiveUsed(u) {
    return Number((u && (u.live_used_bytes || u.used_bytes)) || 0);
  }

  function loadGroups() {
    return apiFetch('/api/v1/groups')
      .then(function (res) {
        var sel = byId('users-group-select');
        if (!sel) return;
        var current = state.userFilter.group;
        clearNode(sel);
        var optAll = el('option', '', 'All groups');
        optAll.value = '';
        sel.appendChild(optAll);
        var groups = (res && res.groups) ? res.groups : [];
        for (var i = 0; i < groups.length; i++) {
          var g = groups[i];
          var opt = el('option', '', g.name + ' (' + g.count + ')');
          opt.value = g.name;
          if (g.name === current) opt.selected = true;
          sel.appendChild(opt);
        }
      })
      .catch(function () {});
  }

  function statusToneClass(st) {
    var s = String(st || 'active').toLowerCase();
    if (s === 'active') return 'pill-ok';
    if (s === 'depleting') return 'pill-warn';
    if (s === 'exhausted' || s === 'expired' || s === 'locked') return 'pill-danger';
    return '';
  }

  function buildTrafficProgressSVG(used, quota, extraCls) {
    var svg = svgNode('svg', {
      class: extraCls || 'traffic-bar-svg',
      viewBox: '0 0 100 6',
      preserveAspectRatio: 'none',
      'aria-hidden': 'true'
    });
    svg.appendChild(svgNode('rect', {
      class: 'quota-track',
      x: 0,
      y: 0,
      width: 100,
      height: 6,
      rx: 3
    }));

    var pct = quota > 0 ? Math.min(100, Math.max(0, (used / quota) * 100)) : 100;
    var tone = '';
    if (quota <= 0) tone = 'tone-unlimited';
    else if (used >= quota || pct >= 100) tone = 'tone-danger';
    else if (pct >= 80) tone = 'tone-warn';

    svg.appendChild(svgNode('rect', {
      class: 'quota-fill' + (tone ? ' ' + tone : ''),
      x: 0,
      y: 0,
      width: pct.toFixed(1),
      height: 6,
      rx: 3
    }));
    return svg;
  }

  function buildTrafficInlineCell(u) {
    var wrap = el('div', 'traffic-inline');
    var used = userEffectiveUsed(u);
    var quota = Number(u.quota_bytes || 0);
    wrap.appendChild(el('span', 'traffic-used mono-num', formatBytes(used)));
    wrap.appendChild(buildTrafficProgressSVG(used, quota, 'traffic-bar-svg'));
    wrap.appendChild(el('span', 'traffic-cap mono-num', quota > 0 ? formatBytes(quota) : '∞'));
    return wrap;
  }

  function buildRemainingPill(u) {
    var used = userEffectiveUsed(u);
    var quota = Number(u.quota_bytes || 0);
    if (quota <= 0) {
      return el('span', 'pill pill-mono pill-ok', '∞');
    }
    var rem = Math.max(0, quota - used);
    if (rem <= 0) {
      return el('span', 'pill pill-mono pill-danger', '0 B');
    }
    var ratio = used / quota;
    if (ratio >= 0.8 || String(u.status || '').toLowerCase() === 'depleting') {
      return el('span', 'pill pill-mono pill-warn', formatBytes(rem));
    }
    return el('span', 'pill pill-mono pill-ok', formatBytes(rem));
  }

  function buildOnlinePill(u) {
    var act = Number(u.active_devices || 0);
    var maxDev = Number(u.max_devices || 0);
    var cap = maxDev > 0 ? String(maxDev) : '∞';
    if (act > 0) {
      var onPill = el('span', 'pill pill-mono pill-ok');
      onPill.appendChild(el('span', 'online-dot'));
      onPill.appendChild(document.createTextNode('Online (' + act + '/' + cap + ')'));
      return onPill;
    }
    return el('span', 'pill pill-mono', 'Offline (0/' + cap + ')');
  }

  function buildExpiryBadge(u) {
    if (u.start_after_first_use && !u.expires_at && u.expiry_days > 0) {
      return el('span', 'pill pill-accent pill-mono', '1st-use (' + u.expiry_days + 'd)');
    }
    if (!u.expires_at) {
      return el('span', 'pill', 'Never');
    }
    var expMs = new Date(u.expires_at).getTime();
    if (isNaN(expMs)) return el('span', 'pill', '—');
    var diffDays = Math.ceil((expMs - Date.now()) / 86400000);
    var badge;
    if (diffDays <= 0) {
      badge = el('span', 'pill pill-danger pill-mono', 'Expired');
    } else {
      var cls = diffDays <= 3 ? 'pill pill-warn pill-mono' : 'pill pill-mono';
      badge = el('span', cls, diffDays + 'd left');
    }
    badge.setAttribute('title', 'Expires ' + formatShortTime(u.expires_at));
    return badge;
  }

  function makeIconActionBtn(kind, tooltip, action, username, extraCls) {
    var b = el('button', 'uact-btn' + (extraCls ? ' ' + extraCls : ''));
    b.type = 'button';
    b.setAttribute('data-user-act', action);
    b.setAttribute('data-username', username);
    b.setAttribute('data-tooltip', tooltip);
    b.setAttribute('title', tooltip);
    b.setAttribute('aria-label', tooltip + ' — ' + username);
    b.appendChild(makeActionSVG(kind));
    return b;
  }

  function renderUsersSummaryCounts() {
    var all = state.allUsers || [];
    var onlineN = 0;
    var activeN = 0;
    var depletingN = 0;
    var issuesN = 0;
    var lockedN = 0;
    for (var i = 0; i < all.length; i++) {
      var u = all[i];
      if (isUserOnline(u)) onlineN++;
      var st = String(u.status || 'active').toLowerCase();
      if (st === 'locked' || u.locked) lockedN++;
      else if (st === 'expired' || st === 'exhausted') issuesN++;
      else if (st === 'depleting') depletingN++;
      else if (st === 'active') activeN++;
    }
    setText('usum-total', all.length);
    setText('usum-online', onlineN);
    setText('usum-active', activeN);
    setText('usum-depleting', depletingN);
    setText('usum-issues', issuesN);
    setText('usum-locked', lockedN);
    setText('nav-users-count', all.length);
  }

  function expirySortRank(u) {
    if (u.expires_at) {
      var ms = new Date(u.expires_at).getTime();
      if (!isNaN(ms)) return { tier: 0, val: ms };
    }
    if (u.start_after_first_use && u.expiry_days > 0) {
      return { tier: 1, val: Number(u.expiry_days) };
    }
    return { tier: 2, val: 0 };
  }

  function getFilteredSortedUsers() {
    var all = state.allUsers || [];
    var q = (state.userFilter.q || '').toLowerCase();
    var grp = state.userFilter.group || '';
    var stFilter = normalizeUserStatusFilter(state.userFilter.status);
    var protoFilter = (state.userFilter.protocol || '').toLowerCase();
    var out = [];

    for (var i = 0; i < all.length; i++) {
      var u = all[i];
      var st = String(u.status || 'active').toLowerCase();
      if (stFilter === 'online' && !isUserOnline(u)) continue;
      if (stFilter === 'active' && st !== 'active') continue;
      if (stFilter === 'depleting' && st !== 'depleting') continue;
      if (stFilter === 'expired_exhausted' && st !== 'expired' && st !== 'exhausted') continue;
      if (stFilter === 'locked' && st !== 'locked' && !u.locked) continue;

      if (grp && String(u.group_name || '') !== grp) continue;
      if (protoFilter) {
        var protos = u.protocols || ['ssh'];
        var matchedProto = false;
        for (var p = 0; p < protos.length; p++) {
          if (String(protos[p]).toLowerCase() === protoFilter) {
            matchedProto = true;
            break;
          }
        }
        if (!matchedProto) continue;
      }
      if (q) {
        var hay = (
          String(u.username || '') + ' ' +
          String(u.group_name || '') + ' ' +
          String(u.note || '') + ' ' +
          String(u.uuid || '') + ' ' +
          String(u.last_client_ip || '')
        ).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      out.push(u);
    }

    var sortMode = state.userFilter.sort || 'newest';
    out.sort(function (a, b) {
      if (sortMode === 'oldest') {
        var ta = new Date(a.created_at || 0).getTime() || 0;
        var tb = new Date(b.created_at || 0).getTime() || 0;
        if (ta !== tb) return ta - tb;
        return String(a.username || '').localeCompare(String(b.username || ''));
      }
      if (sortMode === 'traffic_desc') {
        var ua = userEffectiveUsed(a);
        var ub = userEffectiveUsed(b);
        if (ub !== ua) return ub - ua;
        return String(a.username || '').localeCompare(String(b.username || ''));
      }
      if (sortMode === 'expiring_soon') {
        var ra = expirySortRank(a);
        var rb = expirySortRank(b);
        if (ra.tier !== rb.tier) return ra.tier - rb.tier;
        if (ra.val !== rb.val) return ra.val - rb.val;
        return String(a.username || '').localeCompare(String(b.username || ''));
      }
      if (sortMode === 'name_asc') {
        return String(a.username || '').toLowerCase().localeCompare(String(b.username || '').toLowerCase());
      }
      // Default: newest first
      var na = new Date(a.created_at || 0).getTime() || 0;
      var nb = new Date(b.created_at || 0).getTime() || 0;
      if (nb !== na) return nb - na;
      return String(a.username || '').localeCompare(String(b.username || ''));
    });

    return out;
  }

  function renderUsersTable() {
    var wrap = byId('users-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    renderUsersSummaryCounts();

    var filtered = getFilteredSortedUsers();
    state.usersTotal = filtered.length;
    while (state.usersOffset > 0 && state.usersOffset >= state.usersTotal) {
      state.usersOffset = Math.max(0, state.usersOffset - PAGE_LIMIT);
    }
    var page = filtered.slice(state.usersOffset, state.usersOffset + PAGE_LIMIT);
    state.users = page;

    var start = state.usersTotal === 0 ? 0 : (state.usersOffset + 1);
    var end = Math.min(state.usersOffset + page.length, state.usersTotal);
    setText('users-page-info', 'Showing ' + start + '–' + end + ' of ' + state.usersTotal);

    var prevBtn = byId('users-prev-btn');
    var nextBtn = byId('users-next-btn');
    if (prevBtn) prevBtn.disabled = state.usersOffset <= 0;
    if (nextBtn) nextBtn.disabled = (state.usersOffset + PAGE_LIMIT) >= state.usersTotal;

    if (!page.length) {
      wrap.appendChild(el('div', 'empty-box', 'No subscribers match the current filter.'));
      return;
    }

    var tbl = el('table', 'users-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Actions', 'Enabled', 'Online', 'Subscriber', 'Group', 'Protocols', 'Traffic', 'Speed', 'Remaining', 'Expiry'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var i = 0; i < page.length; i++) {
      var u = page[i];
      var tr = el('tr', u.locked ? 'is-locked' : '');

      // 1. Actions (Leftmost — 5 compact icon-only buttons)
      var tdAct = el('td');
      var actRow = el('div', 'uact-row');
      actRow.appendChild(makeIconActionBtn('qr', 'QR / Share', 'qr', u.username, 'is-qr'));
      actRow.appendChild(makeIconActionBtn('info', 'Subscriber Info', 'info', u.username, 'is-info'));
      actRow.appendChild(makeIconActionBtn('reset', 'Reset Traffic', 'reset-quota', u.username, ''));
      actRow.appendChild(makeIconActionBtn('edit', 'Edit', 'edit', u.username, ''));
      actRow.appendChild(makeIconActionBtn('delete', 'Delete', 'delete', u.username, 'is-danger'));
      tdAct.appendChild(actRow);
      tr.appendChild(tdAct);

      // 2. Enabled (Inline Toggle Switch)
      var tdEn = el('td');
      var sw = el('button', 'toggle-switch');
      sw.type = 'button';
      sw.setAttribute('role', 'switch');
      sw.setAttribute('aria-checked', u.locked ? 'false' : 'true');
      sw.setAttribute('aria-label', (u.locked ? 'Unlock ' : 'Lock ') + u.username);
      sw.setAttribute('title', u.locked ? 'Locked — click to enable' : 'Enabled — click to lock');
      sw.setAttribute('data-user-act', 'toggle-lock');
      sw.setAttribute('data-username', u.username);
      tdEn.appendChild(sw);
      tr.appendChild(tdEn);

      // 3. Online
      var tdOn = el('td');
      tdOn.appendChild(buildOnlinePill(u));
      tr.appendChild(tdOn);

      // 4. Subscriber (Clickable username + optional 1-line truncated note)
      var tdSub = el('td');
      var subCell = el('div', 'user-sub-cell');
      var nameBtn = el('button', 'user-name-btn', u.username);
      nameBtn.type = 'button';
      nameBtn.setAttribute('data-user-act', 'info');
      nameBtn.setAttribute('data-username', u.username);
      nameBtn.setAttribute('title', u.username);
      subCell.appendChild(nameBtn);
      if (u.note) {
        var noteLine = el('div', 'user-note-line', u.note);
        noteLine.setAttribute('title', u.note);
        subCell.appendChild(noteLine);
      }
      tdSub.appendChild(subCell);
      tr.appendChild(tdSub);

      // 5. Group
      var tdGrp = el('td');
      if (u.group_name) {
        var gPill = el('span', 'pill pill-accent group-pill', u.group_name);
        gPill.setAttribute('title', u.group_name);
        tdGrp.appendChild(gPill);
      } else {
        tdGrp.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdGrp);

      // 6. Protocols
      var tdProtos = el('td');
      var pWrap = el('div', 'proto-inline');
      var protos = u.protocols || ['ssh'];
      for (var p = 0; p < protos.length; p++) {
        pWrap.appendChild(el('span', protoPillClass(protos[p]), String(protos[p]).toUpperCase().replace('_', '-')));
      }
      tdProtos.appendChild(pWrap);
      tr.appendChild(tdProtos);

      // 7. Traffic (Single-line inline bar with pure SVG)
      var tdTraffic = el('td');
      tdTraffic.appendChild(buildTrafficInlineCell(u));
      tr.appendChild(tdTraffic);

      // 8. Speed
      var tdSpeed = el('td');
      var upBps = Number(u.live_up_bps || 0);
      var dnBps = Number(u.live_down_bps || 0);
      if (upBps > 0 || dnBps > 0) {
        tdSpeed.appendChild(el('span', 'pill pill-mono speed-pill', '↑ ' + formatBPS(upBps) + ' · ↓ ' + formatBPS(dnBps)));
      } else {
        tdSpeed.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdSpeed);

      // 9. Remaining
      var tdRem = el('td');
      tdRem.appendChild(buildRemainingPill(u));
      tr.appendChild(tdRem);

      // 10. Expiry
      var tdExp = el('td');
      tdExp.appendChild(buildExpiryBadge(u));
      tr.appendChild(tdExp);

      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadUsers() {
    return apiFetch('/api/v1/users')
      .then(function (data) {
        state.allUsers = (data && data.users) ? data.users : [];
        renderUsersTable();
        if (state.infoUsername) {
          var refreshed = findUserInState(state.infoUsername);
          if (refreshed) renderUserInfoModal(refreshed);
        }
        return state.allUsers;
      })
      .catch(function (err) {
        showToast('Failed to load users: ' + err.message, true);
      });
  }

  function triggerUsersRefresh() {
    if (state.usersRefreshing) return;
    state.usersRefreshing = true;
    var btn = byId('users-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = Promise.all([loadGroups(), loadUsers()]);
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.usersRefreshing = false;
      }, wait);
    };
    p.then(finish, finish);
  }

  function syncStatusChipUI() {
    var activeStatus = normalizeUserStatusFilter(state.userFilter.status);
    var chips = document.querySelectorAll('[data-user-status]');
    for (var i = 0; i < chips.length; i++) {
      var isAct = chips[i].getAttribute('data-user-status') === activeStatus;
      chips[i].classList.toggle('is-active', isAct);
      chips[i].setAttribute('aria-pressed', isAct ? 'true' : 'false');
    }
  }

  /* Modals Management */
  function closeModals() {
    var bd = byId('modal-backdrop');
    if (bd) bd.classList.add('is-hidden');
    var boxes = ['modal-create-user', 'modal-edit-user', 'modal-user-qr', 'modal-user-info', 'modal-confirm'];
    for (var i = 0; i < boxes.length; i++) {
      var b = byId(boxes[i]);
      if (b) b.classList.add('is-hidden');
    }
    state.confirmFn = null;
    state.infoUsername = null;
  }

  function openModal(boxId) {
    closeModals();
    var bd = byId('modal-backdrop');
    var box = byId(boxId);
    if (bd) bd.classList.remove('is-hidden');
    if (box) box.classList.remove('is-hidden');
  }

  function askConfirm(title, message, onAccept) {
    setText('confirm-title', title);
    setText('confirm-message', message);
    openModal('modal-confirm');
    state.confirmFn = onAccept;
  }

  /* Create User Modal & Presets */
  function syncCreatePasswordVisibility() {
    var sshChk = byId('cu-proto-ssh');
    var wrap = byId('cu-password-wrap');
    var passIn = byId('cu-password');
    var needSSH = Boolean(sshChk && sshChk.checked);
    if (wrap) wrap.classList.toggle('is-hidden', !needSSH);
    if (needSSH && passIn && !passIn.value) {
      passIn.value = generateCSPRNGPassword(16);
    }
  }

  function applyCreatePreset(preset) {
    var btns = document.querySelectorAll('[data-create-preset]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-create-preset') === preset);
    }
    var ssh = byId('cu-proto-ssh');
    var vtcp = byId('cu-proto-vtcp');
    var vws = byId('cu-proto-vws');
    if (preset === 'vless') {
      if (ssh) ssh.checked = false;
      if (vtcp) vtcp.checked = true;
      if (vws) vws.checked = true;
    } else if (preset === 'ssh') {
      if (ssh) ssh.checked = true;
      if (vtcp) vtcp.checked = false;
      if (vws) vws.checked = false;
    } else {
      if (ssh) ssh.checked = true;
      if (vtcp) vtcp.checked = true;
      if (vws) vws.checked = true;
    }
    syncCreatePasswordVisibility();
  }

  function openCreateUserModal() {
    var form = byId('create-user-form');
    if (form) form.reset();
    byId('cu-quota-gb').value = '50';
    byId('cu-max-devices').value = '2';
    byId('cu-expiry-days').value = '30';
    byId('cu-first-use').checked = true;
    applyCreatePreset('vless');
    openModal('modal-create-user');
    byId('cu-username').focus();
  }

  function submitCreateUser(ev) {
    ev.preventDefault();
    var username = byId('cu-username').value.trim();
    if (!username) {
      showToast('Enter a username.', true);
      return;
    }
    var protos = [];
    if (byId('cu-proto-ssh').checked) protos.push('ssh');
    if (byId('cu-proto-vtcp').checked) protos.push('vless_tcp');
    if (byId('cu-proto-vws').checked) protos.push('vless_ws');
    if (!protos.length) {
      showToast('Select at least one protocol.', true);
      return;
    }
    var hasSSH = protos.indexOf('ssh') !== -1;
    var rawPass = hasSSH ? byId('cu-password').value : '';
    if (hasSSH && !rawPass) {
      showToast('Enter or generate an SSH password.', true);
      return;
    }

    var quotaGB = Math.max(0, Number(byId('cu-quota-gb').value || 0));
    var quotaBytes = Math.round(quotaGB * GiB);
    var maxDevices = Math.max(1, parseInt(byId('cu-max-devices').value || '1', 10));
    var days = Math.max(0, parseInt(byId('cu-expiry-days').value || '0', 10));
    var firstUse = Boolean(byId('cu-first-use').checked) && days > 0;

    var payload = {
      username: username,
      password: hasSSH ? rawPass : '',
      protocols: protos,
      group_name: byId('cu-group').value.trim(),
      max_devices: maxDevices,
      quota_bytes: quotaBytes,
      start_after_first_use: firstUse,
      expiry_days: firstUse ? days : 0,
      expires_at: (!firstUse && days > 0) ? new Date(Date.now() + days * 86400000).toISOString() : null,
      locked: false,
      note: byId('cu-note').value.trim()
    };

    var btn = byId('cu-submit-btn');
    if (btn) btn.disabled = true;
    apiFetch('/api/v1/users', { method: 'POST', body: payload })
      .then(function (created) {
        showToast('Created subscriber ' + created.username, false);
        loadGroups();
        loadUsers();
        openUserQRModal(created.username, hasSSH ? rawPass : '');
      })
      .catch(function (err) {
        showToast('Create failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  /* Instant Share & QR Modal */
  function isSafeSVGDataURI(uri) {
    return typeof uri === 'string' && uri.indexOf('data:image/svg+xml;base64,') === 0;
  }

  function openUserQRModal(username, transientPassword) {
    setText('qr-modal-title', 'Share & QR — ' + username);
    var body = byId('qr-modal-body');
    clearNode(body);
    if (body) body.appendChild(el('div', 'empty-box', 'Generating subscription and VLESS QR codes...'));
    openModal('modal-user-qr');

    apiFetch('/api/users/' + encodeURIComponent(username) + '/qr')
      .then(function (data) {
        clearNode(body);
        if (!body) return;

        if (transientPassword) {
          var pwBox = el('div', 'share-box');
          var pwRow = el('div', 'share-row');
          pwRow.appendChild(el('strong', '', 'SSH Credentials (' + username + ')'));
          var pwCopy = el('button', 'btn btn-sm btn-primary', 'Copy SSH credentials');
          pwCopy.type = 'button';
          pwCopy.addEventListener('click', function () {
            copyText('Username: ' + username + '\nPassword: ' + transientPassword, 'Copied SSH credentials');
          });
          pwRow.appendChild(pwCopy);
          pwBox.appendChild(pwRow);
          pwBox.appendChild(el('div', 'share-uri', 'Username: ' + username + '   Password: ' + transientPassword));
          body.appendChild(pwBox);
        }

        if (data.sub_url) {
          var subBox = el('div', 'share-box');
          var subHead = el('div', 'share-row');
          subHead.appendChild(el('strong', '', 'Subscription Portal URL'));
          var copySubBtn = el('button', 'btn btn-sm btn-primary', 'Copy /sub/ URL');
          copySubBtn.type = 'button';
          copySubBtn.addEventListener('click', function () {
            copyText(data.sub_url, 'Copied /sub/ URL');
          });
          subHead.appendChild(copySubBtn);
          subBox.appendChild(subHead);
          subBox.appendChild(el('div', 'share-uri', data.sub_url));
          body.appendChild(subBox);
        }

        if (data.vless_uris && data.vless_uris.length) {
          var allBox = el('div', 'share-box');
          var allHead = el('div', 'share-row');
          allHead.appendChild(el('strong', '', 'VLESS Links (' + data.vless_uris.length + ')'));
          var copyAllBtn = el('button', 'btn btn-sm btn-primary', 'Copy VLESS URIs');
          copyAllBtn.type = 'button';
          copyAllBtn.addEventListener('click', function () {
            copyText(data.vless_uris.join('\n'), 'Copied VLESS URIs');
          });
          allHead.appendChild(copyAllBtn);
          allBox.appendChild(allHead);
          allBox.appendChild(el('div', 'share-uri', data.vless_uris.join('\n')));
          body.appendChild(allBox);
        }

        var qrGrid = el('div', 'qr-grid');
        if (isSafeSVGDataURI(data.sub_qr_data_uri)) {
          var subCard = el('div', 'qr-card');
          subCard.appendChild(el('strong', '', 'Subscription Page QR'));
          var subImg = el('img', 'qr-img');
          subImg.setAttribute('src', data.sub_qr_data_uri);
          subImg.setAttribute('alt', 'Subscription QR for ' + username);
          subCard.appendChild(subImg);
          qrGrid.appendChild(subCard);
        }

        var vqrs = data.vless_qrs || [];
        for (var i = 0; i < vqrs.length; i++) {
          (function (item) {
            if (!isSafeSVGDataURI(item.qr_data_uri)) return;
            var card = el('div', 'qr-card');
            card.appendChild(el('strong', '', item.label || item.transport || 'VLESS'));
            var img = el('img', 'qr-img');
            img.setAttribute('src', item.qr_data_uri);
            img.setAttribute('alt', 'VLESS QR ' + (item.label || ''));
            card.appendChild(img);
            var cBtn = el('button', 'btn btn-sm btn-subtle', 'Copy URI');
            cBtn.type = 'button';
            cBtn.addEventListener('click', function () {
              copyText(item.uri, 'Copied ' + (item.label || 'VLESS') + ' URI');
            });
            card.appendChild(cBtn);
            qrGrid.appendChild(card);
          })(vqrs[i]);
        }

        if (qrGrid.firstChild) {
          body.appendChild(qrGrid);
        } else if (!data.sub_url && (!data.vless_uris || !data.vless_uris.length)) {
          body.appendChild(el('div', 'empty-box', 'Configure portal.public_host to enable share links and QR codes.'));
        }
      })
      .catch(function (err) {
        clearNode(body);
        if (body) body.appendChild(el('div', 'empty-box', 'QR load failed: ' + err.message));
      });
  }

  /* Edit User Modal, Subscriber Info Modal & Row Actions */
  function findUserInState(username) {
    var all = state.allUsers || [];
    for (var i = 0; i < all.length; i++) {
      if (all[i].username === username) return all[i];
    }
    for (var j = 0; j < state.users.length; j++) {
      if (state.users[j].username === username) return state.users[j];
    }
    return null;
  }

  function upsertUserInState(updated) {
    if (!updated || !updated.username) return;
    var found = false;
    for (var i = 0; i < state.allUsers.length; i++) {
      if (state.allUsers[i].username === updated.username) {
        state.allUsers[i] = updated;
        found = true;
        break;
      }
    }
    if (!found) state.allUsers.push(updated);
    renderUsersTable();
  }

  function makeInfoItem(label, valueNode, fullWidth) {
    var item = el('div', 'uinfo-item' + (fullWidth ? ' is-full' : ''));
    item.appendChild(el('span', 'uinfo-lbl', label));
    if (typeof valueNode === 'string') {
      item.appendChild(el('div', 'uinfo-val', valueNode));
    } else if (valueNode) {
      item.appendChild(valueNode);
    }
    return item;
  }

  function makeCopyIconBtn(value, toastMsg, ariaLabel) {
    var btn = el('button', 'uinfo-copy-btn');
    btn.type = 'button';
    btn.setAttribute('title', 'Copy');
    btn.setAttribute('aria-label', ariaLabel || 'Copy to clipboard');
    btn.appendChild(makeActionSVG('copy'));
    btn.addEventListener('click', function () {
      copyText(value, toastMsg);
    });
    return btn;
  }

  function makeCredBlock(label, value, copyToast, extraBtn) {
    var block = el('div', 'uinfo-cred-block');
    block.appendChild(el('span', 'uinfo-lbl', label));
    var row = el('div', 'uinfo-cred-row');
    row.appendChild(el('span', 'uinfo-cred-val', value || '—'));
    var acts = el('div', 'uinfo-cred-actions');
    if (value) {
      acts.appendChild(makeCopyIconBtn(value, copyToast, 'Copy ' + label));
    }
    if (extraBtn) acts.appendChild(extraBtn);
    row.appendChild(acts);
    block.appendChild(row);
    return block;
  }

  function refreshAndReopenUserInfo(username) {
    var enc = encodeURIComponent(username);
    return apiFetch('/api/v1/users/' + enc)
      .then(function (fresh) {
        upsertUserInState(fresh);
        openUserInfoModal(username, fresh);
        return fresh;
      })
      .catch(function () {
        loadUsers().then(function () {
          var fallback = findUserInState(username);
          if (fallback) openUserInfoModal(username, fallback);
        });
      });
  }

  function renderUserInfoModal(u) {
    if (!u) return;
    setText('uinfo-title', 'Subscriber Information — ' + u.username);

    var headPills = byId('uinfo-head-pills');
    clearNode(headPills);
    if (headPills) {
      headPills.appendChild(buildOnlinePill(u));
      headPills.appendChild(el('span', 'pill ' + (u.locked ? 'pill-danger' : 'pill-accent'), u.locked ? 'Locked' : 'Enabled'));
    }

    var body = byId('uinfo-body');
    clearNode(body);
    if (!body) return;

    // 1. Status & Presence
    var secStatus = el('div', 'uinfo-section');
    secStatus.appendChild(el('h3', 'uinfo-sec-title', 'Status & Presence'));
    var statusGrid = el('div', 'uinfo-grid');

    var stateVal = el('div', 'uinfo-val');
    stateVal.appendChild(el('span', 'pill ' + (u.locked ? 'pill-danger' : 'pill-accent'), u.locked ? 'Locked' : 'Enabled'));
    stateVal.appendChild(el('span', 'pill ' + statusToneClass(u.status), u.status || 'active'));
    statusGrid.appendChild(makeInfoItem('Account State', stateVal));

    var presVal = el('div', 'uinfo-val');
    presVal.appendChild(buildOnlinePill(u));
    if (Number(u.active_streams || 0) > 0) {
      presVal.appendChild(el('span', 'pill pill-mono', u.active_streams + ' streams'));
    }
    statusGrid.appendChild(makeInfoItem('Presence & Devices', presVal));

    if (u.last_connected_at) {
      statusGrid.appendChild(makeInfoItem('Last Seen', el('div', 'uinfo-val mono-num', formatShortTime(u.last_connected_at))));
    }
    if (u.last_client_ip) {
      statusGrid.appendChild(makeInfoItem('Last Client IP', el('div', 'uinfo-val mono-num', u.last_client_ip)));
    }
    secStatus.appendChild(statusGrid);
    body.appendChild(secStatus);

    // 2. Organization
    var secOrg = el('div', 'uinfo-section');
    secOrg.appendChild(el('h3', 'uinfo-sec-title', 'Organization'));
    var orgGrid = el('div', 'uinfo-grid');

    var grpVal = el('div', 'uinfo-val');
    if (u.group_name) {
      grpVal.appendChild(el('span', 'pill pill-accent', u.group_name));
    } else {
      grpVal.appendChild(el('span', 'cell-muted', '—'));
    }
    orgGrid.appendChild(makeInfoItem('Group', grpVal));

    var expVal = el('div', 'uinfo-val');
    expVal.appendChild(buildExpiryBadge(u));
    if (u.expires_at) {
      expVal.appendChild(el('span', 'field-hint mono-num', formatShortTime(u.expires_at)));
    }
    orgGrid.appendChild(makeInfoItem('Expiry', expVal));

    orgGrid.appendChild(makeInfoItem('Created At', el('div', 'uinfo-val mono-num', formatShortTime(u.created_at))));
    orgGrid.appendChild(makeInfoItem('Updated At', el('div', 'uinfo-val mono-num', formatShortTime(u.updated_at))));
    orgGrid.appendChild(makeInfoItem('Note', el('div', 'uinfo-note-val', u.note || '—'), true));

    secOrg.appendChild(orgGrid);
    body.appendChild(secOrg);

    // 3. Protocols & Traffic
    var secTraffic = el('div', 'uinfo-section');
    secTraffic.appendChild(el('h3', 'uinfo-sec-title', 'Protocols & Traffic'));
    var trafficGrid = el('div', 'uinfo-grid');

    var protoVal = el('div', 'uinfo-val');
    var protos = u.protocols || ['ssh'];
    for (var p = 0; p < protos.length; p++) {
      protoVal.appendChild(el('span', protoPillClass(protos[p]), String(protos[p]).toUpperCase().replace('_', '-')));
    }
    trafficGrid.appendChild(makeInfoItem('Protocols', protoVal));

    var maxDevText = Number(u.max_devices || 0) > 0 ? String(u.max_devices) : 'Unlimited';
    trafficGrid.appendChild(makeInfoItem('Max Concurrent Devices', el('div', 'uinfo-val mono-num', maxDevText)));

    var used = userEffectiveUsed(u);
    var quota = Number(u.quota_bytes || 0);
    var upTotal = Number(u.used_up_bytes || 0) + Number(u.pending_up_bytes || 0);
    var dnTotal = Number(u.used_down_bytes || 0) + Number(u.pending_down_bytes || 0);

    var usageWrap = el('div', 'uinfo-item is-full');
    usageWrap.appendChild(el('span', 'uinfo-lbl', 'Traffic Usage'));
    var usageRow = el('div', 'uinfo-val');
    usageRow.appendChild(el('span', 'mono-num', formatBytes(used) + ' / ' + (quota > 0 ? formatBytes(quota) : '∞')));
    usageRow.appendChild(el('span', 'field-hint', 'Remaining:'));
    usageRow.appendChild(buildRemainingPill(u));
    usageWrap.appendChild(usageRow);
    usageWrap.appendChild(buildTrafficProgressSVG(used, quota, 'uinfo-traffic-bar'));
    trafficGrid.appendChild(usageWrap);

    var breakdownVal = el('div', 'uinfo-val mono-num', '↑ ' + formatBytes(upTotal) + '  ·  ↓ ' + formatBytes(dnTotal));
    trafficGrid.appendChild(makeInfoItem('Upload / Download', breakdownVal));

    var upBps = Number(u.live_up_bps || 0);
    var dnBps = Number(u.live_down_bps || 0);
    var speedVal = (upBps > 0 || dnBps > 0)
      ? el('div', 'uinfo-val mono-num', '↑ ' + formatBPS(upBps) + '  ·  ↓ ' + formatBPS(dnBps))
      : el('div', 'uinfo-val cell-muted', '—');
    trafficGrid.appendChild(makeInfoItem('Live Speed', speedVal));

    secTraffic.appendChild(trafficGrid);
    body.appendChild(secTraffic);

    // 4. Credentials & Token Management
    var secCred = el('div', 'uinfo-section');
    secCred.appendChild(el('h3', 'uinfo-sec-title', 'Credentials & Token Management'));
    var credList = el('div', 'uinfo-cred-list');

    var rotUUIDBtn = el('button', 'btn btn-subtle btn-sm', 'Rotate UUID');
    rotUUIDBtn.type = 'button';
    rotUUIDBtn.addEventListener('click', function () {
      handleUserRowAction('rotate-uuid', u.username, null, true);
    });
    credList.appendChild(makeCredBlock('UUID', u.uuid || '', 'Copied UUID', rotUUIDBtn));

    var subDisplay = u.sub_url || u.sub_token || '';
    var subLabel = u.sub_url ? 'Subscription Portal Link' : 'Subscription Token';
    var subToast = u.sub_url ? 'Copied subscription URL' : 'Copied subscription token';
    var rotTokBtn = el('button', 'btn btn-subtle btn-sm', 'Rotate Token');
    rotTokBtn.type = 'button';
    rotTokBtn.addEventListener('click', function () {
      handleUserRowAction('rotate-token', u.username, null, true);
    });
    credList.appendChild(makeCredBlock(subLabel, subDisplay, subToast, rotTokBtn));

    if (protos.indexOf('ssh') !== -1) {
      credList.appendChild(makeCredBlock('SSH Username', u.username, 'Copied SSH username', null));
    }

    secCred.appendChild(credList);
    body.appendChild(secCred);

    // Footer Quick Actions
    var kickBtn = byId('uinfo-kick-btn');
    var resetBtn = byId('uinfo-reset-btn');
    var editBtn = byId('uinfo-edit-btn');
    var qrBtn = byId('uinfo-qr-btn');

    var activeSessions = Number(u.active_sessions || 0);
    var activeDevices = Number(u.active_devices || 0);
    var hasActive = activeSessions > 0 || activeDevices > 0;
    if (kickBtn) {
      kickBtn.disabled = !hasActive;
      kickBtn.setAttribute('data-username', u.username);
      kickBtn.setAttribute('title', hasActive
        ? ('Disconnect ' + (activeSessions || activeDevices) + ' active session(s)')
        : 'No active sessions to kick');
    }
    if (resetBtn) resetBtn.setAttribute('data-username', u.username);
    if (editBtn) editBtn.setAttribute('data-username', u.username);
    if (qrBtn) qrBtn.setAttribute('data-username', u.username);
  }

  function openUserInfoModal(username, prefetched) {
    var u = prefetched || findUserInState(username);
    if (!u) return;
    openModal('modal-user-info');
    state.infoUsername = u.username;
    renderUserInfoModal(u);

    // Background fetch to ensure live metrics and timestamps are current.
    if (!prefetched) {
      apiFetch('/api/v1/users/' + encodeURIComponent(u.username))
        .then(function (fresh) {
          upsertUserInState(fresh);
          if (state.infoUsername === u.username) {
            renderUserInfoModal(fresh);
          }
        })
        .catch(function () {});
    }
  }

  function openEditUserModal(u) {
    if (!u) return;
    var pendingFirstUse = Boolean(u.start_after_first_use && !u.expires_at);
    state.editPendingFirstUse = pendingFirstUse;
    setText('eu-title', 'Edit User — ' + u.username);
    byId('eu-username').value = u.username;
    var protos = u.protocols || ['ssh'];
    byId('eu-proto-ssh').checked = protos.indexOf('ssh') !== -1;
    byId('eu-proto-vtcp').checked = protos.indexOf('vless_tcp') !== -1;
    byId('eu-proto-vws').checked = protos.indexOf('vless_ws') !== -1;
    byId('eu-password').value = '';
    byId('eu-group').value = u.group_name || '';
    byId('eu-quota-gb').value = u.quota_bytes > 0 ? Number((u.quota_bytes / GiB).toFixed(2)) : 0;
    byId('eu-max-devices').value = u.max_devices || 1;
    byId('eu-expiry-days').value = (pendingFirstUse && u.expiry_days > 0) ? String(u.expiry_days) : '';
    byId('eu-first-use').checked = pendingFirstUse;
    byId('eu-clear-expiry').checked = false;
    byId('eu-locked').checked = Boolean(u.locked);
    byId('eu-note').value = u.note || '';
    openModal('modal-edit-user');
  }

  function submitEditUser(ev) {
    ev.preventDefault();
    var username = byId('eu-username').value;
    var protos = [];
    if (byId('eu-proto-ssh').checked) protos.push('ssh');
    if (byId('eu-proto-vtcp').checked) protos.push('vless_tcp');
    if (byId('eu-proto-vws').checked) protos.push('vless_ws');
    if (!protos.length) {
      showToast('Select at least one protocol.', true);
      return;
    }

    var quotaGB = Math.max(0, Number(byId('eu-quota-gb').value || 0));
    var maxDev = Math.max(1, parseInt(byId('eu-max-devices').value || '1', 10));
    var firstUse = Boolean(byId('eu-first-use').checked);
    var clearExp = Boolean(byId('eu-clear-expiry').checked);
    var rawDays = byId('eu-expiry-days').value.trim();

    if (rawDays === '' && !clearExp) {
      if (firstUse && !state.editPendingFirstUse) {
        showToast('Enter expiry days (> 0) to enable start-after-first-use.', true);
        return;
      }
    }

    var patch = {
      protocols: protos,
      group_name: byId('eu-group').value.trim(),
      quota_bytes: Math.round(quotaGB * GiB),
      max_devices: maxDev,
      locked: Boolean(byId('eu-locked').checked),
      note: byId('eu-note').value.trim()
    };
    var newPass = byId('eu-password').value;
    if (newPass) patch.password = newPass;

    if (clearExp) {
      patch.clear_expiry = true;
      patch.start_after_first_use = false;
      patch.expiry_days = 0;
    } else if (rawDays !== '') {
      var daysNum = Math.max(0, parseInt(rawDays, 10) || 0);
      if (firstUse) {
        if (daysNum <= 0) {
          showToast('Enter expiry days (> 0) to enable start-after-first-use.', true);
          return;
        }
        patch.start_after_first_use = true;
        patch.expiry_days = daysNum;
        patch.clear_expiry = true;
      } else if (daysNum > 0) {
        patch.expires_at = new Date(Date.now() + daysNum * 86400000).toISOString();
        patch.start_after_first_use = false;
        patch.expiry_days = 0;
      } else {
        patch.clear_expiry = true;
        patch.start_after_first_use = false;
        patch.expiry_days = 0;
      }
    }

    var btn = byId('eu-submit-btn');
    if (btn) btn.disabled = true;
    apiFetch('/api/v1/users/' + encodeURIComponent(username), { method: 'PATCH', body: patch })
      .then(function () {
        showToast('Saved changes for ' + username, false);
        closeModals();
        loadGroups();
        loadUsers();
      })
      .catch(function (err) {
        showToast('Update failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  function handleUserRowAction(action, username, triggerEl, fromInfoModal) {
    var u = findUserInState(username);
    var enc = encodeURIComponent(username);
    if (action === 'qr') {
      openUserQRModal(username, '');
    } else if (action === 'info') {
      openUserInfoModal(username, null);
    } else if (action === 'edit') {
      openEditUserModal(u);
    } else if (action === 'toggle-lock' && u) {
      if (triggerEl) {
        if (triggerEl.disabled) return;
        triggerEl.disabled = true;
        triggerEl.classList.add('is-busy');
      }
      var nextLocked = !u.locked;
      apiFetch('/api/v1/users/' + enc, { method: 'PATCH', body: { locked: nextLocked } })
        .then(function (updated) {
          showToast((nextLocked ? 'Locked ' : 'Enabled ') + username, false);
          if (updated && updated.username) {
            upsertUserInState(updated);
          } else {
            loadUsers();
          }
        })
        .catch(function (err) {
          showToast(err.message, true);
          if (triggerEl) {
            triggerEl.disabled = false;
            triggerEl.classList.remove('is-busy');
          }
        });
    } else if (action === 'kick') {
      askConfirm('Kick Active Sessions', 'Disconnect all active sessions for "' + username + '" right now?', function () {
        apiFetch('/api/v1/users/' + enc + '/kick', { method: 'POST' })
          .then(function (r) {
            showToast('Kicked ' + (r.kicked || 0) + ' active session(s) for ' + username, false);
            if (fromInfoModal) {
              refreshAndReopenUserInfo(username);
            } else {
              closeModals();
              loadUsers();
            }
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'reset-quota') {
      askConfirm('Reset Traffic Usage', 'Reset persisted and live traffic counters for "' + username + '" to 0 B?', function () {
        apiFetch('/api/v1/users/' + enc + '/reset-quota', { method: 'POST' })
          .then(function () {
            showToast('Reset usage for ' + username, false);
            if (fromInfoModal) {
              refreshAndReopenUserInfo(username);
            } else {
              closeModals();
              loadUsers();
            }
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'rotate-token') {
      askConfirm('Rotate Subscription Token', 'Issue a new /sub/ URL for "' + username + '"? Existing subscription links will stop working.', function () {
        apiFetch('/api/v1/users/' + enc + '/rotate-token', { method: 'POST' })
          .then(function () {
            showToast('Rotated /sub/ token for ' + username, false);
            if (fromInfoModal) {
              refreshAndReopenUserInfo(username);
            } else {
              loadUsers();
              openUserQRModal(username, '');
            }
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'rotate-uuid') {
      askConfirm('Rotate VLESS UUID', 'Generate a new VLESS UUID and disconnect active VLESS streams for "' + username + '"?', function () {
        apiFetch('/api/v1/users/' + enc + '/rotate-uuid', { method: 'POST' })
          .then(function () {
            showToast('Rotated VLESS UUID for ' + username, false);
            if (fromInfoModal) {
              refreshAndReopenUserInfo(username);
            } else {
              loadUsers();
              openUserQRModal(username, '');
            }
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'delete') {
      askConfirm('Delete Subscriber', 'Permanently delete "' + username + '" and disconnect any active sessions?', function () {
        apiFetch('/api/v1/users/' + enc, { method: 'DELETE' })
          .then(function () {
            showToast('Deleted ' + username, false);
            closeModals();
            loadGroups();
            loadUsers();
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    }
  }

  /* 3. LIVE SESSIONS VIEW */
  function renderLiveSessions() {
    var wrap = byId('sessions-table-wrap');
    clearNode(wrap);
    if (!wrap) return;
    setText('nav-sessions-count', state.sessions.length);

    var q = state.sessFilter.q.toLowerCase();
    var pf = state.sessFilter.proto.toLowerCase();
    var filtered = [];
    for (var i = 0; i < state.sessions.length; i++) {
      var s = state.sessions[i];
      var proto = String(s.proto || 'ssh').toLowerCase();
      if (pf && proto !== pf) continue;
      if (q) {
        var hay = (String(s.username || '') + ' ' + String(s.client_ip || '') + ' ' + String(s.id || '')).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      filtered.push(s);
    }

    if (!filtered.length) {
      wrap.appendChild(el('div', 'empty-box', state.sessions.length ? 'No active sessions match the filter.' : 'No active client sessions right now.'));
      return;
    }

    var tbl = el('table', 'data-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Session ID', 'Username', 'Client IP', 'Protocol', 'Session Traffic', 'Duration', 'Action'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    var nowMs = Date.now();
    for (var j = 0; j < filtered.length; j++) {
      var row = filtered[j];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono-num', '#' + row.id));
      tr.appendChild(el('td', 'mono-num', row.username));
      tr.appendChild(el('td', 'mono-num', row.client_ip || '—'));
      var tdP = el('td');
      tdP.appendChild(el('span', protoPillClass(row.proto), String(row.proto || 'ssh').toUpperCase().replace('_', '-')));
      tr.appendChild(tdP);
      tr.appendChild(el('td', 'mono-num', '↑' + formatBytes(row.up_bytes) + ' · ↓' + formatBytes(row.down_bytes)));
      var connMs = new Date(row.connected_at).getTime();
      var durSec = isNaN(connMs) ? 0 : Math.max(0, Math.floor((nowMs - connMs) / 1000));
      tr.appendChild(el('td', 'mono-num', formatDuration(durSec)));

      var tdKick = el('td');
      var kBtn = el('button', 'btn btn-sm btn-danger', 'Kick');
      kBtn.type = 'button';
      kBtn.setAttribute('data-kick-sess', String(row.id));
      tdKick.appendChild(kBtn);
      tr.appendChild(tdKick);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadLiveSessions() {
    apiFetch('/api/v1/sessions')
      .then(function (data) {
        state.sessions = (data && data.sessions) ? data.sessions : [];
        renderLiveSessions();
      })
      .catch(function () {});
  }

  /* 4. LOGS & AUDIT VIEW */
  function renderDaemonLogs() {
    var list = byId('daemon-logs-list');
    clearNode(list);
    if (!list) return;

    var lvlFilter = state.daemonFilter.level.toUpperCase();
    var q = state.daemonFilter.q.toLowerCase();
    var rows = [];
    for (var i = state.daemonLogs.length - 1; i >= 0; i--) {
      var entry = state.daemonLogs[i];
      var lvl = String(entry.level || 'INFO').toUpperCase();
      if (lvlFilter && lvl !== lvlFilter) continue;
      var attrStr = entry.attrs ? JSON.stringify(entry.attrs) : '';
      if (q && (String(entry.msg || '') + ' ' + attrStr).toLowerCase().indexOf(q) === -1) continue;
      rows.push({ entry: entry, lvl: lvl, attrStr: attrStr });
    }

    if (!rows.length) {
      list.appendChild(el('div', 'empty-box', 'No daemon log entries match the current filter.'));
      return;
    }

    for (var j = 0; j < rows.length; j++) {
      var item = rows[j];
      var r = el('div', 'log-row');
      r.appendChild(el('span', 'log-ts', formatShortTime(item.entry.time)));
      var lvlCls = 'pill pill-mono ' + (item.lvl === 'ERROR' ? 'pill-danger' : (item.lvl === 'WARN' ? 'pill-warn' : 'pill-ok'));
      var lvlWrap = el('span');
      lvlWrap.appendChild(el('span', lvlCls, item.lvl));
      r.appendChild(lvlWrap);
      var msgNode = el('div', 'log-msg', item.entry.msg || '');
      if (item.attrStr && item.attrStr !== '{}') {
        msgNode.appendChild(el('span', 'log-attrs', item.attrStr));
      }
      r.appendChild(msgNode);
      list.appendChild(r);
    }
  }

  function renderAuditLogs() {
    var wrap = byId('audit-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    var q = state.auditFilter.q.toLowerCase();
    var filtered = [];
    for (var i = 0; i < state.auditLogs.length; i++) {
      var a = state.auditLogs[i];
      if (q) {
        var hay = (String(a.event || '') + ' ' + String(a.username || '') + ' ' + String(a.client_ip || '') + ' ' + String(a.detail || '')).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      filtered.push(a);
    }

    if (!filtered.length) {
      wrap.appendChild(el('div', 'empty-box', 'No audit events match the current filter.'));
      return;
    }

    var tbl = el('table', 'data-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Timestamp (UTC)', 'Event', 'Username', 'Client IP', 'Detail'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var j = 0; j < filtered.length; j++) {
      var row = filtered[j];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono-num', formatShortTime(row.ts)));
      var tdEv = el('td');
      tdEv.appendChild(el('span', 'pill pill-mono pill-accent', row.event || ''));
      tr.appendChild(tdEv);
      tr.appendChild(el('td', 'mono-num', row.username || '—'));
      tr.appendChild(el('td', 'mono-num', row.client_ip || 'local'));
      tr.appendChild(el('td', 'mono-num', row.detail || ''));
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadDaemonLogs() {
    apiFetch('/api/v1/logs?limit=200')
      .then(function (data) {
        state.daemonLogs = (data && data.logs) ? data.logs : [];
        renderDaemonLogs();
      })
      .catch(function (err) { showToast('Logs load failed: ' + err.message, true); });
  }

  function loadAuditLogs() {
    var path = '/api/v1/audit?limit=200';
    if (state.auditFilter.username) {
      path += '&username=' + encodeURIComponent(state.auditFilter.username);
    }
    apiFetch(path)
      .then(function (data) {
        state.auditLogs = (data && data.audit_logs) ? data.audit_logs : [];
        renderAuditLogs();
      })
      .catch(function (err) { showToast('Audit load failed: ' + err.message, true); });
  }

  function loadActiveLogsTab() {
    if (state.logTab === 'audit') loadAuditLogs();
    else loadDaemonLogs();
  }

  /* 5. SETTINGS & SECURITY VIEW */
  function loadPortalBranding() {
    apiFetch('/api/settings/portal')
      .then(function (data) {
        byId('portal-title-input').value = data.title_override || '';
        byId('portal-notice-input').value = data.notice_override || '';
        var hint = 'Config default: ' + (data.default_title || 'VexTunnel');
        if (data.public_host) hint += ' · Public host: ' + data.public_host;
        setText('portal-default-hint', hint);
      })
      .catch(function () {});
  }

  function loadAdminSessions() {
    apiFetch('/api/auth/sessions')
      .then(function (data) {
        var wrap = byId('admin-sessions-wrap');
        clearNode(wrap);
        if (!wrap) return;
        var list = (data && data.sessions) ? data.sessions : [];
        if (!list.length) {
          wrap.appendChild(el('div', 'empty-box', 'No active sessions found.'));
          return;
        }
        var tbl = el('table', 'data-table');
        var thead = el('thead');
        var hr = el('tr');
        var cols = ['Session', 'Client IP', 'Browser / User-Agent', 'Created', 'Expires', 'Action'];
        for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        var tbody = el('tbody');
        for (var i = 0; i < list.length; i++) {
          var s = list[i];
          var tr = el('tr');
          var tdId = el('td');
          tdId.appendChild(el('span', 'mono-num', s.id));
          if (s.current) {
            tdId.appendChild(document.createTextNode(' '));
            tdId.appendChild(el('span', 'pill pill-ok', 'Current'));
          }
          tr.appendChild(tdId);
          tr.appendChild(el('td', 'mono-num', s.ip || '—'));
          tr.appendChild(el('td', '', s.user_agent || '—'));
          tr.appendChild(el('td', 'mono-num', formatShortTime(s.created_at)));
          tr.appendChild(el('td', 'mono-num', formatShortTime(s.expires_at)));
          var tdAct = el('td');
          var rBtn = el('button', 'btn btn-sm ' + (s.current ? 'btn-subtle' : 'btn-danger'), s.current ? 'Sign out' : 'Revoke');
          rBtn.type = 'button';
          rBtn.setAttribute('data-revoke-admin-sess', s.id);
          rBtn.setAttribute('data-is-current', s.current ? '1' : '0');
          tdAct.appendChild(rBtn);
          tr.appendChild(tdAct);
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
      })
      .catch(function (err) { showToast(err.message, true); });
  }

  /* Event Wiring */
  function bindEvents() {
    setText('admin-username-label', state.username);
    var opChip = byId('rail-operator-chip');
    if (opChip) opChip.setAttribute('title', 'Signed in as ' + state.username);
    applySidebarState();

    var sidebarToggleBtn = byId('sidebar-toggle-btn');
    if (sidebarToggleBtn) sidebarToggleBtn.addEventListener('click', toggleSidebar);
    byId('theme-toggle-btn').addEventListener('click', toggleTheme);
    var ovRefreshBtn = byId('ov-refresh-btn');
    if (ovRefreshBtn) ovRefreshBtn.addEventListener('click', refreshActiveView);
    byId('logout-btn').addEventListener('click', doLogout);

    byId('privacy-mask-btn').addEventListener('click', function () {
      state.privacyMasked = !state.privacyMasked;
      try { localStorage.setItem('vt-privacy-mask', state.privacyMasked ? '1' : '0'); } catch (e) {}
      renderEndpointsCard();
    });

    byId('ov-act-new-user').addEventListener('click', openCreateUserModal);
    byId('ov-act-backup').addEventListener('click', function () { createSQLiteBackup(this); });

    document.addEventListener('visibilitychange', restartPoller);

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') closeModals();
    });

    document.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) return;

      var speedBtn = t.closest('[data-speed-mode]');
      if (speedBtn) {
        state.speedMode = speedBtn.getAttribute('data-speed-mode') === 'nic' ? 'nic' : 'tunnel';
        renderSpeedCard();
        return;
      }

      var navBtn = t.closest('[data-nav]');
      if (navBtn) {
        switchView(navBtn.getAttribute('data-nav'));
        return;
      }

      var jumpTile = t.closest('[data-jump-status]');
      if (jumpTile) {
        state.userFilter.status = normalizeUserStatusFilter(jumpTile.getAttribute('data-jump-status') || '');
        state.usersOffset = 0;
        syncStatusChipUI();
        switchView('users');
        return;
      }

      if (t.id === 'modal-backdrop' || t.closest('[data-close-modal]')) {
        closeModals();
        return;
      }

      var presetBtn = t.closest('[data-create-preset]');
      if (presetBtn) {
        applyCreatePreset(presetBtn.getAttribute('data-create-preset'));
        return;
      }

      var cuQuota = t.closest('[data-cu-quota]');
      if (cuQuota) {
        byId('cu-quota-gb').value = cuQuota.getAttribute('data-cu-quota');
        var qBtns = document.querySelectorAll('[data-cu-quota]');
        for (var i = 0; i < qBtns.length; i++) qBtns[i].classList.toggle('is-active', qBtns[i] === cuQuota);
        return;
      }

      var euQuota = t.closest('[data-eu-quota]');
      if (euQuota) {
        byId('eu-quota-gb').value = euQuota.getAttribute('data-eu-quota');
        return;
      }

      var cuDays = t.closest('[data-cu-days]');
      if (cuDays) {
        var dVal = cuDays.getAttribute('data-cu-days');
        byId('cu-expiry-days').value = dVal;
        if (dVal === '0') byId('cu-first-use').checked = false;
        var dBtns = document.querySelectorAll('[data-cu-days]');
        for (var d = 0; d < dBtns.length; d++) dBtns[d].classList.toggle('is-active', dBtns[d] === cuDays);
        return;
      }

      var stChip = t.closest('[data-user-status]');
      if (stChip) {
        state.userFilter.status = normalizeUserStatusFilter(stChip.getAttribute('data-user-status') || '');
        state.usersOffset = 0;
        syncStatusChipUI();
        renderUsersTable();
        return;
      }

      var userAct = t.closest('[data-user-act]');
      if (userAct) {
        handleUserRowAction(userAct.getAttribute('data-user-act'), userAct.getAttribute('data-username'), userAct, false);
        return;
      }

      var sessChip = t.closest('[data-sess-proto]');
      if (sessChip) {
        state.sessFilter.proto = sessChip.getAttribute('data-sess-proto') || '';
        var sChips = document.querySelectorAll('[data-sess-proto]');
        for (var s = 0; s < sChips.length; s++) sChips[s].classList.toggle('is-active', sChips[s] === sessChip);
        renderLiveSessions();
        return;
      }

      var kickSess = t.closest('[data-kick-sess]');
      if (kickSess) {
        var sid = kickSess.getAttribute('data-kick-sess');
        apiFetch('/api/v1/sessions/' + encodeURIComponent(sid), { method: 'DELETE' })
          .then(function () {
            showToast('Disconnected session #' + sid, false);
            loadLiveSessions();
          })
          .catch(function (err) { showToast(err.message, true); });
        return;
      }

      var logTabBtn = t.closest('[data-log-tab]');
      if (logTabBtn) {
        state.logTab = logTabBtn.getAttribute('data-log-tab');
        var tBtns = document.querySelectorAll('[data-log-tab]');
        for (var lt = 0; lt < tBtns.length; lt++) tBtns[lt].classList.toggle('is-active', tBtns[lt] === logTabBtn);
        byId('panel-logs-daemon').classList.toggle('is-hidden', state.logTab !== 'daemon');
        byId('panel-logs-audit').classList.toggle('is-hidden', state.logTab !== 'audit');
        loadActiveLogsTab();
        return;
      }

      var lvlChip = t.closest('[data-log-level]');
      if (lvlChip) {
        state.daemonFilter.level = lvlChip.getAttribute('data-log-level') || '';
        var lChips = document.querySelectorAll('[data-log-level]');
        for (var lc = 0; lc < lChips.length; lc++) lChips[lc].classList.toggle('is-active', lChips[lc] === lvlChip);
        renderDaemonLogs();
        return;
      }

      var revokeBtn = t.closest('[data-revoke-admin-sess]');
      if (revokeBtn) {
        var adminSid = revokeBtn.getAttribute('data-revoke-admin-sess');
        var isCur = revokeBtn.getAttribute('data-is-current') === '1';
        apiFetch('/api/auth/sessions/' + encodeURIComponent(adminSid), { method: 'DELETE' })
          .then(function () {
            if (isCur) {
              window.location.replace(basePrefix + '/');
              return;
            }
            showToast('Revoked session ' + adminSid, false);
            loadAdminSessions();
          })
          .catch(function (err) { showToast(err.message, true); });
      }
    });

    byId('users-refresh-btn').addEventListener('click', triggerUsersRefresh);
    byId('open-create-user-btn').addEventListener('click', openCreateUserModal);
    byId('uinfo-kick-btn').addEventListener('click', function () {
      var uname = this.getAttribute('data-username');
      if (uname && !this.disabled) handleUserRowAction('kick', uname, this, true);
    });
    byId('uinfo-reset-btn').addEventListener('click', function () {
      var uname = this.getAttribute('data-username');
      if (uname) handleUserRowAction('reset-quota', uname, this, true);
    });
    byId('uinfo-edit-btn').addEventListener('click', function () {
      var uname = this.getAttribute('data-username');
      if (uname) openEditUserModal(findUserInState(uname));
    });
    byId('uinfo-qr-btn').addEventListener('click', function () {
      var uname = this.getAttribute('data-username');
      if (uname) openUserQRModal(uname, '');
    });
    byId('cu-proto-ssh').addEventListener('change', syncCreatePasswordVisibility);
    byId('cu-gen-pass-btn').addEventListener('click', function () {
      byId('cu-password').value = generateCSPRNGPassword(16);
    });
    byId('eu-gen-pass-btn').addEventListener('click', function () {
      byId('eu-password').value = generateCSPRNGPassword(16);
    });
    byId('create-user-form').addEventListener('submit', submitCreateUser);
    byId('edit-user-form').addEventListener('submit', submitEditUser);
    byId('confirm-accept-btn').addEventListener('click', function () {
      if (typeof state.confirmFn === 'function') state.confirmFn();
    });

    byId('users-search-input').addEventListener('input', function () {
      var val = this.value.trim();
      if (state.searchTimer) clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(function () {
        state.userFilter.q = val;
        state.usersOffset = 0;
        renderUsersTable();
      }, 180);
    });

    byId('users-group-select').addEventListener('change', function () {
      state.userFilter.group = this.value;
      state.usersOffset = 0;
      renderUsersTable();
    });

    byId('users-proto-select').addEventListener('change', function () {
      state.userFilter.protocol = this.value;
      state.usersOffset = 0;
      renderUsersTable();
    });

    byId('users-sort-select').addEventListener('change', function () {
      state.userFilter.sort = this.value || 'newest';
      state.usersOffset = 0;
      renderUsersTable();
    });

    byId('users-prev-btn').addEventListener('click', function () {
      if (state.usersOffset >= PAGE_LIMIT) {
        state.usersOffset -= PAGE_LIMIT;
        renderUsersTable();
      }
    });
    byId('users-next-btn').addEventListener('click', function () {
      if (state.usersOffset + PAGE_LIMIT < state.usersTotal) {
        state.usersOffset += PAGE_LIMIT;
        renderUsersTable();
      }
    });

    byId('sessions-refresh-btn').addEventListener('click', loadLiveSessions);
    byId('sessions-filter-input').addEventListener('input', function () {
      state.sessFilter.q = this.value.trim();
      renderLiveSessions();
    });

    byId('logs-refresh-btn').addEventListener('click', loadActiveLogsTab);
    byId('daemon-logs-search').addEventListener('input', function () {
      state.daemonFilter.q = this.value.trim();
      renderDaemonLogs();
    });
    byId('audit-search-input').addEventListener('input', function () {
      state.auditFilter.q = this.value.trim();
      renderAuditLogs();
    });
    byId('audit-apply-btn').addEventListener('click', function () {
      state.auditFilter.username = byId('audit-user-input').value.trim();
      loadAuditLogs();
    });

    byId('create-backup-btn').addEventListener('click', function () {
      createSQLiteBackup(this);
    });

    byId('password-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var cur = byId('pw-current').value;
      var nw = byId('pw-new').value;
      var cf = byId('pw-confirm').value;
      if (!cur || !nw) {
        showToast('Fill in current and new password.', true);
        return;
      }
      if (nw.length < 10) {
        showToast('New password must be at least 10 characters.', true);
        return;
      }
      if (nw !== cf) {
        showToast('New password confirmation does not match.', true);
        return;
      }
      var btn = byId('pw-save-btn');
      btn.disabled = true;
      apiFetch('/api/auth/password', {
        method: 'POST',
        body: { current_password: cur, new_password: nw }
      })
        .then(function (res) {
          byId('password-form').reset();
          showToast('Password updated. Revoked ' + (res.revoked_sessions || 0) + ' other session(s).', false);
          loadAdminSessions();
        })
        .catch(function (err) { showToast(err.message, true); })
        .finally(function () { btn.disabled = false; });
    });

    byId('portal-branding-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var btn = byId('portal-save-btn');
      btn.disabled = true;
      apiFetch('/api/settings/portal', {
        method: 'PUT',
        body: {
          title: byId('portal-title-input').value.trim(),
          notice: byId('portal-notice-input').value.trim()
        }
      })
        .then(function () {
          showToast('Saved portal branding', false);
          loadPortalBranding();
        })
        .catch(function (err) { showToast(err.message, true); })
        .finally(function () { btn.disabled = false; });
    });

    byId('sessions-auth-refresh-btn').addEventListener('click', loadAdminSessions);
    byId('revoke-other-sessions-btn').addEventListener('click', function () {
      apiFetch('/api/auth/sessions/revoke-others', { method: 'POST' })
        .then(function (res) {
          showToast('Revoked ' + (res.revoked || 0) + ' other browser session(s)', false);
          loadAdminSessions();
        })
        .catch(function (err) { showToast(err.message, true); });
    });
  }

  bindEvents();
  loadOverview();
  loadLiveSessions();
  restartPoller();
})();
