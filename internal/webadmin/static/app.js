(function () {
  'use strict';

  var SPEED_MIN_SCALE = 10240; // 10 KiB/s floor prevents idle noise from spiking the chart
  var CONC_MIN_SCALE = 10;
  var HIST_MAX = 30;
  var PAGE_LIMIT = 25;
  var POLL_MS = 3000;
  var GiB = 1073741824;
  var MAX_SPEED_MBPS = 10000;
  var WARP_MAX_DOMAINS = 150;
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
    userFilter: { q: '', group: '', status: '', protocol: '', inbound: '', sort: 'newest' },
    groupsList: [],
    inbounds: [],
    inboundsLoaded: false,
    inboundModes: { cu: 'all', eu: 'all', pl: 'all', bulk: 'all' },
    plans: [],
    plansLoaded: false,
    activeCreatePlanId: null,
    editingPlanId: null,
    confirmDeletePlanId: null,
    selectedUsers: {},
    bulkBusy: false,
    bulkSubpanel: '',
    infoUsername: null,
    sessions: [],
    sessionUserSpeeds: {},
    sessFilter: { q: '', proto: '' },
    sessionsView: 'grouped',
    sessionsRefreshing: false,
    expandedSessionUsers: {},
    logTab: 'daemon',
    logsRefreshing: false,
    daemonLogs: [],
    daemonVisibleLogs: [],
    daemonPaused: false,
    daemonFilter: { level: '', q: '' },
    auditLogs: [],
    auditFilter: { username: '', q: '', category: '' },
    adminSessionsRefreshing: false,
    adminSessionsCount: 0,
    settingsTab: 'security',
    settingsRefreshing: false,
    backupsRefreshing: false,
    backups: [],
    backupAuto: {
      enabled: false,
      interval_hours: 24,
      retention_count: 7,
      last_auto_at: null,
      next_due_at: null
    },
    uploadFile: null,
    restoreTarget: null,
    restoreReconnectTimer: null,
    notify: null,
    notifyDirty: {
      clearTgToken: false,
      clearWebhookURL: false,
      clearWebhookSecret: false
    },
    security: {
      sessionTTLHours: 12,
      selectedTTLHours: 12,
      allowedTTLHours: [2, 4, 8, 12, 16],
      totpEnabled: false,
      totpEnabledAt: '',
      recoveryRemaining: 0,
      tuiResetCommand: 'sudo vextunnel admin reset-2fa'
    },
    twoFASetup: {
      step: 1,
      setupToken: '',
      secret: '',
      recoveryCodes: []
    },
    modalLocked: false,
    portalConfig: { defaultTitle: 'VexTunnel', publicHost: '', portalBaseURL: '' },
    editPendingFirstUse: false,
    editUserSnapshot: null,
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
    var savedSessView = localStorage.getItem('vex_sessions_view');
    if (savedSessView === 'raw' || savedSessView === 'grouped') {
      state.sessionsView = savedSessView;
    }
    var savedSettingsTab = localStorage.getItem('vex_settings_tab');
    if (savedSettingsTab === 'security' || savedSettingsTab === 'backups' || savedSettingsTab === 'notifications' || savedSettingsTab === 'warp') {
      state.settingsTab = savedSettingsTab;
    }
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
      loadInbounds();
      loadGroups();
      loadUsers();
      loadPlans();
    } else if (view === 'sessions') {
      loadInbounds();
      loadLiveSessions();
    } else if (view === 'logs') {
      loadActiveLogsTab();
      if (state.logTab === 'daemon' && !state.auditLogs.length) loadAuditLogs();
      else if (state.logTab === 'audit' && !state.daemonLogs.length) loadDaemonLogs();
    } else if (view === 'settings') {
      syncSettingsSubTabUI();
      loadSecuritySettings();
      loadPortalBranding();
      loadAdminSessions();
      loadBackups();
      loadNotifySettings();
      loadWARPStatus();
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
    if (state.view === 'overview' || state.view === 'sessions' || (state.view === 'logs' && state.logTab === 'daemon' && !state.daemonPaused)) {
      state.pollTimer = setInterval(function () {
        if (document.visibilityState === 'hidden') return;
        if (state.view === 'overview') loadOverview();
        else if (state.view === 'sessions') loadLiveSessions();
        else if (state.view === 'logs' && state.logTab === 'daemon' && !state.daemonPaused) loadDaemonLogs();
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

  function updateKPIProgress(barId, rawPct, avail, opts) {
    var bar = byId(barId);
    if (!bar) return;
    var options = opts || {};
    var pct = avail ? Math.max(0, Math.min(100, Number(rawPct || 0))) : 0;
    var displayPct = (pct > 0 && pct < 2) ? 2 : pct;
    bar.value = Number(displayPct.toFixed(2));
    if (options.muted) {
      bar.classList.add('is-muted');
      bar.classList.remove('is-em', 'is-cy', 'is-warn', 'is-danger');
      return;
    }
    bar.classList.remove('is-muted');
    if (options.baseTone) {
      bar.classList.add(options.baseTone);
    }
    if (options.percentTone) {
      bar.classList.toggle('is-warn', pct >= 75 && pct < 90);
      bar.classList.toggle('is-danger', pct >= 90);
    } else {
      bar.classList.remove('is-warn', 'is-danger');
    }
  }

  // Drop non-increasing x (later point wins) so curve segments can never run backwards.
  function strictlyIncreasing(coords) {
    var out = [];
    for (var i = 0; i < coords.length; i++) {
      var c = coords[i];
      if (out.length && c.x <= out[out.length - 1].x + 1e-6) {
        out[out.length - 1] = c;
      } else {
        out.push(c);
      }
    }
    return out;
  }

  // Monotone cubic Hermite (Fritsch-Carlson): passes through every point, no overshoot.
  function monotonePath(c) {
    var n = c.length;
    var d = 'M ' + c[0].x.toFixed(2) + ' ' + c[0].y.toFixed(2);
    if (n === 1) return d;
    if (n === 2) return d + ' L ' + c[1].x.toFixed(2) + ' ' + c[1].y.toFixed(2);
    var dx = [];
    var sl = [];
    var i;
    for (i = 0; i < n - 1; i++) {
      dx.push(c[i + 1].x - c[i].x);
      sl.push((c[i + 1].y - c[i].y) / dx[i]);
    }
    var m = [sl[0]];
    for (i = 1; i < n - 1; i++) {
      m.push(sl[i - 1] * sl[i] <= 0 ? 0 : (sl[i - 1] + sl[i]) / 2);
    }
    m.push(sl[n - 2]);
    for (i = 0; i < n - 1; i++) {
      if (sl[i] === 0) {
        m[i] = 0;
        m[i + 1] = 0;
        continue;
      }
      var a = m[i] / sl[i];
      var b = m[i + 1] / sl[i];
      var s = a * a + b * b;
      if (s > 9) {
        var tau = 3 / Math.sqrt(s);
        m[i] = tau * a * sl[i];
        m[i + 1] = tau * b * sl[i];
      }
    }
    for (i = 0; i < n - 1; i++) {
      var h3 = dx[i] / 3;
      d += ' C ' + (c[i].x + h3).toFixed(2) + ' ' + (c[i].y + m[i] * h3).toFixed(2) + ' ' +
        (c[i + 1].x - h3).toFixed(2) + ' ' + (c[i + 1].y - m[i + 1] * h3).toFixed(2) + ' ' +
        c[i + 1].x.toFixed(2) + ' ' + c[i + 1].y.toFixed(2);
    }
    return d;
  }

  function renderSparkline(lineId, areaId, values, width, height, scaleMax, padY, opts) {
    var lineEl = byId(lineId);
    var areaEl = byId(areaId);
    if (!lineEl) return;

    var options = opts || {};
    var baseY = height - padY;
    if (!values || !values.length) {
      lineEl.setAttribute('d', options.rightAlign ? '' : ('M 0 ' + baseY.toFixed(1) + ' L ' + width + ' ' + baseY.toFixed(1)));
      if (areaEl) areaEl.setAttribute('d', '');
      return;
    }

    var pts = values;
    var maxVal = scaleMax > 0 ? scaleMax : Math.max(1, arrayMax(pts) * 1.15);
    var usableH = Math.max(4, height - padY * 2);
    var coords = [];

    if (options.xs && options.xs.length === pts.length) {
      for (var xi = 0; xi < pts.length; xi++) {
        var clampedX = Math.max(0, Math.min(maxVal, pts[xi]));
        coords.push({ x: options.xs[xi], y: padY + usableH * (1 - clampedX / maxVal) });
      }
      if (coords.length === 1) {
        coords.unshift({ x: Math.max(0, coords[0].x - 12), y: coords[0].y });
      }
    } else if (options.rightAlign) {
      var slots = Math.max(2, Number(options.maxSlots || HIST_MAX));
      var slotStepX = width / (slots - 1);
      if (pts.length === 1) {
        var clamped0 = Math.max(0, Math.min(maxVal, pts[0]));
        var y0 = padY + usableH * (1 - clamped0 / maxVal);
        coords.push({ x: Math.max(0, width - slotStepX), y: y0 });
        coords.push({ x: width, y: y0 });
      } else {
        var count = pts.length;
        for (var r = 0; r < count; r++) {
          var clampedR = Math.max(0, Math.min(maxVal, pts[r]));
          var xR = Math.max(0, width - (count - 1 - r) * slotStepX);
          var yR = padY + usableH * (1 - clampedR / maxVal);
          coords.push({ x: xR, y: yR });
        }
      }
    } else {
      var stretchPts = pts.length === 1 ? [pts[0], pts[0]] : pts;
      var stepX = width / Math.max(1, stretchPts.length - 1);
      for (var i = 0; i < stretchPts.length; i++) {
        var clamped = Math.max(0, Math.min(maxVal, stretchPts[i]));
        var x = i * stepX;
        var y = padY + usableH * (1 - clamped / maxVal);
        coords.push({ x: x, y: y });
      }
    }

    coords = strictlyIncreasing(coords);
    var d = monotonePath(coords);

    lineEl.setAttribute('d', d);
    if (options.percentTone) {
      var latest = pts[pts.length - 1];
      lineEl.classList.toggle('is-warn', latest >= 75 && latest < 90);
      lineEl.classList.toggle('is-danger', latest >= 90);
    }
    if (areaEl) {
      var firstPt = coords[0];
      var lastPt = coords[coords.length - 1];
      areaEl.setAttribute('d', d + ' L ' + lastPt.x.toFixed(1) + ' ' + height + ' L ' + firstPt.x.toFixed(1) + ' ' + height + ' Z');
    }
  }

  /* v2.5.3 telemetry history (2m / 15m / 1h / 6h) + pure-SVG hover crosshair */
  var HIST_WINDOWS = {
    '2m': { sec: 120, axis: ['-2m', '-1m', 'Now'] },
    '15m': { sec: 900, axis: ['-15m', '-7m', 'Now'] },
    '1h': { sec: 3600, axis: ['-1h', '-30m', 'Now'] },
    '6h': { sec: 21600, axis: ['-6h', '-3h', 'Now'] }
  };
  var HIST_REFRESH_2M_MS = 30000;
  var HIST_REFRESH_WIN_MS = 15000;
  var SVG_FALLBACK = { speed: { w: 640, h: 220 }, conc: { w: 240, h: 64 } };
  var speedWindow = '2m';
  var hist2m = { pts: [], at: 0, busy: false, skew: 0 };
  var histWin = { key: '', pts: [], at: 0, busy: '' };
  var charts = { speed: null, conc: null };
  var hoverX = { speed: null, conc: null };
  var resizeRaf = 0;

  function num0(v) {
    var n = Number(v || 0);
    return isFinite(n) && n > 0 ? n : 0;
  }

  // Sort ascending by ts and dedupe equal ts (later entry wins) so x is strictly increasing.
  function sanitizePoints(raw) {
    var arr = raw.slice().sort(function (a, b) { return a.ts - b.ts; });
    var out = [];
    for (var i = 0; i < arr.length; i++) {
      if (out.length && arr[i].ts === out[out.length - 1].ts) out[out.length - 1] = arr[i];
      else out.push(arr[i]);
    }
    return out;
  }

  function appendLivePoint(sys) {
    var h = sys.host || {};
    var ts = Math.floor(Date.now() / 1000) + hist2m.skew;
    var pt = {
      ts: ts,
      tunnel_up: num0(sys.live_up_bps),
      tunnel_down: num0(sys.live_down_bps),
      nic_up: h.net_available ? num0(h.net_tx_bps) : 0,
      nic_down: h.net_available ? num0(h.net_rx_bps) : 0,
      tcp: num0(sys.active_tcp_conns),
      udp: num0(sys.active_udp_streams)
    };
    var prev = hist2m.pts.length ? hist2m.pts[hist2m.pts.length - 1] : null;
    if (prev && ts <= prev.ts) {
      pt.ts = prev.ts;
      hist2m.pts[hist2m.pts.length - 1] = pt;
    } else {
      hist2m.pts.push(pt);
    }
    var newest = hist2m.pts[hist2m.pts.length - 1].ts;
    while (hist2m.pts.length > 80 || (hist2m.pts.length && hist2m.pts[0].ts < newest - 130)) {
      hist2m.pts.shift();
    }
  }

  function normalizePoints(raw) {
    var out = [];
    if (!raw || !raw.length) return out;
    for (var i = 0; i < raw.length; i++) {
      var p = raw[i] || {};
      out.push({
        ts: num0(p.ts), tunnel_up: num0(p.tunnel_up), tunnel_down: num0(p.tunnel_down),
        nic_up: num0(p.nic_up), nic_down: num0(p.nic_down), tcp: num0(p.tcp), udp: num0(p.udp)
      });
    }
    return out;
  }

  function fetchHistory(win) {
    if (win === '2m') {
      if (hist2m.busy) return;
      hist2m.busy = true;
    } else {
      if (histWin.busy === win) return;
      histWin.busy = win;
    }
    return apiFetch('/api/metrics/history?window=' + encodeURIComponent(win))
      .then(function (resp) {
        var pts = normalizePoints(resp && resp.points);
        if (win === '2m') {
          hist2m.busy = false;
          hist2m.at = Date.now();
          var lastTs = pts.length ? pts[pts.length - 1].ts : 0;
          if (lastTs > 0) hist2m.skew = lastTs - Math.floor(Date.now() / 1000);
          for (var i = 0; i < hist2m.pts.length; i++) {
            if (hist2m.pts[i].ts > lastTs) pts.push(hist2m.pts[i]);
          }
          hist2m.pts = sanitizePoints(pts);
        } else {
          if (histWin.busy === win) histWin.busy = '';
          if (speedWindow !== win) return;
          histWin.key = win;
          histWin.at = Date.now();
          histWin.pts = sanitizePoints(pts);
        }
        if (state.view === 'overview' && state.lastSys) {
          renderSpeedCard();
          renderConcurrency(state.lastSys);
        }
      })
      .catch(function () {
        if (win === '2m') { hist2m.busy = false; hist2m.at = Date.now(); }
        else {
          if (histWin.busy === win) histWin.busy = '';
          histWin.at = Date.now();
        }
      });
  }

  function ensureHistory() {
    var now = Date.now();
    if (now - hist2m.at > HIST_REFRESH_2M_MS) fetchHistory('2m');
    if (speedWindow !== '2m' && (histWin.key !== speedWindow || now - histWin.at > HIST_REFRESH_WIN_MS)) {
      fetchHistory(speedWindow);
    }
  }

  function chartSize(svgId, fallback) {
    var svg = byId(svgId);
    var w = 0;
    var h = 0;
    if (svg) {
      var r = svg.getBoundingClientRect();
      w = Math.round(r.width);
      h = Math.round(r.height);
    }
    if (!(w >= 40)) w = fallback.w;
    if (!(h >= 24)) h = fallback.h;
    if (svg) svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
    return { w: w, h: h };
  }

  function activePoints(key) {
    var pts = [];
    var span = 120;
    if (key === 'conc' || speedWindow === '2m') {
      pts = hist2m.pts;
    } else {
      span = HIST_WINDOWS[speedWindow].sec;
      pts = histWin.key === speedWindow ? histWin.pts : [];
    }
    if (key !== 'conc') span = HIST_WINDOWS[speedWindow].sec;
    var out = [];
    if (pts.length) {
      var cutoff = pts[pts.length - 1].ts - span;
      for (var i = 0; i < pts.length; i++) {
        if (pts[i].ts > cutoff) out.push(pts[i]);
      }
    }
    return { pts: out, span: span };
  }

  function timeXs(pts, span, w) {
    var xs = [];
    if (!pts.length) return xs;
    var last = pts[pts.length - 1].ts;
    for (var i = 0; i < pts.length; i++) {
      var x = w - ((last - pts[i].ts) / span) * w;
      xs.push(Math.max(0, Math.min(w, x)));
    }
    return xs;
  }

  function hoverY(v, maxVal, h, padY) {
    var c = Math.max(0, Math.min(maxVal, v));
    return padY + Math.max(4, h - padY * 2) * (1 - c / maxVal);
  }

  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  function formatClock(ts) {
    var d = new Date(ts * 1000);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function renderSpeedChart(isNic) {
    var sz = chartSize('speed-svg', SVG_FALLBACK.speed);
    var sel = activePoints('speed');
    var pts = sel.pts;
    var up = [];
    var down = [];
    for (var i = 0; i < pts.length; i++) {
      up.push(isNic ? pts[i].nic_up : pts[i].tunnel_up);
      down.push(isNic ? pts[i].nic_down : pts[i].tunnel_down);
    }
    var peak = Math.max(arrayMax(up), arrayMax(down));
    var scaleMax = peak > SPEED_MIN_SCALE ? (peak * 1.18) : SPEED_MIN_SCALE;
    var fracs = [0.2, 0.5, 0.8];
    for (var g = 0; g < fracs.length; g++) {
      var gl = byId('speed-grid-' + (g + 1));
      if (!gl) continue;
      var gy = (sz.h * fracs[g]).toFixed(1);
      gl.setAttribute('x1', '0');
      gl.setAttribute('x2', String(sz.w));
      gl.setAttribute('y1', gy);
      gl.setAttribute('y2', gy);
    }
    var xs = timeXs(pts, sel.span, sz.w);
    renderSparkline('spark-down-line', 'spark-down-area', down, sz.w, sz.h, scaleMax, 8, { xs: xs });
    renderSparkline('spark-up-line', 'spark-up-area', up, sz.w, sz.h, scaleMax, 8, { xs: xs });
    charts.speed = { w: sz.w, h: sz.h, pts: pts, xs: xs, padY: 8, scaleMax: scaleMax, v1: up, v2: down, dots: [up, down], tipW: 168, tipH: 68, tipY: 30, fmt: formatBPS };
    updateHover('speed');
    return { peak: peak, scaleMax: scaleMax };
  }

  function updateHover(key) {
    var g = byId(key + '-hover');
    if (!g) return;
    var c = charts[key];
    var hx = hoverX[key];
    if (!c || !c.pts.length || hx === null) {
      g.classList.add('hidden');
      return;
    }
    var idx = 0;
    var best = Infinity;
    for (var i = 0; i < c.xs.length; i++) {
      var dist = Math.abs(c.xs[i] - hx);
      if (dist < best) { best = dist; idx = i; }
    }
    var x = c.xs[idx];
    var xStr = x.toFixed(1);
    var line = byId(key + '-hover-line');
    if (line) {
      line.setAttribute('x1', xStr);
      line.setAttribute('x2', xStr);
      line.setAttribute('y1', '0');
      line.setAttribute('y2', String(c.h));
    }
    var vals = [c.v1[idx], c.v2[idx]];
    for (var d = 0; d < c.dots.length; d++) {
      var dot = byId(key + '-hover-dot-' + (d + 1));
      if (!dot) continue;
      dot.setAttribute('cx', xStr);
      dot.setAttribute('cy', hoverY(c.dots[d][idx], c.scaleMax, c.h, c.padY).toFixed(1));
    }
    setText(key + '-tip-time', formatClock(c.pts[idx].ts));
    setText(key + '-tip-v1', c.fmt(vals[0]));
    setText(key + '-tip-v2', c.fmt(vals[1]));
    var tx = x + 12;
    if (tx + c.tipW > c.w - 2) tx = x - 12 - c.tipW;
    if (tx < 2) tx = 2;
    var ty = Math.max(2, Math.min(c.tipY, c.h - c.tipH - 2));
    var tip = byId(key + '-tip');
    if (tip) tip.setAttribute('transform', 'translate(' + tx.toFixed(1) + ' ' + ty.toFixed(1) + ')');
    g.classList.remove('hidden');
  }

  function bindHover(key, svgId) {
    var svg = byId(svgId);
    if (!svg) return;
    svg.addEventListener('pointermove', function (ev) {
      var c = charts[key];
      var r = svg.getBoundingClientRect();
      if (!c || !(r.width > 0)) return;
      hoverX[key] = (ev.clientX - r.left) * (c.w / r.width);
      updateHover(key);
    });
    var leave = function () {
      hoverX[key] = null;
      updateHover(key);
    };
    svg.addEventListener('pointerleave', leave);
    svg.addEventListener('pointercancel', leave);
  }

  function initChartHover() {
    bindHover('speed', 'speed-svg');
    bindHover('conc', 'conc-svg');
    window.addEventListener('resize', function () {
      if (resizeRaf) return;
      resizeRaf = window.requestAnimationFrame(function () {
        resizeRaf = 0;
        if (state.view === 'overview' && state.lastSys) {
          renderSpeedCard();
          renderConcurrency(state.lastSys);
        }
      });
    });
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

    var winBtns = document.querySelectorAll('[data-speed-window]');
    for (var wi = 0; wi < winBtns.length; wi++) {
      winBtns[wi].classList.toggle('is-active', winBtns[wi].getAttribute('data-speed-window') === speedWindow);
    }
    var axis = HIST_WINDOWS[speedWindow].axis;
    setText('ov-speed-axis-start', axis[0]);
    setText('ov-speed-axis-mid', axis[1]);
    setText('ov-speed-axis-now', axis[2]);

    var chartInfo = renderSpeedChart(isNic);
    var windowPeak = chartInfo.peak;
    var scaleMax = chartInfo.scaleMax;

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

    var concSel = activePoints('conc');
    var concPts = concSel.pts;
    var concTotals = [];
    for (var ci = 0; ci < concPts.length; ci++) concTotals.push(concPts[ci].tcp + concPts[ci].udp);
    var peakConc = arrayMax(concTotals);
    var concMuted = peakConc <= 0;
    var concLine = byId('spark-conc-line');
    var concArea = byId('spark-conc-area');
    if (concLine) {
      concLine.classList.toggle('is-muted', concMuted);
      concLine.classList.toggle('is-cy', !concMuted);
    }
    if (concArea) concArea.classList.toggle('is-muted', concMuted);
    var concScale = Math.max(CONC_MIN_SCALE, peakConc * 1.2);
    var concSz = chartSize('conc-svg', SVG_FALLBACK.conc);
    var concXs = timeXs(concPts, concSel.span, concSz.w);
    renderSparkline('spark-conc-line', 'spark-conc-area', concTotals, concSz.w, concSz.h, concScale, 4, { xs: concXs });
    var tcpVals = [];
    var udpVals = [];
    for (var cj = 0; cj < concPts.length; cj++) { tcpVals.push(concPts[cj].tcp); udpVals.push(concPts[cj].udp); }
    charts.conc = { w: concSz.w, h: concSz.h, pts: concPts, xs: concXs, padY: 4, scaleMax: concScale, v1: tcpVals, v2: udpVals, dots: [concTotals], tipW: 232, tipH: 26, tipY: 4, fmt: String };
    updateHover('conc');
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

  function updateNavSessionsBadge(onlineUsers, activeDevices, activeStreams) {
    var u = Math.max(0, Number(onlineUsers || 0));
    var d = Math.max(0, Number(activeDevices || 0));
    var s = Math.max(0, Number(activeStreams || 0));
    setText('nav-sessions-count', u);
    var navBtn = document.querySelector('[data-nav="sessions"]');
    if (navBtn) {
      navBtn.setAttribute(
        'title',
        'Live Sessions — ' +
          u + (u === 1 ? ' online user' : ' online users') + ' · ' +
          d + (d === 1 ? ' device' : ' devices') + ' · ' +
          s + (s === 1 ? ' stream' : ' streams')
      );
    }
  }

  function formatInboundLabel(inb) {
    if (!inb) return '';
    var title = inb.label ? String(inb.label).trim() : '';
    return title || String(inb.id || '');
  }

  function renderOverviewInbounds() {
    var wrap = byId('ov-inbounds-wrap');
    if (!wrap) return;
    clearNode(wrap);
    var list = state.inbounds || [];
    var enabledCount = 0;
    for (var i = 0; i < list.length; i++) {
      if (list[i].enabled) enabledCount++;
    }
    setText('ov-inbounds-count', enabledCount + ' active / ' + list.length);

    if (!list.length) {
      wrap.appendChild(el('div', 'empty-box', 'No ingress inbounds configured.'));
      return;
    }

    var masked = state.privacyMasked;
    var tbl = el('table', 'inbounds-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Inbound', 'Port / Mode', 'Protocols', 'Egress', 'WS Path', 'Host / SNI', 'Exposure', 'Live Traffic', 'Bound Users', 'Status'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var j = 0; j < list.length; j++) {
      var inb = list[j];
      var tr = el('tr', inb.enabled ? '' : 'is-disabled');

      var tdId = el('td');
      var idCell = el('div', 'inb-id-cell');
      idCell.appendChild(el('span', 'inb-id-slug', inb.id || '—'));
      if (inb.label) idCell.appendChild(el('span', 'inb-label-sub', inb.label));
      tdId.appendChild(idCell);
      tr.appendChild(tdId);

      var tdPort = el('td');
      var pmWrap = el('div', 'inb-pills-inline');
      pmWrap.appendChild(el('span', 'pill pill-mono', ':' + (inb.port || 0)));
      pmWrap.appendChild(el('span', 'pill pill-mono ' + (inb.mode === 'wss' ? 'pill-accent' : ''), String(inb.mode || '').toUpperCase()));
      tdPort.appendChild(pmWrap);
      tr.appendChild(tdPort);

      var tdProtos = el('td');
      var prWrap = el('div', 'inb-pills-inline');
      var protos = Array.isArray(inb.protocols) ? inb.protocols : [];
      if (protos.length) {
        for (var p = 0; p < protos.length; p++) {
          prWrap.appendChild(el('span', protoPillClass(protos[p]), String(protos[p]).toUpperCase().replace('_', '-')));
        }
      } else {
        prWrap.appendChild(el('span', 'cell-muted', '—'));
      }
      tdProtos.appendChild(prWrap);
      tr.appendChild(tdProtos);

      var tdEgress = el('td');
      var egVal = String(inb.egress || 'direct').toLowerCase();
      tdEgress.appendChild(el('span', 'pill pill-mono' + (egVal === 'warp' ? ' pill-warp' : ''), egVal === 'warp' ? 'WARP' : 'DIRECT'));
      tr.appendChild(tdEgress);

      tr.appendChild(el('td', 'mono-num', inb.ws_path || '—'));

      var hostVal = inb.public_host ? (masked ? '•••••' : inb.public_host) : '—';
      var sniVal = (inb.sni && inb.sni !== inb.public_host) ? (masked ? '•••••' : inb.sni) : '';
      tr.appendChild(el('td', 'mono-num', sniVal ? (hostVal + ' · SNI ' + sniVal) : hostVal));

      var tdExp = el('td');
      var expWrap = el('div', 'inb-pills-inline');
      if (inb.expose_portal) expWrap.appendChild(el('span', 'pill pill-ok', 'Portal'));
      if (inb.expose_web_admin) expWrap.appendChild(el('span', 'pill pill-violet', 'Admin'));
      if (!inb.expose_portal && !inb.expose_web_admin) expWrap.appendChild(el('span', 'cell-muted', 'Traffic only'));
      tdExp.appendChild(expWrap);
      tr.appendChild(tdExp);

      var tdLive = el('td');
      var actSess = Number(inb.active_sessions || 0);
      var onUsers = Number(inb.online_users || 0);
      if (actSess > 0 || onUsers > 0) {
        tdLive.appendChild(el('span', 'pill pill-mono pill-ok', actSess + ' str · ' + onUsers + ' usr'));
      } else {
        tdLive.appendChild(el('span', 'cell-muted', 'Idle'));
      }
      tr.appendChild(tdLive);

      var tdBound = el('td');
      var bCount = Number(inb.bound_users_count || 0);
      tdBound.appendChild(el('span', 'pill pill-mono' + (bCount > 0 ? ' pill-accent' : ''), String(bCount)));
      tr.appendChild(tdBound);

      var tdSt = el('td');
      tdSt.appendChild(el('span', 'pill ' + (inb.enabled ? 'pill-ok' : 'pill-muted'), inb.enabled ? 'Enabled' : 'Disabled'));
      tr.appendChild(tdSt);

      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function renderUsersInboundFilterSelect() {
    var sel = byId('users-inbound-select');
    if (!sel) return;
    var prev = state.userFilter.inbound || '';
    clearNode(sel);
    var optAll = el('option', '', 'All inbounds');
    optAll.value = '';
    sel.appendChild(optAll);
    var optUnr = el('option', '', 'Unrestricted only');
    optUnr.value = '*';
    sel.appendChild(optUnr);

    var list = state.inbounds || [];
    for (var i = 0; i < list.length; i++) {
      var inb = list[i];
      var lbl = formatInboundLabel(inb) + ' (:' + (inb.port || 0) + ')' + (inb.enabled ? '' : ' [disabled]');
      var o = el('option', '', lbl);
      o.value = inb.id;
      sel.appendChild(o);
    }
    sel.value = prev;
    if (sel.value !== prev) {
      state.userFilter.inbound = '';
      sel.value = '';
    }
  }

  function setInboundMode(prefix, mode) {
    var next = mode === 'restrict' ? 'restrict' : 'all';
    state.inboundModes[prefix] = next;
    var btns = document.querySelectorAll('[data-inb-mode="' + prefix + '"]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-inb-val') === next);
    }
    var listEl = byId(prefix + '-inbounds-list');
    if (listEl) listEl.classList.toggle('is-hidden', next !== 'restrict');
  }

  function renderInboundCheckboxes(prefix, selectedList) {
    var wrap = byId(prefix + '-inbounds-list');
    if (!wrap) return;
    clearNode(wrap);
    var selSet = {};
    if (Array.isArray(selectedList)) {
      for (var s = 0; s < selectedList.length; s++) {
        selSet[String(selectedList[s]).toLowerCase()] = true;
      }
    }

    var list = state.inbounds || [];
    var knownSet = {};
    for (var i = 0; i < list.length; i++) {
      var inb = list[i];
      knownSet[inb.id] = true;
      var card = el('label', 'inbound-check-card' + (inb.enabled ? '' : ' is-orphaned'));
      var chk = el('input');
      chk.type = 'checkbox';
      chk.value = inb.id;
      chk.checked = Boolean(selSet[inb.id]);
      chk.setAttribute('data-inb-chk', prefix);
      card.appendChild(chk);

      var meta = el('span', 'inbound-check-meta');
      var titleText = formatInboundLabel(inb) + (inb.enabled ? '' : ' (disabled)');
      meta.appendChild(el('span', 'inbound-check-title', titleText));
      var protosTxt = (Array.isArray(inb.protocols) && inb.protocols.length) ? inb.protocols.join(',') : 'none';
      meta.appendChild(el('span', 'inbound-check-sub', ':' + (inb.port || 0) + ' · ' + inb.mode + ' · ' + protosTxt));
      card.appendChild(meta);
      wrap.appendChild(card);
    }

    var selKeys = Object.keys(selSet);
    for (var k = 0; k < selKeys.length; k++) {
      if (knownSet[selKeys[k]]) continue;
      var oCard = el('label', 'inbound-check-card is-orphaned');
      var oChk = el('input');
      oChk.type = 'checkbox';
      oChk.value = selKeys[k];
      oChk.checked = true;
      oChk.setAttribute('data-inb-chk', prefix);
      oCard.appendChild(oChk);

      var oMeta = el('span', 'inbound-check-meta');
      oMeta.appendChild(el('span', 'inbound-check-title', selKeys[k] + ' (missing)'));
      oMeta.appendChild(el('span', 'inbound-check-sub', 'Removed from config.json'));
      oCard.appendChild(oMeta);
      wrap.appendChild(oCard);
    }

    if (!wrap.childNodes.length) {
      wrap.appendChild(el('span', 'field-hint', 'No configured inbounds found.'));
    }
  }

  function readInboundSelection(prefix) {
    if (state.inboundModes[prefix] !== 'restrict') {
      return { restricted: false, ids: [] };
    }
    var boxes = document.querySelectorAll('[data-inb-chk="' + prefix + '"]');
    var out = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked && boxes[i].value) out.push(boxes[i].value);
    }
    return { restricted: true, ids: out };
  }

  function applyInboundSelectionToForm(prefix, allowedList) {
    var list = Array.isArray(allowedList) ? allowedList : [];
    renderInboundCheckboxes(prefix, list);
    setInboundMode(prefix, list.length > 0 ? 'restrict' : 'all');
  }

  function loadInbounds() {
    return apiFetch('/api/inbounds')
      .then(function (res) {
        state.inbounds = (res && Array.isArray(res.inbounds)) ? res.inbounds : [];
        state.inboundsLoaded = true;
        renderOverviewInbounds();
        renderUsersInboundFilterSelect();
        return state.inbounds;
      })
      .catch(function () {
        return state.inbounds;
      });
  }

  function loadOverview() {
    var dot = byId('poll-dot');
    loadInbounds();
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
        appendLivePoint(sys);

        var cpuAvail = h.cpu_available !== false;
        var cpuPct = cpuAvail ? Math.max(0, Math.min(100, Number(h.cpu_percent || 0))) : 0;
        setText('ss-cpu-pct', formatPct(cpuPct, cpuAvail));
        setText('ss-cpu-sub', (h.cpus || 1) + ((h.cpus || 1) === 1 ? ' Core' : ' Cores'));
        updateKPIProgress('kpi-bar-cpu', cpuPct, cpuAvail, { baseTone: 'is-em', percentTone: true });

        var ramAvail = Boolean(h.ram_available);
        var ramPct = ramAvail ? Math.max(0, Math.min(100, Number(h.ram_used_pct || 0))) : 0;
        setText('ss-ram-pct', formatPct(ramPct, ramAvail));
        setText('ss-ram-sub', ramAvail ? (formatMiB(h.ram_used_mib) + ' / ' + formatMiB(h.ram_total_mib)) : 'Unavailable');
        updateKPIProgress('kpi-bar-ram', ramPct, ramAvail, { baseTone: 'is-cy', percentTone: true });

        var swapTotal = Number(h.swap_total_bytes || 0);
        var swapUsed = Number(h.swap_used_bytes || 0);
        var swapPct = swapTotal > 0 ? Math.max(0, Math.min(100, (swapUsed / swapTotal) * 100)) : 0;
        var swapMuted = swapTotal <= 0 || swapPct <= 0;
        setText('ss-swap-pct', formatPct(swapPct, true));
        setText('ss-swap-sub', swapTotal > 0 ? (formatBytes(swapUsed) + ' / ' + formatBytes(swapTotal)) : 'Off');
        var swapValEl = byId('ss-swap-pct');
        if (swapValEl) swapValEl.classList.toggle('is-muted', swapMuted);
        updateKPIProgress('kpi-bar-swap', swapPct, swapTotal > 0, { baseTone: 'is-em', muted: swapMuted, percentTone: !swapMuted });

        var diskAvail = Boolean(h.disk_available);
        var diskPct = diskAvail ? Math.max(0, Math.min(100, Number(h.disk_used_pct || 0))) : 0;
        setText('ss-disk-pct', formatPct(diskPct, diskAvail));
        setText('ss-disk-sub', diskAvail ? (Number(h.disk_used_gib || 0).toFixed(1) + ' / ' + Number(h.disk_total_gib || 0).toFixed(1) + ' GiB') : 'Unavailable');
        updateKPIProgress('kpi-bar-disk', diskPct, diskAvail, { baseTone: 'is-em', percentTone: true });

        renderSpeedCard();
        renderConcurrency(sys);
        ensureHistory();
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
        updateNavSessionsBadge(sys.online_users || 0, sys.active_devices || 0, sys.active_sessions || 0);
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
        if (state.view === 'settings') loadBackups();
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
    else if (state.view === 'sessions') triggerSessionsRefresh();
    else if (state.view === 'logs') triggerLogsRefresh();
    else if (state.view === 'settings') triggerSettingsRefresh();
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
        state.groupsList = groups;
        for (var i = 0; i < groups.length; i++) {
          var g = groups[i];
          var opt = el('option', '', g.name + ' (' + g.count + ')');
          opt.value = g.name;
          if (g.name === current) opt.selected = true;
          sel.appendChild(opt);
        }
        renderBulkGroupChips();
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

  function normalizeQuotaResetCycle(raw) {
    var v = String(raw || '').trim().toLowerCase();
    if (v === 'weekly' || v === 'monthly') return v;
    return 'none';
  }

  function isValidQuotaResetCycle(raw) {
    var v = String(raw || '').trim().toLowerCase();
    return v === 'none' || v === 'weekly' || v === 'monthly';
  }

  function normalizeEgressMode(raw) {
    var v = String(raw || '').trim().toLowerCase();
    if (v === 'direct' || v === 'warp' || v === 'ai_streaming') return v;
    return 'inherit';
  }

  function isValidEgressMode(raw) {
    var v = String(raw || '').trim().toLowerCase();
    return v === 'inherit' || v === 'direct' || v === 'warp' || v === 'ai_streaming';
  }

  function formatEgressModeBadge(mode) {
    var m = normalizeEgressMode(mode);
    if (m === 'warp') return 'WARP';
    if (m === 'ai_streaming') return 'AI';
    if (m === 'direct') return 'DIRECT';
    return '';
  }

  function formatEgressModeLabel(mode) {
    var m = normalizeEgressMode(mode);
    if (m === 'warp') return 'Force WARP';
    if (m === 'ai_streaming') return 'AI & Streaming';
    if (m === 'direct') return 'Force Direct';
    return 'Inherit global';
  }

  function egressModePillClass(mode) {
    var m = normalizeEgressMode(mode);
    if (m === 'warp') return 'pill pill-mono pill-warp egress-pill';
    if (m === 'ai_streaming') return 'pill pill-mono pill-violet egress-pill';
    if (m === 'direct') return 'pill pill-mono pill-direct egress-pill';
    return 'pill pill-mono egress-pill';
  }

  function parseSpeedCapMbps(raw) {
    var txt = String(raw === undefined || raw === null ? '' : raw).trim();
    if (txt === '') return 0;
    if (!/^\d+$/.test(txt)) return -1;
    var n = parseInt(txt, 10);
    if (isNaN(n) || n < 0 || n > MAX_SPEED_MBPS) return -1;
    return n;
  }

  function formatQuotaResetCycleShort(cycle) {
    if (cycle === 'weekly') return '↻ 7d';
    if (cycle === 'monthly') return '↻ 30d';
    return '';
  }

  function formatQuotaResetCycleLabel(cycle) {
    if (cycle === 'weekly') return 'Weekly (7d)';
    if (cycle === 'monthly') return 'Monthly (30d)';
    return 'None';
  }

  function quotaResetTooltip(u) {
    var cycle = normalizeQuotaResetCycle(u && u.quota_reset_cycle);
    if (cycle === 'none') return '';
    if (u && u.next_quota_reset_at) {
      return 'Next reset: ' + formatShortTime(u.next_quota_reset_at);
    }
    if (u && u.start_after_first_use && !u.expires_at) {
      return 'Starts on first connect';
    }
    return 'Auto-reset: ' + formatQuotaResetCycleLabel(cycle);
  }

  function buildTrafficInlineCell(u) {
    var wrap = el('div', 'traffic-inline');
    var used = userEffectiveUsed(u);
    var quota = Number(u.quota_bytes || 0);
    wrap.appendChild(el('span', 'traffic-used mono-num', formatBytes(used)));
    wrap.appendChild(buildTrafficProgressSVG(used, quota, 'traffic-bar-svg'));
    wrap.appendChild(el('span', 'traffic-cap mono-num', quota > 0 ? formatBytes(quota) : '∞'));
    var cycle = normalizeQuotaResetCycle(u.quota_reset_cycle);
    if (cycle !== 'none') {
      var cycPill = el('span', 'pill pill-mono cycle-pill', formatQuotaResetCycleShort(cycle));
      cycPill.setAttribute('title', quotaResetTooltip(u));
      wrap.appendChild(cycPill);
    }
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
    var devN = 0;
    var streamN = 0;
    for (var i = 0; i < all.length; i++) {
      var u = all[i];
      if (isUserOnline(u)) onlineN++;
      devN += Number(u.active_devices || 0);
      streamN += Number(u.active_streams || u.active_sessions || 0);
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
    updateNavSessionsBadge(onlineN, devN, streamN);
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
    var inbFilter = (state.userFilter.inbound || '').toLowerCase();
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
      if (inbFilter) {
        var uInbs = Array.isArray(u.allowed_inbounds) ? u.allowed_inbounds : [];
        if (inbFilter === '*') {
          if (uInbs.length > 0) continue;
        } else if (uInbs.length > 0) {
          var matchedInb = false;
          for (var ib = 0; ib < uInbs.length; ib++) {
            if (String(uInbs[ib]).toLowerCase() === inbFilter) {
              matchedInb = true;
              break;
            }
          }
          if (!matchedInb) continue;
        }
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
      syncBulkBarUI();
      return;
    }

    var tbl = el('table', 'users-table');
    var thead = el('thead');
    var hr = el('tr');
    var thChk = el('th', 'uchk-col');
    var selAllChk = el('input', 'users-bulk-chk');
    selAllChk.type = 'checkbox';
    selAllChk.id = 'users-select-all-chk';
    selAllChk.setAttribute('aria-label', 'Select all subscribers on this page');
    thChk.appendChild(selAllChk);
    hr.appendChild(thChk);
    var cols = [
      { label: 'Subscriber', cls: '' },
      { label: 'Online', cls: '' },
      { label: 'Enabled', cls: '' },
      { label: 'Group', cls: '' },
      { label: 'Protocols', cls: '' },
      { label: 'Traffic', cls: '' },
      { label: 'Speed', cls: '' },
      { label: 'Remaining', cls: '' },
      { label: 'Expiry', cls: '' },
      { label: 'Actions', cls: 'uact-col' }
    ];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', cols[c].cls, cols[c].label));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var i = 0; i < page.length; i++) {
      var u = page[i];
      var isSel = Boolean(state.selectedUsers[u.username]);
      var rowCls = [];
      if (u.locked) rowCls.push('is-locked');
      if (isSel) rowCls.push('is-selected');
      var tr = el('tr', rowCls.join(' '));

      // 0. Bulk Selection Checkbox
      var tdChk = el('td', 'uchk-col');
      var chk = el('input', 'users-bulk-chk');
      chk.type = 'checkbox';
      chk.checked = isSel;
      chk.setAttribute('data-bulk-user', u.username);
      chk.setAttribute('aria-label', 'Select ' + u.username);
      tdChk.appendChild(chk);
      tr.appendChild(tdChk);

      // 1. Subscriber (First on the left — clickable username + optional 1-line truncated note)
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

      // 2. Online
      var tdOn = el('td');
      tdOn.appendChild(buildOnlinePill(u));
      tr.appendChild(tdOn);

      // 3. Enabled (Inline Toggle Switch)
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

      // 4. Group
      var tdGrp = el('td');
      if (u.group_name) {
        var gPill = el('span', 'pill pill-accent group-pill', u.group_name);
        gPill.setAttribute('title', u.group_name);
        tdGrp.appendChild(gPill);
      } else {
        tdGrp.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdGrp);

      // 5. Protocols & Inbound Restrictions
      var tdProtos = el('td');
      var pWrap = el('div', 'proto-inline');
      var protos = u.protocols || ['ssh'];
      for (var p = 0; p < protos.length; p++) {
        pWrap.appendChild(el('span', protoPillClass(protos[p]), String(protos[p]).toUpperCase().replace('_', '-')));
      }
      tdProtos.appendChild(pWrap);
      var uInbList = Array.isArray(u.allowed_inbounds) ? u.allowed_inbounds : [];
      var uOrphanList = Array.isArray(u.orphaned_inbounds) ? u.orphaned_inbounds : [];
      var uEgress = normalizeEgressMode(u.egress_mode);
      if (uInbList.length > 0 || uOrphanList.length > 0 || uEgress !== 'inherit') {
        var inbRow = el('div', 'user-inbounds-row');
        if (uEgress !== 'inherit') {
          var egPill = el('span', egressModePillClass(uEgress), formatEgressModeBadge(uEgress));
          egPill.setAttribute('title', 'Egress mode: ' + formatEgressModeLabel(uEgress));
          inbRow.appendChild(egPill);
        }
        var maxShow = Math.min(2, uInbList.length);
        for (var ibIdx = 0; ibIdx < maxShow; ibIdx++) {
          inbRow.appendChild(el('span', 'pill pill-mono pill-inbound', uInbList[ibIdx]));
        }
        if (uInbList.length > maxShow) {
          var morePill = el('span', 'pill pill-mono', '+' + (uInbList.length - maxShow));
          morePill.setAttribute('title', uInbList.join(', '));
          inbRow.appendChild(morePill);
        }
        if (uOrphanList.length > 0) {
          var warnPill = el('span', 'pill pill-warn', '⚠ Orphaned');
          warnPill.setAttribute('title', 'Missing or disabled inbounds: ' + uOrphanList.join(', '));
          inbRow.appendChild(warnPill);
        }
        tdProtos.appendChild(inbRow);
      }
      tr.appendChild(tdProtos);

      // 6. Traffic (Single-line inline bar with pure SVG)
      var tdTraffic = el('td');
      tdTraffic.appendChild(buildTrafficInlineCell(u));
      tr.appendChild(tdTraffic);

      // 7. Speed
      var tdSpeed = el('td');
      var upBps = Number(u.live_up_bps || 0);
      var dnBps = Number(u.live_down_bps || 0);
      var capMbps = Math.max(0, parseInt(u.max_speed_mbps || 0, 10) || 0);
      if (upBps > 0 || dnBps > 0) {
        if (capMbps > 0) {
          var speedStack = el('div', 'speed-stack');
          speedStack.appendChild(el('span', 'pill pill-mono speed-pill', '↑ ' + formatBPS(upBps) + ' · ↓ ' + formatBPS(dnBps)));
          var activeCap = el('span', 'pill pill-mono cap-pill', capMbps + 'M cap');
          activeCap.setAttribute('title', 'Speed cap: ' + capMbps + ' Mbps');
          speedStack.appendChild(activeCap);
          tdSpeed.appendChild(speedStack);
        } else {
          tdSpeed.appendChild(el('span', 'pill pill-mono speed-pill', '↑ ' + formatBPS(upBps) + ' · ↓ ' + formatBPS(dnBps)));
        }
      } else if (capMbps > 0) {
        var idleCap = el('span', 'pill pill-mono cap-pill', capMbps + ' Mbps');
        idleCap.setAttribute('title', 'Speed cap: ' + capMbps + ' Mbps');
        tdSpeed.appendChild(idleCap);
      } else {
        tdSpeed.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdSpeed);

      // 8. Remaining
      var tdRem = el('td');
      tdRem.appendChild(buildRemainingPill(u));
      tr.appendChild(tdRem);

      // 9. Expiry
      var tdExp = el('td');
      tdExp.appendChild(buildExpiryBadge(u));
      tr.appendChild(tdExp);

      // 10. Actions (Far right — non-destructive group + divider + Delete)
      var tdAct = el('td', 'uact-col');
      var actRow = el('div', 'uact-row');
      actRow.appendChild(makeIconActionBtn('qr', 'QR / Share', 'qr', u.username, 'is-qr'));
      actRow.appendChild(makeIconActionBtn('info', 'Subscriber Info', 'info', u.username, 'is-info'));
      actRow.appendChild(makeIconActionBtn('reset', 'Reset Traffic', 'reset-quota', u.username, ''));
      actRow.appendChild(makeIconActionBtn('edit', 'Edit', 'edit', u.username, ''));
      var actDiv = el('span', 'uact-divider');
      actDiv.setAttribute('aria-hidden', 'true');
      actRow.appendChild(actDiv);
      actRow.appendChild(makeIconActionBtn('delete', 'Delete', 'delete', u.username, 'is-danger'));
      tdAct.appendChild(actRow);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    syncSelectAllCheckbox();
    syncBulkBarUI();
  }

  function loadUsers() {
    return apiFetch('/api/v1/users')
      .then(function (data) {
        state.allUsers = (data && data.users) ? data.users : [];
        pruneSelectedUsers();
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
    var p = Promise.all([loadGroups(), loadUsers(), loadPlans()]);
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
  function closeModals(force) {
    if (state.modalLocked && !force) {
      showToast('Confirm you have saved the recovery codes before closing.', true);
      return;
    }
    state.modalLocked = false;
    var bd = byId('modal-backdrop');
    if (bd) bd.classList.add('is-hidden');
    var boxes = [
      'modal-create-user',
      'modal-edit-user',
      'modal-user-qr',
      'modal-user-info',
      'modal-plans',
      'modal-bulk-delete',
      'modal-2fa-setup',
      'modal-2fa-regen',
      'modal-restore-confirm',
      'modal-confirm'
    ];
    for (var i = 0; i < boxes.length; i++) {
      var b = byId(boxes[i]);
      if (b) b.classList.add('is-hidden');
    }
    var qrImg = byId('tfa-qr-img');
    if (qrImg) qrImg.removeAttribute('src');
    clearNode(byId('tfa-recovery-grid'));
    state.twoFASetup = { step: 1, setupToken: '', secret: '', recoveryCodes: [] };
    state.restoreTarget = null;
    state.confirmFn = null;
    state.infoUsername = null;
    state.editUserSnapshot = null;
    state.confirmDeletePlanId = null;
  }

  function openModal(boxId) {
    closeModals(true);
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
    byId('cu-speed-mbps').value = '0';
    byId('cu-reset-cycle').value = 'none';
    byId('cu-egress-mode').value = 'inherit';
    state.activeCreatePlanId = null;
    hideCreateSavePlanBox();
    syncCreateQuotaChips('50');
    syncCreateDaysChips('30');
    syncCreateSpeedChips('0');
    applyCreatePreset('vless');
    applyInboundSelectionToForm('cu', []);
    renderCreatePlanChips();
    loadPlans();
    loadInbounds().then(function () {
      if (state.inboundModes.cu === 'all') renderInboundCheckboxes('cu', []);
    });
    openModal('modal-create-user');
    byId('cu-username').focus();
  }

  /* User Plans (Presets) CRUD & Create Modal Selector */
  function bytesToGiBString(bytes) {
    var n = Number(bytes || 0);
    if (!n || n <= 0) return '0';
    var gib = n / GiB;
    return String(Number(gib.toFixed(2)));
  }

  function syncCreateQuotaChips(valStr) {
    var qBtns = document.querySelectorAll('[data-cu-quota]');
    for (var i = 0; i < qBtns.length; i++) {
      qBtns[i].classList.toggle('is-active', qBtns[i].getAttribute('data-cu-quota') === String(valStr));
    }
  }

  function syncCreateDaysChips(valStr) {
    var dBtns = document.querySelectorAll('[data-cu-days]');
    for (var i = 0; i < dBtns.length; i++) {
      dBtns[i].classList.toggle('is-active', dBtns[i].getAttribute('data-cu-days') === String(valStr));
    }
  }

  function syncCreateSpeedChips(valStr) {
    var sBtns = document.querySelectorAll('[data-cu-speed]');
    var target = String(valStr === '' ? '0' : valStr);
    for (var i = 0; i < sBtns.length; i++) {
      sBtns[i].classList.toggle('is-active', sBtns[i].getAttribute('data-cu-speed') === target);
    }
  }

  function detectProtoPreset(protos) {
    var set = {};
    for (var i = 0; i < protos.length; i++) set[String(protos[i]).toLowerCase()] = true;
    var hasSSH = Boolean(set.ssh);
    var hasTCP = Boolean(set.vless_tcp);
    var hasWS = Boolean(set.vless_ws);
    if (!hasSSH && hasTCP && hasWS) return 'vless';
    if (hasSSH && !hasTCP && !hasWS) return 'ssh';
    if (hasSSH && hasTCP && hasWS) return 'combo';
    return '';
  }

  function formatPlanChipMeta(p) {
    var parts = [];
    parts.push(p.quota_bytes > 0 ? formatBytes(p.quota_bytes) : 'Unl');
    var pCycle = normalizeQuotaResetCycle(p.quota_reset_cycle);
    if (pCycle !== 'none') {
      parts.push(formatQuotaResetCycleShort(pCycle));
    }
    if (p.expiry_days > 0) {
      parts.push(p.expiry_days + 'd' + (p.start_after_first_use ? ' 1st' : ''));
    } else {
      parts.push('No exp');
    }
    parts.push((p.max_devices || 1) + 'dvc');
    var pSpeed = Math.max(0, parseInt(p.max_speed_mbps || 0, 10) || 0);
    if (pSpeed > 0) {
      parts.push(pSpeed + 'M');
    }
    if (Array.isArray(p.allowed_inbounds) && p.allowed_inbounds.length > 0) {
      parts.push(p.allowed_inbounds.length + ' inb');
    }
    var pEgress = normalizeEgressMode(p.egress_mode);
    if (pEgress !== 'inherit') {
      parts.push(formatEgressModeBadge(pEgress));
    }
    return parts.join(' · ');
  }

  function loadPlans() {
    return apiFetch('/api/v1/plans')
      .then(function (res) {
        state.plans = (res && Array.isArray(res.plans)) ? res.plans : [];
        state.plansLoaded = true;
        renderCreatePlanChips();
        renderPlansModalList();
        return state.plans;
      })
      .catch(function () {
        return state.plans;
      });
  }

  function renderCreatePlanChips() {
    var wrap = byId('cu-plan-chips');
    if (!wrap) return;
    clearNode(wrap);
    if (!state.plans.length) {
      wrap.appendChild(el('span', 'cu-plan-empty', 'No saved plans yet. Configure fields below and click "Save current as plan".'));
      return;
    }
    for (var i = 0; i < state.plans.length; i++) {
      var p = state.plans[i];
      var cls = 'cu-plan-chip' + (state.activeCreatePlanId === p.id ? ' is-active' : '');
      var btn = el('button', cls);
      btn.type = 'button';
      btn.setAttribute('data-apply-plan', String(p.id));
      btn.appendChild(el('span', '', p.name));
      btn.appendChild(el('span', 'cu-plan-chip-meta mono-num', formatPlanChipMeta(p)));
      wrap.appendChild(btn);
    }
  }

  function findPlanById(id) {
    var target = Number(id);
    for (var i = 0; i < state.plans.length; i++) {
      if (Number(state.plans[i].id) === target) return state.plans[i];
    }
    return null;
  }

  function applyPlanToCreateForm(planId) {
    var p = findPlanById(planId);
    if (!p) return;
    state.activeCreatePlanId = p.id;
    renderCreatePlanChips();

    var protos = Array.isArray(p.protocols) && p.protocols.length ? p.protocols : ['ssh'];
    var hasSSH = protos.indexOf('ssh') !== -1;
    var hasTCP = protos.indexOf('vless_tcp') !== -1;
    var hasWS = protos.indexOf('vless_ws') !== -1;
    byId('cu-proto-ssh').checked = hasSSH;
    byId('cu-proto-vtcp').checked = hasTCP;
    byId('cu-proto-vws').checked = hasWS;

    var detected = detectProtoPreset(protos);
    var pBtns = document.querySelectorAll('[data-create-preset]');
    for (var i = 0; i < pBtns.length; i++) {
      pBtns[i].classList.toggle('is-active', pBtns[i].getAttribute('data-create-preset') === detected);
    }
    syncCreatePasswordVisibility();

    var qStr = bytesToGiBString(p.quota_bytes);
    byId('cu-quota-gb').value = qStr;
    syncCreateQuotaChips(qStr);

    var dStr = String(p.expiry_days || 0);
    byId('cu-expiry-days').value = dStr;
    syncCreateDaysChips(dStr);

    byId('cu-first-use').checked = Boolean(p.start_after_first_use) && Number(p.expiry_days || 0) > 0;
    byId('cu-max-devices').value = String(p.max_devices || 1);
    var sStr = String(Math.max(0, parseInt(p.max_speed_mbps || 0, 10) || 0));
    byId('cu-speed-mbps').value = sStr;
    syncCreateSpeedChips(sStr);
    byId('cu-reset-cycle').value = normalizeQuotaResetCycle(p.quota_reset_cycle);
    byId('cu-egress-mode').value = normalizeEgressMode(p.egress_mode);
    byId('cu-group').value = p.group_name || '';
    byId('cu-note').value = p.note || '';
    applyInboundSelectionToForm('cu', p.allowed_inbounds || []);
    showToast('Applied plan "' + p.name + '"', false);
  }

  function hideCreateSavePlanBox() {
    var box = byId('cu-save-plan-box');
    var inp = byId('cu-save-plan-name');
    if (box) box.classList.add('is-hidden');
    if (inp) inp.value = '';
  }

  function toggleCreateSavePlanBox() {
    var box = byId('cu-save-plan-box');
    var inp = byId('cu-save-plan-name');
    if (!box) return;
    var opening = box.classList.contains('is-hidden');
    box.classList.toggle('is-hidden', !opening);
    if (opening && inp) {
      inp.value = '';
      inp.focus();
    }
  }

  function saveCurrentCreateFormAsPlan() {
    var nameInp = byId('cu-save-plan-name');
    var name = nameInp ? nameInp.value.trim() : '';
    if (!name || name.length > 64) {
      showToast('Enter a plan name (1–64 characters).', true);
      if (nameInp) nameInp.focus();
      return;
    }
    var protos = [];
    if (byId('cu-proto-ssh').checked) protos.push('ssh');
    if (byId('cu-proto-vtcp').checked) protos.push('vless_tcp');
    if (byId('cu-proto-vws').checked) protos.push('vless_ws');
    if (!protos.length) {
      showToast('Select at least one protocol before saving plan.', true);
      return;
    }
    var quotaGB = Math.max(0, Number(byId('cu-quota-gb').value || 0));
    var quotaBytes = Math.round(quotaGB * GiB);
    var maxDevices = parseInt(byId('cu-max-devices').value || '1', 10);
    if (isNaN(maxDevices) || maxDevices < 1 || maxDevices > 100) {
      showToast('Max devices must be between 1 and 100.', true);
      return;
    }
    var days = parseInt(byId('cu-expiry-days').value || '0', 10);
    if (isNaN(days) || days < 0 || days > 3650) {
      showToast('Validity days must be between 0 and 3650.', true);
      return;
    }
    var firstUse = Boolean(byId('cu-first-use').checked) && days > 0;
    var speedMbps = parseSpeedCapMbps(byId('cu-speed-mbps').value);
    if (speedMbps < 0) {
      showToast('Speed cap must be a whole number between 0 and 10000 Mbps.', true);
      return;
    }
    var resetCycleRaw = byId('cu-reset-cycle').value;
    if (!isValidQuotaResetCycle(resetCycleRaw)) {
      showToast('Invalid quota auto-reset cycle.', true);
      return;
    }
    var egressRaw = byId('cu-egress-mode').value;
    if (!isValidEgressMode(egressRaw)) {
      showToast('Invalid egress mode.', true);
      return;
    }
    var cuInb = readInboundSelection('cu');
    if (cuInb.restricted && !cuInb.ids.length) {
      showToast('Select at least one inbound or switch to All Active Inbounds.', true);
      return;
    }

    var btn = byId('cu-save-plan-confirm-btn');
    if (btn) btn.disabled = true;
    apiFetch('/api/v1/plans', {
      method: 'POST',
      body: {
        name: name,
        quota_bytes: quotaBytes,
        quota_reset_cycle: normalizeQuotaResetCycle(resetCycleRaw),
        expiry_days: days,
        start_after_first_use: firstUse,
        max_devices: maxDevices,
        max_speed_mbps: speedMbps,
        protocols: protos,
        allowed_inbounds: cuInb.ids,
        egress_mode: normalizeEgressMode(egressRaw),
        group_name: byId('cu-group').value.trim(),
        note: byId('cu-note').value.trim()
      }
    })
      .then(function (created) {
        state.activeCreatePlanId = created.id;
        hideCreateSavePlanBox();
        showToast('Saved plan "' + created.name + '"', false);
        return loadPlans();
      })
      .catch(function (err) {
        showToast('Save plan failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  function syncPlanQuotaChips(valStr) {
    var btns = document.querySelectorAll('[data-pl-quota]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-pl-quota') === String(valStr));
    }
  }

  function syncPlanDaysChips(valStr) {
    var btns = document.querySelectorAll('[data-pl-days]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-pl-days') === String(valStr));
    }
  }

  function syncPlanSpeedChips(valStr) {
    var btns = document.querySelectorAll('[data-plan-speed]');
    var target = String(valStr === '' ? '0' : valStr);
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-plan-speed') === target);
    }
  }

  function applyPlanFormPreset(preset) {
    var btns = document.querySelectorAll('[data-plan-preset]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('is-active', btns[i].getAttribute('data-plan-preset') === preset);
    }
    var ssh = byId('pl-proto-ssh');
    var vtcp = byId('pl-proto-vtcp');
    var vws = byId('pl-proto-vws');
    if (preset === 'vless') {
      if (ssh) ssh.checked = false;
      if (vtcp) vtcp.checked = true;
      if (vws) vws.checked = true;
    } else if (preset === 'ssh') {
      if (ssh) ssh.checked = true;
      if (vtcp) vtcp.checked = false;
      if (vws) vws.checked = false;
    } else if (preset === 'combo') {
      if (ssh) ssh.checked = true;
      if (vtcp) vtcp.checked = true;
      if (vws) vws.checked = true;
    }
  }

  function resetPlanEditorForm() {
    state.editingPlanId = null;
    clearModalAlert('plan-form-error');
    var form = byId('plan-editor-form');
    if (form) form.reset();
    byId('plan-edit-id').value = '';
    byId('pl-name').value = '';
    byId('pl-group').value = '';
    byId('pl-quota-gb').value = '50';
    byId('pl-max-devices').value = '2';
    byId('pl-expiry-days').value = '30';
    byId('pl-first-use').checked = true;
    byId('plan-speed-mbps').value = '0';
    byId('plan-reset-cycle').value = 'none';
    byId('plan-egress-mode').value = 'inherit';
    byId('pl-note').value = '';
    applyPlanFormPreset('vless');
    applyInboundSelectionToForm('pl', []);
    syncPlanQuotaChips('50');
    syncPlanDaysChips('30');
    syncPlanSpeedChips('0');
    setText('plan-form-heading', 'Create New Plan');
    setText('plan-submit-btn', 'Create Plan');
    var cancelBtn = byId('plan-cancel-edit-btn');
    if (cancelBtn) cancelBtn.classList.add('is-hidden');
    renderPlansModalList();
  }

  function startEditPlan(planId) {
    var p = findPlanById(planId);
    if (!p) return;
    state.editingPlanId = p.id;
    state.confirmDeletePlanId = null;
    clearModalAlert('plan-form-error');
    byId('plan-edit-id').value = String(p.id);
    byId('pl-name').value = p.name || '';
    byId('pl-group').value = p.group_name || '';

    var protos = Array.isArray(p.protocols) && p.protocols.length ? p.protocols : ['ssh'];
    byId('pl-proto-ssh').checked = protos.indexOf('ssh') !== -1;
    byId('pl-proto-vtcp').checked = protos.indexOf('vless_tcp') !== -1;
    byId('pl-proto-vws').checked = protos.indexOf('vless_ws') !== -1;
    var detected = detectProtoPreset(protos);
    var pBtns = document.querySelectorAll('[data-plan-preset]');
    for (var i = 0; i < pBtns.length; i++) {
      pBtns[i].classList.toggle('is-active', pBtns[i].getAttribute('data-plan-preset') === detected);
    }

    var qStr = bytesToGiBString(p.quota_bytes);
    byId('pl-quota-gb').value = qStr;
    syncPlanQuotaChips(qStr);

    var dStr = String(p.expiry_days || 0);
    byId('pl-expiry-days').value = dStr;
    syncPlanDaysChips(dStr);

    byId('pl-first-use').checked = Boolean(p.start_after_first_use) && Number(p.expiry_days || 0) > 0;
    byId('pl-max-devices').value = String(p.max_devices || 1);
    var pSpeedStr = String(Math.max(0, parseInt(p.max_speed_mbps || 0, 10) || 0));
    byId('plan-speed-mbps').value = pSpeedStr;
    syncPlanSpeedChips(pSpeedStr);
    byId('plan-reset-cycle').value = normalizeQuotaResetCycle(p.quota_reset_cycle);
    byId('plan-egress-mode').value = normalizeEgressMode(p.egress_mode);
    byId('pl-note').value = p.note || '';
    applyInboundSelectionToForm('pl', p.allowed_inbounds || []);

    setText('plan-form-heading', 'Edit Plan — ' + p.name);
    setText('plan-submit-btn', 'Save Changes');
    var cancelBtn = byId('plan-cancel-edit-btn');
    if (cancelBtn) cancelBtn.classList.remove('is-hidden');
    renderPlansModalList();
    byId('pl-name').focus();
  }

  function openPlansModal() {
    state.confirmDeletePlanId = null;
    resetPlanEditorForm();
    openModal('modal-plans');
    loadPlans();
    loadInbounds().then(function () {
      if (!state.editingPlanId && state.inboundModes.pl === 'all') {
        renderInboundCheckboxes('pl', []);
      }
    });
  }

  function renderPlansModalList() {
    setText('plans-count-pill', state.plans.length + ' / 100');
    var wrap = byId('plans-list-wrap');
    if (!wrap) return;
    clearNode(wrap);
    if (!state.plans.length) {
      wrap.appendChild(el('div', 'empty-box', 'No plans saved yet. Create a reusable subscriber preset on the right.'));
      return;
    }

    for (var i = 0; i < state.plans.length; i++) {
      var p = state.plans[i];
      var isEditing = state.editingPlanId === p.id;
      var card = el('div', 'plan-card' + (isEditing ? ' is-editing' : ''));

      var head = el('div', 'plan-card-head');
      var nameEl = el('span', 'plan-card-name', p.name);
      nameEl.setAttribute('title', p.name);
      head.appendChild(nameEl);

      var actions = el('div', 'plan-card-actions');
      if (state.confirmDeletePlanId === p.id) {
        var cDel = el('button', 'btn btn-danger btn-sm', 'Confirm');
        cDel.type = 'button';
        cDel.setAttribute('data-plan-del-confirm', String(p.id));
        actions.appendChild(cDel);

        var cCancel = el('button', 'btn btn-subtle btn-sm', 'Cancel');
        cCancel.type = 'button';
        cCancel.setAttribute('data-plan-del-cancel', '1');
        actions.appendChild(cCancel);
      } else {
        var editBtn = el('button', 'btn btn-subtle btn-sm', 'Edit');
        editBtn.type = 'button';
        editBtn.setAttribute('data-plan-edit', String(p.id));
        actions.appendChild(editBtn);

        var delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
        delBtn.type = 'button';
        delBtn.setAttribute('data-plan-del', String(p.id));
        actions.appendChild(delBtn);
      }
      head.appendChild(actions);
      card.appendChild(head);

      var meta = el('div', 'plan-card-meta');
      var protos = Array.isArray(p.protocols) && p.protocols.length ? p.protocols : ['ssh'];
      for (var k = 0; k < protos.length; k++) {
        meta.appendChild(el('span', protoPillClass(protos[k]), String(protos[k]).toUpperCase().replace('_', '-')));
      }
      meta.appendChild(el('span', 'pill pill-mono', p.quota_bytes > 0 ? formatBytes(p.quota_bytes) : 'Unlimited'));
      if (p.expiry_days > 0) {
        meta.appendChild(el('span', 'pill pill-mono', p.expiry_days + 'd' + (p.start_after_first_use ? ' · 1st use' : '')));
      } else {
        meta.appendChild(el('span', 'pill pill-mono', 'No expiry'));
      }
      meta.appendChild(el('span', 'pill pill-mono', (p.max_devices || 1) + ' dev'));
      var pSpeedCap = Math.max(0, parseInt(p.max_speed_mbps || 0, 10) || 0);
      if (pSpeedCap > 0) {
        meta.appendChild(el('span', 'pill pill-mono cap-pill', pSpeedCap + ' Mbps'));
      }
      var pResetCycle = normalizeQuotaResetCycle(p.quota_reset_cycle);
      if (pResetCycle !== 'none') {
        meta.appendChild(el('span', 'pill pill-mono cycle-pill', pResetCycle === 'weekly' ? '↻ Weekly' : '↻ Monthly'));
      }
      var pEgressMode = normalizeEgressMode(p.egress_mode);
      if (pEgressMode !== 'inherit') {
        var pEgPill = el('span', egressModePillClass(pEgressMode), formatEgressModeBadge(pEgressMode));
        pEgPill.setAttribute('title', 'Egress mode: ' + formatEgressModeLabel(pEgressMode));
        meta.appendChild(pEgPill);
      }
      if (p.group_name) {
        meta.appendChild(el('span', 'pill pill-accent', p.group_name));
      }
      if (Array.isArray(p.allowed_inbounds) && p.allowed_inbounds.length > 0) {
        for (var pi = 0; pi < p.allowed_inbounds.length; pi++) {
          meta.appendChild(el('span', 'pill pill-mono pill-inbound', p.allowed_inbounds[pi]));
        }
      } else {
        meta.appendChild(el('span', 'pill pill-mono', 'All inbounds'));
      }
      card.appendChild(meta);

      if (p.note) {
        var noteEl = el('div', 'plan-card-note', p.note);
        noteEl.setAttribute('title', p.note);
        card.appendChild(noteEl);
      }
      wrap.appendChild(card);
    }
  }

  function submitPlanEditorForm(ev) {
    ev.preventDefault();
    clearModalAlert('plan-form-error');

    var name = byId('pl-name').value.trim();
    if (!name || name.length > 64) {
      showModalAlert('plan-form-error', 'Plan name must be 1–64 characters.');
      byId('pl-name').focus();
      return;
    }
    var protos = [];
    if (byId('pl-proto-ssh').checked) protos.push('ssh');
    if (byId('pl-proto-vtcp').checked) protos.push('vless_tcp');
    if (byId('pl-proto-vws').checked) protos.push('vless_ws');
    if (!protos.length) {
      showModalAlert('plan-form-error', 'Select at least one protocol.');
      return;
    }
    var quotaGB = Math.max(0, Number(byId('pl-quota-gb').value || 0));
    var quotaBytes = Math.round(quotaGB * GiB);
    var maxDevices = parseInt(byId('pl-max-devices').value || '0', 10);
    if (isNaN(maxDevices) || maxDevices < 1 || maxDevices > 100) {
      showModalAlert('plan-form-error', 'Max devices must be between 1 and 100.');
      return;
    }
    var days = parseInt(byId('pl-expiry-days').value || '0', 10);
    if (isNaN(days) || days < 0 || days > 3650) {
      showModalAlert('plan-form-error', 'Validity days must be between 0 and 3650.');
      return;
    }
    var firstUse = Boolean(byId('pl-first-use').checked);
    if (firstUse && days <= 0) {
      showModalAlert('plan-form-error', 'Start after first use requires validity days > 0.');
      return;
    }
    var speedMbps = parseSpeedCapMbps(byId('plan-speed-mbps').value);
    if (speedMbps < 0) {
      showModalAlert('plan-form-error', 'Speed cap must be a whole number between 0 and 10000 Mbps.');
      return;
    }
    var resetCycleRaw = byId('plan-reset-cycle').value;
    if (!isValidQuotaResetCycle(resetCycleRaw)) {
      showModalAlert('plan-form-error', 'Quota auto-reset cycle must be None, Weekly, or Monthly.');
      return;
    }
    var egressRaw = byId('plan-egress-mode').value;
    if (!isValidEgressMode(egressRaw)) {
      showModalAlert('plan-form-error', 'Invalid egress mode.');
      return;
    }
    var groupName = byId('pl-group').value.trim();
    if (groupName.length > 64) {
      showModalAlert('plan-form-error', 'Group name must be at most 64 characters.');
      return;
    }
    var note = byId('pl-note').value.trim();
    if (note.length > 200) {
      showModalAlert('plan-form-error', 'Note must be at most 200 characters.');
      return;
    }

    var plInb = readInboundSelection('pl');
    if (plInb.restricted && !plInb.ids.length) {
      showModalAlert('plan-form-error', 'Select at least one inbound or choose All Active.');
      return;
    }

    var payload = {
      name: name,
      quota_bytes: quotaBytes,
      quota_reset_cycle: normalizeQuotaResetCycle(resetCycleRaw),
      expiry_days: days,
      start_after_first_use: firstUse,
      max_devices: maxDevices,
      max_speed_mbps: speedMbps,
      protocols: protos,
      allowed_inbounds: plInb.ids,
      egress_mode: normalizeEgressMode(egressRaw),
      group_name: groupName,
      note: note
    };

    var editId = state.editingPlanId;
    var url = editId ? ('/api/v1/plans/' + encodeURIComponent(String(editId))) : '/api/v1/plans';
    var method = editId ? 'PUT' : 'POST';
    var btn = byId('plan-submit-btn');
    if (btn) btn.disabled = true;

    apiFetch(url, { method: method, body: payload })
      .then(function (saved) {
        showToast((editId ? 'Updated plan "' : 'Created plan "') + saved.name + '"', false);
        return loadPlans().then(function () {
          resetPlanEditorForm();
        });
      })
      .catch(function (err) {
        showModalAlert('plan-form-error', err.message || 'Failed to save plan.');
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  function deletePlanById(planId) {
    apiFetch('/api/v1/plans/' + encodeURIComponent(String(planId)), { method: 'DELETE' })
      .then(function (res) {
        if (state.editingPlanId === Number(planId)) {
          resetPlanEditorForm();
        }
        if (state.activeCreatePlanId === Number(planId)) {
          state.activeCreatePlanId = null;
        }
        state.confirmDeletePlanId = null;
        showToast('Deleted plan "' + (res && res.name ? res.name : '#' + planId) + '"', false);
        return loadPlans();
      })
      .catch(function (err) {
        showToast('Delete plan failed: ' + err.message, true);
      });
  }

  /* Bulk User Selection & Actions */
  function getSelectedUsernames() {
    var out = Object.keys(state.selectedUsers || {});
    out.sort();
    return out;
  }

  function pruneSelectedUsers() {
    var existing = {};
    for (var i = 0; i < state.allUsers.length; i++) {
      existing[state.allUsers[i].username] = true;
    }
    var keys = Object.keys(state.selectedUsers || {});
    for (var k = 0; k < keys.length; k++) {
      if (!existing[keys[k]]) delete state.selectedUsers[keys[k]];
    }
  }

  function syncSelectAllCheckbox() {
    var master = byId('users-select-all-chk');
    if (!master) return;
    var page = state.users || [];
    if (!page.length) {
      master.checked = false;
      master.indeterminate = false;
      return;
    }
    var selectedOnPage = 0;
    for (var i = 0; i < page.length; i++) {
      if (state.selectedUsers[page[i].username]) selectedOnPage++;
    }
    master.checked = selectedOnPage === page.length;
    master.indeterminate = selectedOnPage > 0 && selectedOnPage < page.length;
  }

  function renderBulkGroupChips() {
    var wrap = byId('bulk-group-chips');
    if (!wrap) return;
    clearNode(wrap);
    var groups = state.groupsList || [];
    var limit = Math.min(groups.length, 8);
    for (var i = 0; i < limit; i++) {
      var g = groups[i];
      var chip = el('button', 'pick-chip', g.name);
      chip.type = 'button';
      chip.setAttribute('data-bulk-grp-pick', g.name);
      wrap.appendChild(chip);
    }
  }

  function setBulkSubpanel(which) {
    state.bulkSubpanel = (state.bulkSubpanel === which) ? '' : which;
    syncBulkBarUI();
    if (state.bulkSubpanel === 'extend') {
      var dInp = byId('bulk-extend-days-input');
      if (dInp) dInp.focus();
    } else if (state.bulkSubpanel === 'group') {
      renderBulkGroupChips();
      var gInp = byId('bulk-group-input');
      if (gInp) gInp.focus();
    } else if (state.bulkSubpanel === 'inbounds') {
      applyInboundSelectionToForm('bulk', []);
      if (!state.inboundsLoaded) {
        loadInbounds().then(function () {
          renderInboundCheckboxes('bulk', []);
        });
      }
    }
  }

  function syncBulkBarUI() {
    var bar = byId('users-bulk-bar');
    if (!bar) return;
    var selected = getSelectedUsernames();
    var count = selected.length;
    bar.classList.toggle('is-hidden', count === 0);
    setText('bulk-selected-count', count + ' selected');
    if (count === 0) {
      state.bulkSubpanel = '';
    }

    var extPanel = byId('bulk-extend-panel');
    var grpPanel = byId('bulk-group-panel');
    var inbPanel = byId('bulk-inbounds-panel');
    var extToggle = byId('bulk-extend-toggle-btn');
    var grpToggle = byId('bulk-group-toggle-btn');
    var inbToggle = byId('bulk-inbounds-toggle-btn');
    var showExt = count > 0 && state.bulkSubpanel === 'extend';
    var showGrp = count > 0 && state.bulkSubpanel === 'group';
    var showInb = count > 0 && state.bulkSubpanel === 'inbounds';
    if (extPanel) extPanel.classList.toggle('is-hidden', !showExt);
    if (grpPanel) grpPanel.classList.toggle('is-hidden', !showGrp);
    if (inbPanel) inbPanel.classList.toggle('is-hidden', !showInb);
    if (extToggle) extToggle.setAttribute('aria-expanded', showExt ? 'true' : 'false');
    if (grpToggle) grpToggle.setAttribute('aria-expanded', showGrp ? 'true' : 'false');
    if (inbToggle) inbToggle.setAttribute('aria-expanded', showInb ? 'true' : 'false');

    var btns = bar.querySelectorAll('button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].disabled = Boolean(state.bulkBusy);
    }
  }

  function clearBulkSelection() {
    state.selectedUsers = {};
    state.bulkSubpanel = '';
    renderUsersTable();
  }

  function toggleSelectUser(username, checked) {
    if (!username) return;
    if (checked) {
      if (!state.selectedUsers[username] && getSelectedUsernames().length >= 200) {
        showToast('Bulk actions support up to 200 users at a time.', true);
        renderUsersTable();
        return;
      }
      state.selectedUsers[username] = true;
    } else {
      delete state.selectedUsers[username];
    }
    var boxes = document.querySelectorAll('[data-bulk-user]');
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].getAttribute('data-bulk-user') === username) {
        var tr = boxes[i].closest('tr');
        if (tr) tr.classList.toggle('is-selected', Boolean(checked));
      }
    }
    syncSelectAllCheckbox();
    syncBulkBarUI();
  }

  function toggleSelectCurrentPage(checked) {
    var page = state.users || [];
    if (checked) {
      var curCount = getSelectedUsernames().length;
      var capped = false;
      for (var i = 0; i < page.length; i++) {
        var uname = page[i].username;
        if (!state.selectedUsers[uname]) {
          if (curCount >= 200) {
            capped = true;
            break;
          }
          state.selectedUsers[uname] = true;
          curCount++;
        }
      }
      if (capped) {
        showToast('Selection capped at 200 users per bulk request.', true);
      }
    } else {
      for (var j = 0; j < page.length; j++) {
        delete state.selectedUsers[page[j].username];
      }
    }
    renderUsersTable();
  }

  function openBulkDeleteModal(usernames) {
    setText('bulk-delete-count-pill', usernames.length + (usernames.length === 1 ? ' user' : ' users'));
    var pillsWrap = byId('bulk-delete-pills');
    clearNode(pillsWrap);
    for (var i = 0; i < usernames.length; i++) {
      pillsWrap.appendChild(el('span', 'pill pill-mono pill-danger', usernames[i]));
    }
    var inp = byId('bulk-delete-confirm-input');
    var subBtn = byId('bulk-delete-submit-btn');
    if (inp) inp.value = '';
    if (subBtn) subBtn.disabled = true;
    openModal('modal-bulk-delete');
    if (inp) inp.focus();
  }

  function executeBulkAction(action, extraBody) {
    var usernames = getSelectedUsernames();
    if (!usernames.length || state.bulkBusy) return Promise.resolve();

    var payload = {
      action: action,
      usernames: usernames
    };
    if (extraBody) {
      var ks = Object.keys(extraBody);
      for (var i = 0; i < ks.length; i++) payload[ks[i]] = extraBody[ks[i]];
    }

    state.bulkBusy = true;
    syncBulkBarUI();

    return apiFetch('/api/v1/users/bulk', { method: 'POST', body: payload })
      .then(function (res) {
        var affected = Number((res && res.affected) || 0);
        var kicked = Number((res && res.kicked_sessions) || 0);
        var skipped = (res && typeof res.skipped_unlimited === 'number') ? res.skipped_unlimited : 0;
        var msg = 'Bulk ' + action.replace('_', ' ') + ': ' + affected + ' user(s) updated';
        if (action === 'delete') msg = 'Deleted ' + affected + ' subscriber(s)';
        else if (action === 'kick') msg = 'Kicked ' + kicked + ' active session(s) across ' + affected + ' user(s)';
        if (skipped > 0) msg += ' · ' + skipped + ' unlimited skipped';
        if (action !== 'kick' && kicked > 0) msg += ' · ' + kicked + ' session(s) kicked';
        showToast(msg, false);

        state.bulkSubpanel = '';
        if (action === 'delete') {
          state.selectedUsers = {};
          closeModals(true);
        }
        return Promise.all([loadGroups(), loadUsers()]);
      })
      .catch(function (err) {
        showToast('Bulk ' + action + ' failed: ' + err.message, true);
      })
      .finally(function () {
        state.bulkBusy = false;
        syncBulkBarUI();
      });
  }

  function handleBulkBarAction(action) {
    var usernames = getSelectedUsernames();
    if (!usernames.length) return;
    if (action === 'delete') {
      openBulkDeleteModal(usernames);
      return;
    }
    if (action === 'reset_traffic') {
      askConfirm(
        'Reset Traffic (Bulk)',
        'Zero uploaded/downloaded byte counters for ' + usernames.length + ' selected subscriber(s)?',
        function () {
          closeModals(true);
          executeBulkAction('reset_traffic');
        }
      );
      return;
    }
    if (action === 'kick') {
      askConfirm(
        'Kick Sessions (Bulk)',
        'Immediately disconnect all active sessions for ' + usernames.length + ' selected subscriber(s)?',
        function () {
          closeModals(true);
          executeBulkAction('kick');
        }
      );
      return;
    }
    executeBulkAction(action);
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
    var speedMbps = parseSpeedCapMbps(byId('cu-speed-mbps').value);
    if (speedMbps < 0) {
      showToast('Speed cap must be a whole number between 0 and 10000 Mbps.', true);
      return;
    }
    var resetCycleRaw = byId('cu-reset-cycle').value;
    if (!isValidQuotaResetCycle(resetCycleRaw)) {
      showToast('Quota auto-reset cycle must be None, Weekly, or Monthly.', true);
      return;
    }
    var egressRaw = byId('cu-egress-mode').value;
    if (!isValidEgressMode(egressRaw)) {
      showToast('Invalid egress mode.', true);
      return;
    }
    var cuInb = readInboundSelection('cu');
    if (cuInb.restricted && !cuInb.ids.length) {
      showToast('Select at least one inbound or switch to All Active Inbounds.', true);
      return;
    }

    var payload = {
      username: username,
      password: hasSSH ? rawPass : '',
      protocols: protos,
      allowed_inbounds: cuInb.ids,
      egress_mode: normalizeEgressMode(egressRaw),
      group_name: byId('cu-group').value.trim(),
      max_devices: maxDevices,
      max_speed_mbps: speedMbps,
      quota_bytes: quotaBytes,
      quota_reset_cycle: normalizeQuotaResetCycle(resetCycleRaw),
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
    var uEgressInfo = normalizeEgressMode(u.egress_mode);
    if (headPills) {
      headPills.appendChild(buildOnlinePill(u));
      headPills.appendChild(el('span', 'pill ' + (u.locked ? 'pill-danger' : 'pill-accent'), u.locked ? 'Locked' : 'Enabled'));
      if (uEgressInfo !== 'inherit') {
        var headEgPill = el('span', egressModePillClass(uEgressInfo), formatEgressModeBadge(uEgressInfo));
        headEgPill.setAttribute('title', 'Egress mode: ' + formatEgressModeLabel(uEgressInfo));
        headPills.appendChild(headEgPill);
      }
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

    if (uEgressInfo !== 'inherit') {
      var egressInfoVal = el('div', 'uinfo-val');
      egressInfoVal.appendChild(el('span', egressModePillClass(uEgressInfo), formatEgressModeBadge(uEgressInfo)));
      egressInfoVal.appendChild(el('span', 'field-hint', formatEgressModeLabel(uEgressInfo)));
      trafficGrid.appendChild(makeInfoItem('Egress Mode', egressInfoVal, true));
    }

    var inbVal = el('div', 'uinfo-val');
    var uInbs = Array.isArray(u.allowed_inbounds) ? u.allowed_inbounds : [];
    var uOrphans = Array.isArray(u.orphaned_inbounds) ? u.orphaned_inbounds : [];
    if (!uInbs.length) {
      inbVal.appendChild(el('span', 'pill pill-ok', 'All Active Inbounds'));
    } else {
      for (var ii = 0; ii < uInbs.length; ii++) {
        var isOrph = uOrphans.indexOf(uInbs[ii]) !== -1;
        inbVal.appendChild(el('span', 'pill pill-mono ' + (isOrph ? 'pill-warn' : 'pill-inbound'), isOrph ? (uInbs[ii] + ' (orphaned)') : uInbs[ii]));
      }
    }
    trafficGrid.appendChild(makeInfoItem('Allowed Inbounds', inbVal, true));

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

    var capMbpsInfo = Math.max(0, parseInt(u.max_speed_mbps || 0, 10) || 0);
    var speedLimitVal = el('div', 'uinfo-val');
    if (capMbpsInfo > 0) {
      speedLimitVal.appendChild(el('span', 'pill pill-mono cap-pill', capMbpsInfo + ' Mbps'));
    } else {
      speedLimitVal.appendChild(el('span', 'cell-muted', 'Unlimited'));
    }
    trafficGrid.appendChild(makeInfoItem('Speed Limit', speedLimitVal));

    var resetCycleInfo = normalizeQuotaResetCycle(u.quota_reset_cycle);
    var resetInfoVal = el('div', 'uinfo-val');
    if (resetCycleInfo !== 'none') {
      resetInfoVal.appendChild(el('span', 'pill pill-mono cycle-pill', formatQuotaResetCycleLabel(resetCycleInfo)));
      if (u.next_quota_reset_at) {
        resetInfoVal.appendChild(el('span', 'field-hint mono-num', 'Next: ' + formatShortTime(u.next_quota_reset_at)));
      } else if (u.start_after_first_use && !u.expires_at) {
        resetInfoVal.appendChild(el('span', 'field-hint', 'Starts on first connect'));
      }
    } else {
      resetInfoVal.appendChild(el('span', 'cell-muted', 'None'));
    }
    trafficGrid.appendChild(makeInfoItem('Quota Auto-Reset', resetInfoVal));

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

  function updateEditNextResetHint() {
    var hint = byId('eu-next-reset-hint');
    if (!hint) return;
    var selCycle = normalizeQuotaResetCycle(byId('eu-reset-cycle').value);
    if (selCycle === 'none') {
      hint.textContent = '';
      hint.classList.add('is-hidden');
      return;
    }
    var u = state.editUserSnapshot;
    var clearExp = Boolean(byId('eu-clear-expiry') && byId('eu-clear-expiry').checked);
    var firstUse = Boolean(byId('eu-first-use') && byId('eu-first-use').checked);
    var rawDays = byId('eu-expiry-days') ? byId('eu-expiry-days').value.trim() : '';
    var pendingFirst = false;
    if (!clearExp) {
      if (rawDays !== '') {
        pendingFirst = firstUse && (parseInt(rawDays, 10) || 0) > 0;
      } else {
        pendingFirst = Boolean(state.editPendingFirstUse && firstUse);
      }
    }
    hint.classList.remove('is-hidden');
    if (pendingFirst) {
      hint.textContent = 'Starts on first connect';
    } else if (u && normalizeQuotaResetCycle(u.quota_reset_cycle) === selCycle && u.next_quota_reset_at) {
      hint.textContent = 'Next reset: ' + formatShortTime(u.next_quota_reset_at);
    } else {
      hint.textContent = 'Next reset: ' + (selCycle === 'weekly' ? '7d' : '30d') + ' from save (UTC)';
    }
  }

  function openEditUserModal(u) {
    if (!u) return;
    var pendingFirstUse = Boolean(u.start_after_first_use && !u.expires_at);
    state.editPendingFirstUse = pendingFirstUse;
    state.editUserSnapshot = u;
    setText('eu-title', 'Edit User — ' + u.username);
    byId('eu-username').value = u.username;
    var protos = u.protocols || ['ssh'];
    byId('eu-proto-ssh').checked = protos.indexOf('ssh') !== -1;
    byId('eu-proto-vtcp').checked = protos.indexOf('vless_tcp') !== -1;
    byId('eu-proto-vws').checked = protos.indexOf('vless_ws') !== -1;
    byId('eu-password').value = '';
    byId('eu-group').value = u.group_name || '';
    byId('eu-quota-gb').value = u.quota_bytes > 0 ? Number((u.quota_bytes / GiB).toFixed(2)) : 0;
    syncEditQuotaChips(byId('eu-quota-gb').value);
    byId('eu-max-devices').value = u.max_devices || 1;
    byId('eu-expiry-days').value = (pendingFirstUse && u.expiry_days > 0) ? String(u.expiry_days) : '';
    byId('eu-first-use').checked = pendingFirstUse;
    byId('eu-clear-expiry').checked = false;
    byId('eu-locked').checked = Boolean(u.locked);
    var speedStr = String(Math.max(0, parseInt(u.max_speed_mbps || 0, 10) || 0));
    byId('eu-speed-mbps').value = speedStr;
    syncEditSpeedChips(speedStr);
    byId('eu-reset-cycle').value = normalizeQuotaResetCycle(u.quota_reset_cycle);
    byId('eu-egress-mode').value = normalizeEgressMode(u.egress_mode);
    updateEditNextResetHint();
    byId('eu-note').value = u.note || '';
    var curAllowed = Array.isArray(u.allowed_inbounds) ? u.allowed_inbounds : [];
    applyInboundSelectionToForm('eu', curAllowed);
    if (!state.inboundsLoaded) {
      loadInbounds().then(function () {
        applyInboundSelectionToForm('eu', curAllowed);
      });
    }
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
    var speedMbps = parseSpeedCapMbps(byId('eu-speed-mbps').value);
    if (speedMbps < 0) {
      showToast('Speed cap must be a whole number between 0 and 10000 Mbps.', true);
      return;
    }
    var resetCycleRaw = byId('eu-reset-cycle').value;
    if (!isValidQuotaResetCycle(resetCycleRaw)) {
      showToast('Quota auto-reset cycle must be None, Weekly, or Monthly.', true);
      return;
    }
    var egressRaw = byId('eu-egress-mode').value;
    if (!isValidEgressMode(egressRaw)) {
      showToast('Invalid egress mode.', true);
      return;
    }
    var firstUse = Boolean(byId('eu-first-use').checked);
    var clearExp = Boolean(byId('eu-clear-expiry').checked);
    var rawDays = byId('eu-expiry-days').value.trim();

    if (rawDays === '' && !clearExp) {
      if (firstUse && !state.editPendingFirstUse) {
        showToast('Enter expiry days (> 0) to enable start-after-first-use.', true);
        return;
      }
    }

    var euInb = readInboundSelection('eu');
    if (euInb.restricted && !euInb.ids.length) {
      showToast('Select at least one inbound or switch to All Active Inbounds.', true);
      return;
    }

    var patch = {
      protocols: protos,
      allowed_inbounds: euInb.ids,
      egress_mode: normalizeEgressMode(egressRaw),
      group_name: byId('eu-group').value.trim(),
      quota_bytes: Math.round(quotaGB * GiB),
      quota_reset_cycle: normalizeQuotaResetCycle(resetCycleRaw),
      max_devices: maxDev,
      max_speed_mbps: speedMbps,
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

  function syncEditQuotaChips(val) {
    var target = String(val);
    var chips = document.querySelectorAll('[data-eu-quota]');
    for (var i = 0; i < chips.length; i++) {
      chips[i].classList.toggle('is-active', chips[i].getAttribute('data-eu-quota') === target);
    }
  }

  function syncEditSpeedChips(val) {
    var target = String(val === '' ? '0' : val);
    var chips = document.querySelectorAll('[data-eu-speed]');
    for (var i = 0; i < chips.length; i++) {
      chips[i].classList.toggle('is-active', chips[i].getAttribute('data-eu-speed') === target);
    }
  }

  /* 3. LIVE SESSIONS VIEW — WAVE 3 GROUPED & RAW STREAMS */
  function makeTrafficInline(upBytes, downBytes) {
    var wrap = el('span', 'mono-num');
    wrap.appendChild(el('span', 'traffic-up', '↑ ' + formatBytes(upBytes)));
    wrap.appendChild(el('span', 'traffic-sep', '·'));
    wrap.appendChild(el('span', 'traffic-down', '↓ ' + formatBytes(downBytes)));
    return wrap;
  }

  function sortedProtoList(protoMap) {
    var order = { ssh: 0, vless_tcp: 1, vless_ws: 2 };
    var keys = Object.keys(protoMap || {});
    keys.sort(function (a, b) {
      var ra = order[a] !== undefined ? order[a] : 99;
      var rb = order[b] !== undefined ? order[b] : 99;
      if (ra !== rb) return ra - rb;
      return a.localeCompare(b);
    });
    return keys;
  }

  function buildProtoPillsWrap(protos) {
    var wrap = el('div', 'proto-inline');
    for (var i = 0; i < protos.length; i++) {
      wrap.appendChild(el('span', protoPillClass(protos[i]), String(protos[i]).toUpperCase().replace('_', '-')));
    }
    return wrap;
  }

  function syncSessionsViewToggle() {
    var btns = document.querySelectorAll('[data-sess-view]');
    for (var i = 0; i < btns.length; i++) {
      var isAct = btns[i].getAttribute('data-sess-view') === state.sessionsView;
      btns[i].classList.toggle('is-active', isAct);
      btns[i].setAttribute('aria-pressed', isAct ? 'true' : 'false');
    }
  }

  function computeSessionsSummary(list, userSpeeds) {
    var usersMap = {};
    var devMap = {};
    var totalUpBps = 0;
    var totalDownBps = 0;
    var speeds = userSpeeds || {};
    for (var i = 0; i < list.length; i++) {
      var s = list[i];
      var uname = String(s.username || '');
      var ip = String(s.client_ip || '—');
      if (uname && !usersMap[uname]) {
        usersMap[uname] = true;
        var sp = speeds[uname];
        if (sp) {
          totalUpBps += num0(sp.up_bps);
          totalDownBps += num0(sp.down_bps);
        }
      }
      devMap[uname + '\u0000' + ip] = true;
    }
    return {
      onlineUsers: Object.keys(usersMap).length,
      activeDevices: Object.keys(devMap).length,
      totalStreams: list.length,
      totalUpBps: totalUpBps,
      totalDownBps: totalDownBps
    };
  }

  function renderGroupedSessionsTable(wrap, filtered, nowMs) {
    var groupsMap = {};
    for (var i = 0; i < filtered.length; i++) {
      var s = filtered[i];
      var uname = String(s.username || 'unknown');
      var ip = String(s.client_ip || '—');
      var proto = String(s.proto || 'ssh').toLowerCase();
      var inbId = String(s.inbound_id || '').trim();
      var up = Number(s.up_bytes || 0);
      var down = Number(s.down_bytes || 0);
      var connMs = new Date(s.connected_at).getTime();
      if (isNaN(connMs)) connMs = nowMs;

      var g = groupsMap[uname];
      if (!g) {
        g = {
          username: uname,
          protos: {},
          inbounds: {},
          devicesMap: {},
          streams: 0,
          upBytes: 0,
          downBytes: 0,
          earliestMs: connMs
        };
        groupsMap[uname] = g;
      }
      g.protos[proto] = true;
      if (inbId) g.inbounds[inbId] = true;
      g.streams++;
      g.upBytes += up;
      g.downBytes += down;
      if (connMs < g.earliestMs) g.earliestMs = connMs;

      var d = g.devicesMap[ip];
      if (!d) {
        d = {
          client_ip: ip,
          protos: {},
          inbounds: {},
          streams: 0,
          upBytes: 0,
          downBytes: 0,
          earliestMs: connMs
        };
        g.devicesMap[ip] = d;
      }
      d.protos[proto] = true;
      if (inbId) d.inbounds[inbId] = true;
      d.streams++;
      d.upBytes += up;
      d.downBytes += down;
      if (connMs < d.earliestMs) d.earliestMs = connMs;
    }

    var groupKeys = Object.keys(groupsMap).sort(function (a, b) {
      return a.toLowerCase().localeCompare(b.toLowerCase());
    });

    var tbl = el('table', 'sessions-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Subscriber', 'Protocols', 'Inbound', 'Devices / Client IPs', 'Streams', 'Live Speed', 'Longest Session', 'Action'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var k = 0; k < groupKeys.length; k++) {
      var grp = groupsMap[groupKeys[k]];
      var devKeys = Object.keys(grp.devicesMap).sort();
      var isExp = Boolean(state.expandedSessionUsers[grp.username]);

      var tr = el('tr', 'sess-parent-row' + (isExp ? ' is-expanded' : ''));
      tr.setAttribute('data-sess-toggle-user', grp.username);

      // 1. Subscriber with expand chevron
      var tdSub = el('td');
      var subCell = el('div', 'sess-sub-cell');
      var expBtn = el('button', 'sess-expand-btn', isExp ? '▾' : '▸');
      expBtn.type = 'button';
      expBtn.setAttribute('aria-expanded', isExp ? 'true' : 'false');
      expBtn.setAttribute('aria-label', (isExp ? 'Collapse' : 'Expand') + ' devices for ' + grp.username);
      expBtn.setAttribute('data-sess-toggle-user', grp.username);
      subCell.appendChild(expBtn);
      subCell.appendChild(el('span', 'sess-username', grp.username));
      tdSub.appendChild(subCell);
      tr.appendChild(tdSub);

      // 2. Protocols
      var tdProtos = el('td');
      tdProtos.appendChild(buildProtoPillsWrap(sortedProtoList(grp.protos)));
      tr.appendChild(tdProtos);

      // 2b. Inbound pills
      var tdInb = el('td');
      var gInbs = Object.keys(grp.inbounds).sort();
      if (gInbs.length) {
        var inbWrap = el('div', 'inb-pills-inline');
        for (var gi = 0; gi < gInbs.length; gi++) {
          inbWrap.appendChild(el('span', 'pill pill-mono pill-inbound', gInbs[gi]));
        }
        tdInb.appendChild(inbWrap);
      } else {
        tdInb.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdInb);

      // 3. Devices / Client IPs
      var tdIPs = el('td');
      if (devKeys.length === 1) {
        tdIPs.appendChild(el('span', 'mono-num sess-ip', devKeys[0]));
      } else {
        var ipPill = el('span', 'pill pill-mono pill-accent', devKeys.length + ' IPs');
        ipPill.setAttribute('title', devKeys.join(', '));
        tdIPs.appendChild(ipPill);
      }
      tr.appendChild(tdIPs);

      // 4. Streams
      var tdStreams = el('td');
      tdStreams.appendChild(el('span', 'pill pill-mono', grp.streams + (grp.streams === 1 ? ' stream' : ' streams')));
      tr.appendChild(tdStreams);

      // 5. Live Speed (from in-memory per-user rate tracker, matching Users table)
      var tdSpeed = el('td');
      var uSpeed = (state.sessionUserSpeeds && state.sessionUserSpeeds[grp.username]) || null;
      var upBps = uSpeed ? num0(uSpeed.up_bps) : 0;
      var dnBps = uSpeed ? num0(uSpeed.down_bps) : 0;
      if (upBps > 0 || dnBps > 0) {
        tdSpeed.appendChild(el('span', 'pill pill-mono speed-pill', '↑ ' + formatBPS(upBps) + ' · ↓ ' + formatBPS(dnBps)));
      } else {
        tdSpeed.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdSpeed);

      // 6. Longest Session
      var durSec = Math.max(0, Math.floor((nowMs - grp.earliestMs) / 1000));
      tr.appendChild(el('td', 'mono-num', formatDuration(durSec)));

      // 7. Action (Kick User)
      var tdAct = el('td');
      var kickBtn = el('button', 'btn btn-sm btn-danger sess-kick-btn', 'Kick User');
      kickBtn.type = 'button';
      kickBtn.setAttribute('data-kick-user', grp.username);
      kickBtn.setAttribute('data-tooltip', 'Closes active streams (account stays enabled)');
      kickBtn.setAttribute('aria-label', 'Kick User ' + grp.username + ': Closes active streams (account stays enabled)');
      tdAct.appendChild(kickBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);

      // Expandable Per-IP Device Sub-Table (explicitly labels per-device open stream bytes)
      if (isExp) {
        var wrapTr = el('tr', 'sess-subrow-wrap');
        var wrapTd = el('td', 'sess-subtable-cell');
        wrapTd.colSpan = cols.length;

        var subTbl = el('table', 'sess-subtable');
        var subHead = el('thead');
        var subHr = el('tr');
        var subCols = ['Device', 'Protocols', 'Inbound', 'Client IP', 'Streams', 'Stream Traffic', 'Duration'];
        for (var sc = 0; sc < subCols.length; sc++) subHr.appendChild(el('th', '', subCols[sc]));
        subHead.appendChild(subHr);
        subTbl.appendChild(subHead);

        var subBody = el('tbody');
        for (var di = 0; di < devKeys.length; di++) {
          var dev = grp.devicesMap[devKeys[di]];
          var subTr = el('tr', 'sess-subrow');

          var subTd1 = el('td');
          var indent = el('div', 'sess-sub-indent');
          indent.appendChild(el('span', 'sess-sub-branch', '↳'));
          indent.appendChild(el('span', '', 'Device ' + (di + 1)));
          subTd1.appendChild(indent);
          subTr.appendChild(subTd1);

          var subTd2 = el('td');
          subTd2.appendChild(buildProtoPillsWrap(sortedProtoList(dev.protos)));
          subTr.appendChild(subTd2);

          var subTdInb = el('td');
          var dInbs = Object.keys(dev.inbounds).sort();
          if (dInbs.length) {
            var dInbWrap = el('div', 'inb-pills-inline');
            for (var dni = 0; dni < dInbs.length; dni++) {
              dInbWrap.appendChild(el('span', 'pill pill-mono pill-inbound', dInbs[dni]));
            }
            subTdInb.appendChild(dInbWrap);
          } else {
            subTdInb.appendChild(el('span', 'cell-muted', '—'));
          }
          subTr.appendChild(subTdInb);

          subTr.appendChild(el('td', 'mono-num sess-ip', dev.client_ip));

          var subTd4 = el('td');
          subTd4.appendChild(el('span', 'pill pill-mono', dev.streams + (dev.streams === 1 ? ' stream' : ' streams')));
          subTr.appendChild(subTd4);

          var subTd5 = el('td');
          subTd5.appendChild(makeTrafficInline(dev.upBytes, dev.downBytes));
          subTr.appendChild(subTd5);

          var devDurSec = Math.max(0, Math.floor((nowMs - dev.earliestMs) / 1000));
          subTr.appendChild(el('td', 'mono-num', formatDuration(devDurSec)));

          subBody.appendChild(subTr);
        }
        subTbl.appendChild(subBody);
        wrapTd.appendChild(subTbl);
        wrapTr.appendChild(wrapTd);
        tbody.appendChild(wrapTr);
      }
    }

    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function renderRawSessionsTable(wrap, filtered, nowMs) {
    var tbl = el('table', 'sessions-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Session ID', 'Username', 'Client IP', 'Protocol', 'Inbound', 'Session Traffic', 'Duration', 'Action'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var j = 0; j < filtered.length; j++) {
      var row = filtered[j];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono-num cell-muted', '#' + row.id));
      tr.appendChild(el('td', 'sess-username', row.username));
      tr.appendChild(el('td', 'mono-num sess-ip', row.client_ip || '—'));
      var tdP = el('td');
      tdP.appendChild(el('span', protoPillClass(row.proto), String(row.proto || 'ssh').toUpperCase().replace('_', '-')));
      tr.appendChild(tdP);
      var tdInb = el('td');
      if (row.inbound_id) {
        tdInb.appendChild(el('span', 'pill pill-mono pill-inbound', row.inbound_id));
      } else {
        tdInb.appendChild(el('span', 'cell-muted', '—'));
      }
      tr.appendChild(tdInb);
      var tdT = el('td');
      tdT.appendChild(makeTrafficInline(row.up_bytes, row.down_bytes));
      tr.appendChild(tdT);
      var connMs = new Date(row.connected_at).getTime();
      var durSec = isNaN(connMs) ? 0 : Math.max(0, Math.floor((nowMs - connMs) / 1000));
      tr.appendChild(el('td', 'mono-num', formatDuration(durSec)));

      var tdKick = el('td');
      var kBtn = el('button', 'btn btn-sm btn-danger sess-kick-btn', 'Kick');
      kBtn.type = 'button';
      kBtn.setAttribute('data-kick-sess', String(row.id));
      kBtn.setAttribute('data-tooltip', 'Closes this stream (client may reconnect)');
      kBtn.setAttribute('aria-label', 'Kick stream #' + row.id + ': Closes this stream (client may reconnect)');
      tdKick.appendChild(kBtn);
      tr.appendChild(tdKick);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function renderLiveSessions() {
    var sum = computeSessionsSummary(state.sessions, state.sessionUserSpeeds);
    updateNavSessionsBadge(sum.onlineUsers, sum.activeDevices, sum.totalStreams);
    setText('ssum-users', sum.onlineUsers);
    setText('ssum-devices', sum.activeDevices);
    setText('ssum-streams', sum.totalStreams);
    setText('ssum-up', '↑ ' + formatBPS(sum.totalUpBps));
    setText('ssum-down', '↓ ' + formatBPS(sum.totalDownBps));
    syncSessionsViewToggle();

    var wrap = byId('sessions-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    var q = state.sessFilter.q.toLowerCase();
    var pf = state.sessFilter.proto.toLowerCase();
    var filtered = [];
    for (var i = 0; i < state.sessions.length; i++) {
      var s = state.sessions[i];
      var proto = String(s.proto || 'ssh').toLowerCase();
      if (pf && proto !== pf) continue;
      if (q) {
        var hay = (String(s.username || '') + ' ' + String(s.client_ip || '') + ' ' + String(s.id || '') + ' ' + String(s.inbound_id || '') + ' ' + proto).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      filtered.push(s);
    }

    if (!filtered.length) {
      wrap.appendChild(el('div', 'empty-box', state.sessions.length ? 'No active sessions match the filter.' : 'No active client sessions right now.'));
      return;
    }

    var nowMs = Date.now();
    if (state.sessionsView === 'raw') {
      renderRawSessionsTable(wrap, filtered, nowMs);
    } else {
      renderGroupedSessionsTable(wrap, filtered, nowMs);
    }
  }

  function loadLiveSessions() {
    return apiFetch('/api/v1/sessions')
      .then(function (data) {
        state.sessions = (data && data.sessions) ? data.sessions : [];
        state.sessionUserSpeeds = (data && data.user_speeds && typeof data.user_speeds === 'object') ? data.user_speeds : {};
        renderLiveSessions();
      })
      .catch(function () {});
  }

  function triggerSessionsRefresh() {
    if (state.sessionsRefreshing) return;
    state.sessionsRefreshing = true;
    var btn = byId('sessions-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = loadLiveSessions();
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.sessionsRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') p.then(finish, finish);
    else finish();
  }

  /* 4. LOGS & AUDIT VIEW — WAVE 3 DAEMON CONSOLE & SEMANTIC AUDIT */
  function isPlainObject(v) {
    return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  }

  function isAddrLikeString(s) {
    if (!s) return false;
    if (s.indexOf('://') > 0) return true;
    if (s.charAt(0) === '/' && s.length > 1 && s.indexOf(' ') === -1) return true;
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(s)) return true;
    if (/^\[[0-9a-fA-F:]+\](:\d+)?$/.test(s)) return true;
    if (/^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(s) && s.split(':').length >= 3) return true;
    if (/^[a-z0-9.-]+:\d{1,5}$/i.test(s) && s.indexOf('.') !== -1) return true;
    return false;
  }

  function classifyLogValueClass(key, val) {
    if (typeof val === 'number' || typeof val === 'boolean') return 'log-v-num';
    var lk = String(key || '').toLowerCase();
    var s = (val === null || val === undefined) ? '' : String(val);

    if (lk === 'err' || lk === 'error' || lk.indexOf('err') === 0 || lk.indexOf('_err') !== -1) {
      return 'log-v-err';
    }
    if (
      lk === 'ip' || lk === 'client_ip' || lk === 'remote' || lk === 'remote_addr' ||
      lk === 'addr' || lk === 'listen' || lk === 'host' || lk === 'path' ||
      lk === 'ws_path' || lk === 'url' || lk === 'endpoint' || lk === 'target' ||
      lk === 'dst' || lk === 'src' || isAddrLikeString(s)
    ) {
      return 'log-v-addr';
    }
    if (
      lk === 'username' || lk === 'user' || lk === 'event' || lk === 'proto' ||
      lk === 'protocol' || lk === 'component' || lk === 'op' || lk === 'action' ||
      lk === 'service' || lk === 'group' || lk === 'mode' || lk === 'method'
    ) {
      return 'log-v-ident';
    }
    if (lk === 'status' || lk === 'result' || lk === 'state') {
      var ls = s.toLowerCase();
      if (ls === 'ok' || ls === 'active' || ls === 'running' || ls === 'enabled') return 'log-v-ok';
      if (ls === 'error' || ls === 'failed' || ls === 'denied') return 'log-v-err';
    }
    if (/^-?\d+(\.\d+)?(ms|s|us|ns|m|h)?$/.test(s) || s === 'true' || s === 'false') {
      return 'log-v-num';
    }
    return 'log-v-str';
  }

  function formatLogAttrVal(val) {
    if (val === null || val === undefined) return 'null';
    if (typeof val === 'object') {
      try { return JSON.stringify(val); } catch (e) { return String(val); }
    }
    return String(val);
  }

  function formatAttrsPlainText(attrs) {
    if (!attrs) return '';
    if (isPlainObject(attrs)) {
      var keys = Object.keys(attrs).sort();
      if (!keys.length) return '';
      var parts = [];
      for (var i = 0; i < keys.length; i++) {
        parts.push(keys[i] + '=' + formatLogAttrVal(attrs[keys[i]]));
      }
      return parts.join(' ');
    }
    return formatLogAttrVal(attrs);
  }

  function levelBadgeClass(lvl) {
    if (lvl === 'ERROR') return 'log-lvl-pill is-error';
    if (lvl === 'WARN') return 'log-lvl-pill is-warn';
    if (lvl === 'INFO') return 'log-lvl-pill is-info';
    return 'log-lvl-pill is-debug';
  }

  function syncDaemonPauseUI() {
    var btn = byId('daemon-pause-btn');
    if (btn) {
      btn.classList.toggle('is-paused', state.daemonPaused);
      btn.classList.toggle('is-live', !state.daemonPaused);
      btn.setAttribute('aria-pressed', state.daemonPaused ? 'true' : 'false');
      btn.setAttribute('title', state.daemonPaused ? 'Click to resume live log updates' : 'Click to pause live log updates');
    }
    setText('daemon-pause-label', state.daemonPaused ? 'Paused' : 'Live');
  }

  function renderDaemonLogs() {
    var all = state.daemonLogs || [];
    var cntInfo = 0;
    var cntWarn = 0;
    var cntErr = 0;
    for (var c = 0; c < all.length; c++) {
      var cl = String(all[c].level || 'INFO').toUpperCase();
      if (cl === 'ERROR') cntErr++;
      else if (cl === 'WARN') cntWarn++;
      else if (cl === 'INFO') cntInfo++;
    }
    setText('logs-daemon-count', all.length);
    setText('log-cnt-all', all.length);
    setText('log-cnt-info', cntInfo);
    setText('log-cnt-warn', cntWarn);
    setText('log-cnt-error', cntErr);
    syncDaemonPauseUI();

    var list = byId('daemon-logs-list');
    clearNode(list);
    if (!list) return;

    var lvlFilter = state.daemonFilter.level.toUpperCase();
    var q = state.daemonFilter.q.toLowerCase();
    var rows = [];
    for (var i = all.length - 1; i >= 0; i--) {
      var entry = all[i];
      var lvl = String(entry.level || 'INFO').toUpperCase();
      if (lvlFilter && lvl !== lvlFilter) continue;
      var plainAttrs = formatAttrsPlainText(entry.attrs);
      var rawAttrs = entry.attrs ? formatLogAttrVal(entry.attrs) : '';
      if (q) {
        var hay = (formatShortTime(entry.time) + ' ' + lvl + ' ' + String(entry.msg || '') + ' ' + plainAttrs + ' ' + rawAttrs).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      rows.push({ entry: entry, lvl: lvl, plainAttrs: plainAttrs });
    }
    state.daemonVisibleLogs = rows;

    if (!rows.length) {
      list.appendChild(el('div', 'empty-box', 'No daemon log entries match the current filter.'));
      return;
    }

    for (var j = 0; j < rows.length; j++) {
      var item = rows[j];
      var r = el('div', 'log-row');
      r.appendChild(el('span', 'log-ts', formatShortTime(item.entry.time)));

      var lvlWrap = el('span', 'log-lvl-wrap');
      lvlWrap.appendChild(el('span', levelBadgeClass(item.lvl), item.lvl));
      r.appendChild(lvlWrap);

      var msgNode = el('div', 'log-msg');
      msgNode.appendChild(el('span', 'log-msg-text', item.entry.msg || ''));

      var attrs = item.entry.attrs;
      if (isPlainObject(attrs)) {
        var keys = Object.keys(attrs).sort();
        if (keys.length) {
          var kvList = el('span', 'log-kv-list');
          for (var k = 0; k < keys.length; k++) {
            var key = keys[k];
            var val = attrs[key];
            var kv = el('span', 'log-kv');
            kv.appendChild(el('span', 'log-k', key + '='));
            kv.appendChild(el('span', classifyLogValueClass(key, val), formatLogAttrVal(val)));
            kvList.appendChild(kv);
          }
          msgNode.appendChild(kvList);
        }
      } else if (attrs !== undefined && attrs !== null && String(attrs) !== '') {
        msgNode.appendChild(el('span', 'log-attrs-fallback', formatLogAttrVal(attrs)));
      }

      r.appendChild(msgNode);
      list.appendChild(r);
    }
  }

  function buildVisibleDaemonLogsPlainText() {
    var rows = state.daemonVisibleLogs || [];
    var lines = [];
    for (var i = 0; i < rows.length; i++) {
      var it = rows[i];
      var line = formatShortTime(it.entry.time) + ' [' + it.lvl + '] ' + String(it.entry.msg || '');
      if (it.plainAttrs) line += ' ' + it.plainAttrs;
      lines.push(line);
    }
    return lines.join('\n');
  }

  function downloadVisibleDaemonLogs() {
    var text = buildVisibleDaemonLogsPlainText();
    if (!text) {
      showToast('No visible logs to download', true);
      return;
    }
    var stamp = new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
    var blob = new Blob([text + '\n'], { type: 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = el('a', 'clip-fallback');
    a.setAttribute('href', url);
    a.setAttribute('download', 'vextunnel-daemon-' + stamp + '.log');
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    showToast('Downloaded ' + state.daemonVisibleLogs.length + ' log line(s)', false);
  }

  function auditEventToneClass(evName) {
    var ev = String(evName || '').toLowerCase();
    if (ev === 'webadmin_login_2fa') return 'pill-violet';
    if (ev === 'admin_2fa_enabled') return 'pill-ok';
    if (ev === 'admin_2fa_failed') return 'pill-danger';
    if (
      ev === 'admin_2fa_recovery_used' ||
      ev === 'admin_2fa_recovery_regenerated' ||
      ev === 'admin_2fa_reset_cli' ||
      ev === 'admin_session_policy_updated'
    ) {
      return 'pill-warn';
    }
    if (ev === 'db_restore_applied' || ev === 'auto_backup_created') return 'pill-ok';
    if (ev === 'admin_backup_restore_staged' || ev === 'admin_backup_schedule_update') return 'pill-warn';
    if (
      ev.indexOf('delete') !== -1 || ev.indexOf('kick') !== -1 ||
      ev.indexOf('fail') !== -1 || ev.indexOf('deny') !== -1 ||
      ev.indexOf('denied') !== -1 || ev.indexOf('revoke') !== -1
    ) {
      return 'pill-danger';
    }
    if (ev.indexOf('create') !== -1 || ev.indexOf('unlock') !== -1 || ev.indexOf('enable') !== -1) {
      return 'pill-ok';
    }
    if (
      ev.indexOf('update') !== -1 || ev.indexOf('edit') !== -1 ||
      ev.indexOf('lock') !== -1 || ev.indexOf('reset') !== -1 ||
      ev.indexOf('rotate') !== -1 || ev.indexOf('disable') !== -1 ||
      ev.indexOf('extend') !== -1 || ev.indexOf('change_group') !== -1 ||
      ev.indexOf('change_inbounds') !== -1
    ) {
      return 'pill-warn';
    }
    if (ev.indexOf('login') !== -1 || ev.indexOf('logout') !== -1 || ev.indexOf('auth') !== -1 || ev.indexOf('password') !== -1) {
      return 'pill-violet';
    }
    if (ev.indexOf('backup') !== -1) {
      return 'pill-accent';
    }
    return 'pill-accent';
  }

  function auditEventCategory(evName) {
    var ev = String(evName || '').toLowerCase();
    if (ev === 'webadmin_login_2fa' || ev === 'admin_2fa_failed' || ev === 'admin_2fa_recovery_used') {
      return 'auth';
    }
    if (
      ev === 'admin_2fa_enabled' ||
      ev === 'admin_2fa_recovery_regenerated' ||
      ev === 'admin_2fa_reset_cli' ||
      ev === 'admin_session_policy_updated' ||
      ev.indexOf('2fa') !== -1 ||
      ev.indexOf('session_policy') !== -1
    ) {
      return 'security';
    }
    if (ev.indexOf('kick') !== -1) return 'sessions';
    if (ev.indexOf('backup') !== -1 || ev.indexOf('restore') !== -1 || ev.indexOf('portal') !== -1 || ev.indexOf('system') !== -1 || ev.indexOf('config') !== -1) return 'system';
    if (ev.indexOf('login') !== -1 || ev.indexOf('logout') !== -1 || ev.indexOf('auth') !== -1 || ev.indexOf('password') !== -1 || ev.indexOf('revoke') !== -1) return 'auth';
    if (ev.indexOf('session') !== -1) return 'sessions';
    if (ev.indexOf('user') !== -1 || ev.indexOf('plan') !== -1) return 'users';
    return 'system';
  }

  function buildAuditDetailCell(rawDetail) {
    var td = el('td', 'audit-detail-cell');
    var detail = String(rawDetail || '').trim();
    if (!detail) {
      td.appendChild(el('span', 'cell-muted', '—'));
      return td;
    }
    td.setAttribute('title', detail);

    var container = el('div', 'audit-detail-tokens');
    var parts = detail.split(/\s+/);
    for (var i = 0; i < parts.length; i++) {
      var tok = parts[i];
      var eq = tok.indexOf('=');
      if (eq > 0 && eq < tok.length - 1) {
        var k = tok.slice(0, eq);
        var v = tok.slice(eq + 1);
        var displayVal = v;
        var valCls = 'audit-v';
        if (k.toLowerCase() === 'quota' && /^\d+$/.test(v)) {
          var qNum = Number(v);
          displayVal = qNum === 0 ? 'Unlimited' : formatBytes(qNum);
          valCls = 'audit-v audit-v-quota';
        } else if (/^\d+$/.test(v) || v === 'true' || v === 'false') {
          valCls = 'audit-v audit-v-num';
        }
        var kv = el('span', 'audit-kv');
        kv.appendChild(el('span', 'audit-k', k + '='));
        kv.appendChild(el('span', valCls, displayVal));
        container.appendChild(kv);
      } else {
        container.appendChild(el('span', 'audit-detail-text', tok));
      }
    }
    td.appendChild(container);
    return td;
  }

  function syncAuditClearState() {
    var clearBtn = byId('audit-clear-btn');
    if (!clearBtn) return;
    var uEl = byId('audit-user-input');
    var sEl = byId('audit-search-input');
    var cEl = byId('audit-category-select');
    var hasFilter = Boolean(
      (uEl && uEl.value.trim()) ||
      (sEl && sEl.value.trim()) ||
      (cEl && cEl.value) ||
      state.auditFilter.username ||
      state.auditFilter.q ||
      state.auditFilter.category
    );
    clearBtn.disabled = !hasFilter;
  }

  function renderAuditLogs() {
    syncAuditClearState();
    setText('logs-audit-count', state.auditLogs.length);
    var wrap = byId('audit-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    var q = state.auditFilter.q.toLowerCase();
    var cat = state.auditFilter.category || '';
    var filtered = [];
    for (var i = 0; i < state.auditLogs.length; i++) {
      var a = state.auditLogs[i];
      if (cat && auditEventCategory(a.event) !== cat) continue;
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

    var tbl = el('table', 'audit-table');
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
      tr.appendChild(el('td', 'mono-num audit-ts', formatShortTime(row.ts)));
      var tdEv = el('td');
      tdEv.appendChild(el('span', 'pill pill-mono ' + auditEventToneClass(row.event), row.event || '—'));
      tr.appendChild(tdEv);
      if (row.username) {
        tr.appendChild(el('td', 'mono-num audit-user', row.username));
      } else {
        tr.appendChild(el('td', 'cell-muted', '—'));
      }
      tr.appendChild(el('td', 'mono-num audit-ip', row.client_ip || 'local'));
      tr.appendChild(buildAuditDetailCell(row.detail));
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadDaemonLogs() {
    return apiFetch('/api/v1/logs?limit=200')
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
    return apiFetch(path)
      .then(function (data) {
        state.auditLogs = (data && data.audit_logs) ? data.audit_logs : [];
        renderAuditLogs();
      })
      .catch(function (err) { showToast('Audit load failed: ' + err.message, true); });
  }

  function loadActiveLogsTab() {
    if (state.logTab === 'audit') return loadAuditLogs();
    return loadDaemonLogs();
  }

  function triggerLogsRefresh() {
    if (state.logsRefreshing) return;
    state.logsRefreshing = true;
    var btn = byId('logs-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = loadActiveLogsTab();
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.logsRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') p.then(finish, finish);
    else finish();
  }

  /* 5. SETTINGS & SECURITY VIEW — WAVE 4 POLISH */
  function syncPasswordChecklist() {
    var nwEl = byId('pw-new');
    var cfEl = byId('pw-confirm');
    var lenPill = byId('pw-check-len');
    var matchPill = byId('pw-check-match');
    var nw = nwEl ? nwEl.value : '';
    var cf = cfEl ? cfEl.value : '';

    if (lenPill) {
      lenPill.classList.toggle('is-ok', nw.length >= 10);
      lenPill.classList.toggle('is-warn', nw.length > 0 && nw.length < 10);
    }
    if (matchPill) {
      var isMatch = nw.length > 0 && cf.length > 0 && nw === cf;
      var isMismatch = cf.length > 0 && nw !== cf;
      matchPill.classList.toggle('is-ok', isMatch);
      matchPill.classList.toggle('is-err', isMismatch);
    }
  }

  function resetPasswordEyeToggles() {
    var toggles = document.querySelectorAll('[data-pw-toggle]');
    for (var i = 0; i < toggles.length; i++) {
      var btn = toggles[i];
      var targetId = btn.getAttribute('data-pw-toggle');
      var inp = targetId ? byId(targetId) : null;
      if (inp) inp.type = 'password';
      btn.classList.remove('is-visible');
      btn.setAttribute('aria-pressed', 'false');
      btn.setAttribute('title', 'Show password');
    }
  }

  function syncSettingsSummaryBranding(titleOverride, noticeOverride) {
    var badge = byId('settings-sum-branding');
    if (!badge) return;
    var hasCustom = Boolean(String(titleOverride || '').trim() || String(noticeOverride || '').trim());
    badge.textContent = hasCustom ? 'Custom' : 'Default';
    badge.className = hasCustom ? 'pill pill-accent' : 'pill';
  }

  function syncSettingsSummarySessions() {
    var count = Number(state.adminSessionsCount) || 0;
    var ttl = Number(state.security.sessionTTLHours) || 12;
    setText('settings-sum-sessions', count + ' active · ' + ttl + 'h limit');
  }

  function renderSessionTTLPicker() {
    var wrap = byId('session-ttl-picker');
    if (!wrap) return;
    clearNode(wrap);
    var allowed = (state.security.allowedTTLHours && state.security.allowedTTLHours.length)
      ? state.security.allowedTTLHours
      : [2, 4, 8, 12, 16];
    for (var i = 0; i < allowed.length; i++) {
      var hrs = Number(allowed[i]);
      var isAct = hrs === Number(state.security.selectedTTLHours);
      var btn = el('button', 'ttl-pill' + (isAct ? ' is-active' : ''), hrs + 'h');
      btn.type = 'button';
      btn.setAttribute('data-ttl-hours', String(hrs));
      btn.setAttribute('role', 'radio');
      btn.setAttribute('aria-checked', isAct ? 'true' : 'false');
      wrap.appendChild(btn);
    }
  }

  function syncSecuritySettingsUI() {
    var sec = state.security;
    syncSettingsSummarySessions();
    setText('session-ttl-badge', sec.sessionTTLHours + 'h');
    renderSessionTTLPicker();

    var sum2fa = byId('settings-sum-2fa');
    if (sum2fa) {
      sum2fa.textContent = sec.totpEnabled ? 'Enabled' : 'Disabled';
      sum2fa.className = sec.totpEnabled ? 'pill pill-ok' : 'pill pill-warn';
      sum2fa.setAttribute(
        'title',
        sec.totpEnabled
          ? (sec.recoveryRemaining + ' / 8 recovery codes remaining')
          : 'Two-factor authentication is not enabled'
      );
    }

    var statusBadge = byId('totp-status-badge');
    if (statusBadge) {
      statusBadge.textContent = sec.totpEnabled ? 'Enabled' : 'Not enabled';
      statusBadge.className = sec.totpEnabled ? 'pill pill-ok' : 'pill pill-warn';
    }

    var disabledPanel = byId('totp-disabled-panel');
    var enabledPanel = byId('totp-enabled-panel');
    if (disabledPanel) disabledPanel.classList.toggle('is-hidden', sec.totpEnabled);
    if (enabledPanel) enabledPanel.classList.toggle('is-hidden', !sec.totpEnabled);

    if (sec.totpEnabled) {
      setText('totp-enabled-date', sec.totpEnabledAt ? ('Enabled ' + formatCompactUTC(sec.totpEnabledAt)) : 'Enabled');
      var remEl = byId('totp-recovery-remaining');
      if (remEl) {
        var rem = Number(sec.recoveryRemaining) || 0;
        remEl.textContent = rem + ' / 8 recovery codes remaining';
        remEl.className = 'totp-recovery-pill mono-num' + (rem === 0 ? ' is-err' : (rem <= 2 ? ' is-warn' : ''));
      }
    }
  }

  function loadSecuritySettings() {
    return apiFetch('/api/settings/security')
      .then(function (data) {
        if (!data) return;
        var ttl = Number(data.session_ttl_hours) || 12;
        state.security.sessionTTLHours = ttl;
        state.security.selectedTTLHours = ttl;
        if (Array.isArray(data.allowed_ttl_hours) && data.allowed_ttl_hours.length) {
          state.security.allowedTTLHours = data.allowed_ttl_hours;
        }
        state.security.totpEnabled = Boolean(data.totp_enabled);
        state.security.totpEnabledAt = data.totp_enabled_at || '';
        state.security.recoveryRemaining = Number(data.recovery_codes_remaining) || 0;
        syncSecuritySettingsUI();
      })
      .catch(function (err) {
        showToast('Security settings load failed: ' + err.message, true);
      });
  }

  function showModalAlert(id, msg) {
    var box = byId(id);
    if (!box) return;
    box.textContent = msg;
    box.classList.remove('is-hidden');
  }

  function clearModalAlert(id) {
    var box = byId(id);
    if (!box) return;
    box.textContent = '';
    box.classList.add('is-hidden');
  }

  function show2FAStep(step, customTitle, customStepLabel) {
    state.twoFASetup.step = step;
    clearModalAlert('tfa-setup-error');
    var s1 = byId('tfa-step-1');
    var s2 = byId('tfa-step-2');
    var s3 = byId('tfa-step-3');
    if (s1) s1.classList.toggle('is-hidden', step !== 1);
    if (s2) s2.classList.toggle('is-hidden', step !== 2);
    if (s3) s3.classList.toggle('is-hidden', step !== 3);

    setText('tfa-setup-title', customTitle || 'Enable Two-Factor Authentication');
    setText('tfa-step-pill', customStepLabel || ('Step ' + step + ' of 3'));

    state.modalLocked = (step === 3);
    var closeX = byId('tfa-close-x-btn');
    if (closeX) closeX.classList.toggle('is-hidden', step === 3);
  }

  function open2FASetupModal() {
    openModal('modal-2fa-setup');
    var f1 = byId('tfa-step-1');
    var f2 = byId('tfa-step-2');
    if (f1) f1.reset();
    if (f2) f2.reset();
    resetPasswordEyeToggles();
    show2FAStep(1);
    var pw = byId('tfa-cur-password');
    if (pw) pw.focus();
  }

  function showOneTimeRecoveryCodes(codes, title, stepLabel) {
    openModal('modal-2fa-setup');
    var list = Array.isArray(codes) ? codes.slice() : [];
    state.twoFASetup.recoveryCodes = list;
    var grid = byId('tfa-recovery-grid');
    clearNode(grid);
    if (grid) {
      for (var i = 0; i < list.length; i++) {
        grid.appendChild(el('div', 'recovery-code-pill', list[i]));
      }
    }
    show2FAStep(3, title || 'Save One-Time Recovery Codes', stepLabel || 'Step 3 of 3');
  }

  function downloadRecoveryCodesTxt() {
    var codes = state.twoFASetup.recoveryCodes || [];
    if (!codes.length) {
      showToast('No recovery codes available to download', true);
      return;
    }
    var lines = [
      'VexTunnel Operator 2FA Recovery Codes',
      'Generated (UTC): ' + new Date().toISOString(),
      'Each code works once if you lose access to your authenticator app.',
      'Store this file offline in a secure location.',
      ''
    ];
    for (var i = 0; i < codes.length; i++) {
      lines.push(codes[i]);
    }
    var blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.setAttribute('download', 'vextunnel-2fa-recovery-codes.txt');
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    showToast('Downloaded vextunnel-2fa-recovery-codes.txt', false);
  }

  function open2FARegenModal() {
    openModal('modal-2fa-regen');
    var form = byId('tfa-regen-form');
    if (form) form.reset();
    resetPasswordEyeToggles();
    clearModalAlert('tfa-regen-error');
    var pw = byId('tfa-regen-password');
    if (pw) pw.focus();
  }

  function formatPortalPreviewURL(baseURL, publicHost) {
    var base = stripScheme(baseURL);
    if (base) {
      return /\/sub$/i.test(base) ? (base + '/') : (base + '/sub/');
    }
    var host = stripScheme(publicHost);
    return host ? (host + '/sub/') : '/sub/';
  }

  function syncBrandingPreview() {
    var titleEl = byId('portal-title-input');
    var noticeEl = byId('portal-notice-input');
    var titleVal = titleEl ? titleEl.value : '';
    var noticeVal = noticeEl ? noticeEl.value : '';

    var tCnt = byId('portal-title-count');
    if (tCnt) {
      tCnt.textContent = titleVal.length + ' / 64';
      tCnt.classList.toggle('is-near-max', titleVal.length >= 58);
    }
    var nCnt = byId('portal-notice-count');
    if (nCnt) {
      nCnt.textContent = noticeVal.length + ' / 280';
      nCnt.classList.toggle('is-near-max', noticeVal.length >= 252);
    }

    var defTitle = state.portalConfig.defaultTitle || 'VexTunnel';
    setText('branding-preview-title', titleVal.trim() || defTitle);

    var portalBase = state.portalConfig.portalBaseURL ||
      (state.lastSys && (state.lastSys.portal_url || state.lastSys.portal_base_url) ? String(state.lastSys.portal_url || state.lastSys.portal_base_url).trim() : '');
    var pubHost = state.portalConfig.publicHost || (state.lastSys && state.lastSys.public_host ? String(state.lastSys.public_host).trim() : '');
    setText('branding-preview-host', formatPortalPreviewURL(portalBase, pubHost));

    var noticePrev = byId('branding-preview-notice');
    if (noticePrev) {
      var cleanNotice = noticeVal.trim();
      noticePrev.textContent = cleanNotice;
      noticePrev.classList.toggle('is-hidden', !cleanNotice);
    }

    var clearBtn = byId('portal-clear-btn');
    if (clearBtn) clearBtn.disabled = !titleVal && !noticeVal;
  }

  function loadPortalBranding() {
    return apiFetch('/api/settings/portal')
      .then(function (data) {
        var titleOv = data.title_override || '';
        var noticeOv = data.notice_override || '';
        state.portalConfig.defaultTitle = data.default_title || 'VexTunnel';
        state.portalConfig.publicHost = data.public_host || '';
        state.portalConfig.portalBaseURL = data.portal_base_url || data.public_base_url || '';

        var titleInput = byId('portal-title-input');
        var noticeInput = byId('portal-notice-input');
        if (titleInput) titleInput.value = titleOv;
        if (noticeInput) noticeInput.value = noticeOv;

        var portalDisplay = stripScheme(
          state.portalConfig.portalBaseURL ||
          (state.lastSys && (state.lastSys.portal_url || state.lastSys.portal_base_url))
        );
        var hint = 'Config default: ' + state.portalConfig.defaultTitle;
        if (portalDisplay) hint += ' · Portal URL: ' + portalDisplay;
        else if (state.portalConfig.publicHost) hint += ' · Public host: ' + state.portalConfig.publicHost;
        setText('portal-default-hint', hint);

        syncSettingsSummaryBranding(titleOv, noticeOv);
        syncBrandingPreview();
      })
      .catch(function () {});
  }

  function formatCompactUTC(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace('T', ' ').slice(0, 16) + 'Z';
  }

  function formatRemainingShort(iso) {
    if (!iso) return null;
    var d = new Date(iso);
    if (isNaN(d.getTime())) return null;
    var diffSec = Math.floor((d.getTime() - Date.now()) / 1000);
    if (diffSec <= 0) return { text: 'expired', soon: true };
    if (diffSec < 3600) {
      return { text: 'in ' + Math.max(1, Math.floor(diffSec / 60)) + 'm', soon: true };
    }
    if (diffSec < 86400) {
      return { text: 'in ' + Math.floor(diffSec / 3600) + 'h', soon: diffSec < 7200 };
    }
    return { text: 'in ' + Math.floor(diffSec / 86400) + 'd', soon: false };
  }

  function parseAdminUserAgent(rawUA) {
    var ua = String(rawUA || '').trim();
    if (!ua) return { label: 'Unknown client', isMobile: false, raw: '' };

    var os = '';
    var isMobile = false;
    if (/iPhone|iPad|iPod|CPU (?:iPhone )?OS /i.test(ua)) {
      os = 'iOS';
      isMobile = true;
    } else if (/Android/i.test(ua)) {
      os = 'Android';
      isMobile = true;
    } else if (/Windows NT|Windows/i.test(ua)) {
      os = 'Windows';
    } else if (/Macintosh|Mac OS X/i.test(ua)) {
      os = 'macOS';
    } else if (/CrOS/i.test(ua)) {
      os = 'ChromeOS';
    } else if (/Linux|X11/i.test(ua)) {
      os = 'Linux';
    }

    var browser = '';
    var ver = '';
    var m = null;
    if ((m = ua.match(/(?:Edg|EdgA|EdgiOS)\/(\d+)/))) {
      browser = 'Edge';
      ver = m[1];
    } else if ((m = ua.match(/(?:OPR|Opera)\/(\d+)/))) {
      browser = 'Opera';
      ver = m[1];
    } else if ((m = ua.match(/(?:Firefox|FxiOS)\/(\d+)/))) {
      browser = 'Firefox';
      ver = m[1];
    } else if ((m = ua.match(/CriOS\/(\d+)/))) {
      browser = 'Chrome';
      ver = m[1];
    } else if ((m = ua.match(/Chrome\/(\d+)/))) {
      browser = 'Chrome';
      ver = m[1];
    } else if (/Safari\//.test(ua) && !/Chrome\/|Chromium\//.test(ua)) {
      browser = 'Safari';
      var sv = ua.match(/Version\/(\d+)/);
      if (sv) ver = sv[1];
    } else if ((m = ua.match(/curl\/([0-9.]+)/i))) {
      browser = 'curl';
      ver = m[1];
    }

    var label = '';
    if (browser) {
      label = ver ? (browser + ' ' + ver) : browser;
      if (os) label += ' · ' + os;
    } else if (os) {
      label = os;
    } else {
      label = ua.length > 38 ? (ua.slice(0, 37) + '…') : ua;
    }
    return { label: label, isMobile: isMobile, raw: ua };
  }

  function makeDeviceIconSVG(isMobile) {
    var svg = svgNode('svg', {
      class: 'admin-sess-ua-icon',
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
    if (isMobile) {
      svg.appendChild(svgNode('rect', { x: 6, y: 2, width: 12, height: 20, rx: 2, ry: 2 }));
      svg.appendChild(svgNode('line', { x1: 12, y1: 18, x2: 12.01, y2: 18 }));
    } else {
      svg.appendChild(svgNode('rect', { x: 2, y: 3, width: 20, height: 14, rx: 2, ry: 2 }));
      svg.appendChild(svgNode('line', { x1: 8, y1: 21, x2: 16, y2: 21 }));
      svg.appendChild(svgNode('line', { x1: 12, y1: 17, x2: 12, y2: 21 }));
    }
    return svg;
  }

  function loadAdminSessions() {
    return apiFetch('/api/auth/sessions')
      .then(function (data) {
        var wrap = byId('admin-sessions-wrap');
        clearNode(wrap);
        var list = (data && data.sessions) ? data.sessions : [];
        state.adminSessionsCount = list.length;
        syncSettingsSummarySessions();

        var otherCount = 0;
        for (var k = 0; k < list.length; k++) {
          if (!list[k].current) otherCount++;
        }
        var revokeOthersBtn = byId('revoke-other-sessions-btn');
        if (revokeOthersBtn) {
          revokeOthersBtn.disabled = otherCount === 0;
          revokeOthersBtn.setAttribute(
            'title',
            otherCount === 0
              ? 'No other active browser sessions to revoke'
              : ('Sign out ' + otherCount + ' other active browser session(s)')
          );
        }

        if (!wrap) return;
        if (!list.length) {
          wrap.appendChild(el('div', 'empty-box', 'No active sessions found.'));
          return;
        }
        var tbl = el('table', 'admin-sessions-table');
        var thead = el('thead');
        var hr = el('tr');
        var cols = ['Session', 'Client IP', 'Browser / OS', 'Created', 'Expires', 'Action'];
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

          tr.appendChild(el('td', 'mono-num admin-sess-ip', s.ip || '—'));

          var parsedUA = parseAdminUserAgent(s.user_agent);
          var tdUA = el('td');
          var uaWrap = el('span', 'admin-sess-ua');
          if (parsedUA.raw) {
            tdUA.setAttribute('title', parsedUA.raw);
            uaWrap.setAttribute('title', parsedUA.raw);
          }
          uaWrap.appendChild(makeDeviceIconSVG(parsedUA.isMobile));
          uaWrap.appendChild(el('span', 'admin-sess-ua-label', parsedUA.label));
          tdUA.appendChild(uaWrap);
          tr.appendChild(tdUA);

          var tdCreated = el('td', 'mono-num admin-sess-time', formatCompactUTC(s.created_at));
          if (s.created_at) tdCreated.setAttribute('title', formatShortTime(s.created_at));
          tr.appendChild(tdCreated);

          var tdExp = el('td');
          if (s.expires_at) tdExp.setAttribute('title', formatShortTime(s.expires_at));
          var expWrap = el('span', 'admin-sess-exp-cell');
          expWrap.appendChild(el('span', 'mono-num admin-sess-time', formatCompactUTC(s.expires_at)));
          var rem = formatRemainingShort(s.expires_at);
          if (rem) {
            expWrap.appendChild(el('span', 'admin-sess-rel' + (rem.soon ? ' is-soon' : ''), rem.text));
          }
          tdExp.appendChild(expWrap);
          tr.appendChild(tdExp);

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

  function triggerAdminSessionsRefresh() {
    if (state.adminSessionsRefreshing) return;
    state.adminSessionsRefreshing = true;
    var btn = byId('sessions-auth-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = loadAdminSessions();
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.adminSessionsRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') p.then(finish, finish);
    else finish();
  }

  /* 5B. SETTINGS SUB-TABS & BACKUPS / RESTORE MANAGER (v2.6.0) */
  var MAX_RESTORE_UPLOAD_BYTES = 64 * 1024 * 1024;
  var VALID_BACKUP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.db$/;

  function syncSettingsSubTabUI() {
    var active = (state.settingsTab === 'backups' || state.settingsTab === 'notifications' || state.settingsTab === 'warp')
      ? state.settingsTab
      : 'security';
    state.settingsTab = active;
    var btns = document.querySelectorAll('[data-settings-tab]');
    for (var i = 0; i < btns.length; i++) {
      var isAct = btns[i].getAttribute('data-settings-tab') === active;
      btns[i].classList.toggle('is-active', isAct);
      btns[i].setAttribute('aria-selected', isAct ? 'true' : 'false');
    }
    var secPanel = byId('panel-settings-security');
    var bkpPanel = byId('panel-settings-backups');
    var ntfPanel = byId('panel-settings-notifications');
    var wrpPanel = byId('panel-settings-warp');
    if (secPanel) secPanel.classList.toggle('is-hidden', active !== 'security');
    if (bkpPanel) bkpPanel.classList.toggle('is-hidden', active !== 'backups');
    if (ntfPanel) ntfPanel.classList.toggle('is-hidden', active !== 'notifications');
    if (wrpPanel) wrpPanel.classList.toggle('is-hidden', active !== 'warp');
  }

  function switchSettingsTab(tab) {
    state.settingsTab = (tab === 'backups' || tab === 'notifications' || tab === 'warp') ? tab : 'security';
    try { localStorage.setItem('vex_settings_tab', state.settingsTab); } catch (e) {}
    syncSettingsSubTabUI();
    if (state.settingsTab === 'backups') {
      loadBackups();
    } else if (state.settingsTab === 'notifications') {
      loadNotifySettings();
    } else if (state.settingsTab === 'warp') {
      loadWARPStatus();
    } else {
      loadSecuritySettings();
      loadPortalBranding();
      loadAdminSessions();
    }
  }

  function triggerSettingsRefresh() {
    if (state.settingsRefreshing) return;
    state.settingsRefreshing = true;
    var btn = byId('settings-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p;
    if (state.settingsTab === 'backups') {
      p = loadBackups();
    } else if (state.settingsTab === 'notifications') {
      p = loadNotifySettings();
    } else if (state.settingsTab === 'warp') {
      p = loadWARPStatus();
    } else {
      p = Promise.all([loadSecuritySettings(), loadPortalBranding(), loadAdminSessions(), loadBackups(), loadNotifySettings(), loadWARPStatus()]);
    }
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.settingsRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') p.then(finish, finish);
    else finish();
  }

  function syncBackupIntervalChips(hoursVal) {
    var target = String(hoursVal);
    var chips = document.querySelectorAll('[data-bkp-interval]');
    for (var i = 0; i < chips.length; i++) {
      chips[i].classList.toggle('is-active', chips[i].getAttribute('data-bkp-interval') === target);
    }
  }

  function syncAutoBackupUI() {
    var auto = state.backupAuto || {};
    var enabled = Boolean(auto.enabled);
    var badge = byId('auto-backup-status-badge');
    if (badge) {
      badge.textContent = enabled ? ('Every ' + (auto.interval_hours || 24) + 'h') : 'Disabled';
      badge.className = enabled ? 'pill pill-ok mono-num' : 'pill';
    }
    var chk = byId('backup-auto-enabled');
    if (chk) chk.checked = enabled;
    var intEl = byId('backup-interval-hours');
    var hrs = Number(auto.interval_hours) || 24;
    if (intEl) intEl.value = String(hrs);
    syncBackupIntervalChips(hrs);

    var retEl = byId('backup-retention-count');
    if (retEl) retEl.value = String(Number(auto.retention_count) || 7);

    setText('backup-last-auto', auto.last_auto_at ? formatCompactUTC(auto.last_auto_at) : 'Never');
    if (!enabled) {
      setText('backup-next-due', 'Disabled');
    } else if (auto.next_due_at) {
      var rem = formatRemainingShort(auto.next_due_at);
      setText('backup-next-due', formatCompactUTC(auto.next_due_at) + (rem && rem.text !== 'expired' ? (' (' + rem.text + ')') : ' (due)'));
    } else {
      setText('backup-next-due', 'Next check');
    }
  }

  function backupKindPill(kind) {
    var k = String(kind || 'manual').toLowerCase();
    if (k === 'auto') return el('span', 'pill pill-ok', 'Auto');
    if (k === 'pre_restore') return el('span', 'pill pill-warn', 'Pre-Restore');
    return el('span', 'pill pill-accent', 'Manual');
  }

  function renderBackupsTable() {
    var list = state.backups || [];
    setText('settings-backups-count', list.length);
    var wrap = byId('backups-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    if (!list.length) {
      wrap.appendChild(el('div', 'empty-box', 'No SQLite snapshots found yet. Click Create Backup to take an online snapshot.'));
      return;
    }

    var tbl = el('table', 'backups-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Snapshot File', 'Kind', 'Size', 'Created (UTC)', 'Actions'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      var tr = el('tr');

      tr.appendChild(el('td', 'mono-num backup-row-name', item.name || '—'));

      var tdKind = el('td');
      tdKind.appendChild(backupKindPill(item.kind));
      tr.appendChild(tdKind);

      tr.appendChild(el('td', 'mono-num', formatBytes(item.size_bytes)));
      tr.appendChild(el('td', 'mono-num admin-sess-time', formatShortTime(item.created_at)));

      var tdAct = el('td');
      var acts = el('div', 'row-actions');

      var dlBtn = el('button', 'btn btn-subtle btn-sm', 'Download');
      dlBtn.type = 'button';
      dlBtn.setAttribute('data-backup-act', 'download');
      dlBtn.setAttribute('data-backup-name', item.name);
      acts.appendChild(dlBtn);

      var rsBtn = el('button', 'btn btn-subtle btn-sm', 'Restore…');
      rsBtn.type = 'button';
      rsBtn.setAttribute('data-backup-act', 'restore');
      rsBtn.setAttribute('data-backup-name', item.name);
      rsBtn.setAttribute('data-backup-size', String(item.size_bytes || 0));
      acts.appendChild(rsBtn);

      var delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.setAttribute('data-backup-act', 'delete');
      delBtn.setAttribute('data-backup-name', item.name);
      acts.appendChild(delBtn);

      tdAct.appendChild(acts);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadBackups() {
    return apiFetch('/api/v1/backups')
      .then(function (data) {
        state.backups = (data && Array.isArray(data.backups)) ? data.backups : [];
        if (data && data.auto) {
          state.backupAuto = data.auto;
        }
        syncAutoBackupUI();
        renderBackupsTable();
      })
      .catch(function (err) {
        showToast('Backups load failed: ' + err.message, true);
      });
  }

  function triggerBackupsRefresh() {
    if (state.backupsRefreshing) return;
    state.backupsRefreshing = true;
    var btn = byId('backups-refresh-btn');
    var icon = btn ? btn.querySelector('svg') : null;
    if (icon) icon.classList.add('is-spinning');
    if (btn) btn.setAttribute('aria-busy', 'true');

    var startedAt = Date.now();
    var p = loadBackups();
    var finish = function () {
      var elapsed = Date.now() - startedAt;
      var wait = Math.max(0, 450 - elapsed);
      setTimeout(function () {
        if (icon) icon.classList.remove('is-spinning');
        if (btn) btn.removeAttribute('aria-busy');
        state.backupsRefreshing = false;
      }, wait);
    };
    if (p && typeof p.then === 'function') p.then(finish, finish);
    else finish();
  }

  function createBackupFromManager() {
    var nameIn = byId('backup-custom-name');
    var rawName = nameIn ? nameIn.value.trim() : '';
    if (rawName && !/\.db$/i.test(rawName)) {
      rawName += '.db';
    } else if (rawName && /\.DB$/.test(rawName)) {
      rawName = rawName.slice(0, -3) + '.db';
    }
    if (rawName && (rawName.indexOf('..') !== -1 || !VALID_BACKUP_NAME_RE.test(rawName))) {
      showToast('Invalid filename (use letters, digits, ., _, - ending in .db)', true);
      if (nameIn) nameIn.focus();
      return;
    }

    var btn = byId('backups-create-btn');
    if (btn) btn.disabled = true;
    var payload = rawName ? { filename: rawName } : {};
    apiFetch('/api/v1/backup', { method: 'POST', body: payload })
      .then(function (res) {
        if (nameIn) nameIn.value = '';
        var msg = 'Created snapshot ' + (res.file || 'ok');
        if (res.size_bytes) msg += ' (' + formatBytes(res.size_bytes) + ')';
        showToast(msg, false);
        loadBackups();
      })
      .catch(function (err) {
        showToast('Backup failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  function downloadBackupSnapshot(name, btn) {
    if (!name) return;
    if (btn) btn.disabled = true;
    fetch(basePrefix + '/api/v1/backups/' + encodeURIComponent(name) + '/download', {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store'
    })
      .then(function (res) {
        if (res.status === 401) {
          window.location.replace(basePrefix + '/');
          return Promise.reject(new Error('Session expired'));
        }
        if (!res.ok) {
          return res.json().catch(function () { return {}; }).then(function (errObj) {
            throw new Error((errObj && errObj.error) ? errObj.error : ('HTTP ' + res.status));
          });
        }
        return res.blob();
      })
      .then(function (blob) {
        var url = URL.createObjectURL(blob);
        var a = el('a', 'clip-fallback');
        a.setAttribute('href', url);
        a.setAttribute('download', name);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
        showToast('Downloaded ' + name, false);
      })
      .catch(function (err) {
        showToast('Download failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  }

  function deleteBackupSnapshot(name) {
    if (!name) return;
    askConfirm(
      'Delete Backup Snapshot',
      'Permanently delete snapshot "' + name + '" from the server backup directory?',
      function () {
        apiFetch('/api/v1/backups/' + encodeURIComponent(name), { method: 'DELETE' })
          .then(function () {
            showToast('Deleted ' + name, false);
            closeModals();
            loadBackups();
          })
          .catch(function (err) {
            showToast('Delete failed: ' + err.message, true);
          });
      }
    );
  }

  function syncUploadSelectionUI() {
    var f = state.uploadFile;
    var clearBtn = byId('backup-upload-clear-btn');
    var restoreBtn = byId('backup-upload-restore-btn');
    if (!f) {
      setText('backup-upload-meta', 'No file selected');
      if (clearBtn) clearBtn.disabled = true;
      if (restoreBtn) restoreBtn.disabled = true;
      return;
    }
    setText('backup-upload-meta', f.name + ' · ' + formatBytes(f.size));
    if (clearBtn) clearBtn.disabled = false;
    var validSize = f.size >= 16 && f.size <= MAX_RESTORE_UPLOAD_BYTES;
    if (restoreBtn) restoreBtn.disabled = !validSize;
  }

  function clearSelectedUploadFile() {
    state.uploadFile = null;
    var inp = byId('backup-upload-input');
    if (inp) inp.value = '';
    syncUploadSelectionUI();
  }

  function openRestoreConfirmModal(target) {
    if (!target) return;
    openModal('modal-restore-confirm');
    state.restoreTarget = target;
    clearModalAlert('restore-modal-error');

    var label = target.mode === 'upload'
      ? ('Upload: ' + target.file.name + ' (' + formatBytes(target.file.size) + ')')
      : ('Server snapshot: ' + target.filename + (target.sizeBytes ? (' (' + formatBytes(target.sizeBytes) + ')') : ''));
    setText('restore-target-label', label);

    var inRow = byId('restore-confirm-input-row');
    var inp = byId('restore-confirm-input');
    var prog = byId('restore-progress-box');
    var foot = byId('restore-modal-foot');
    var closeX = byId('restore-close-x-btn');
    var cancelBtn = byId('restore-cancel-btn');
    var subBtn = byId('restore-confirm-submit-btn');

    if (inRow) inRow.classList.remove('is-hidden');
    if (inp) {
      inp.disabled = false;
      inp.value = '';
    }
    if (prog) prog.classList.add('is-hidden');
    if (foot) foot.classList.remove('is-hidden');
    if (closeX) closeX.classList.remove('is-hidden');
    if (cancelBtn) cancelBtn.disabled = false;
    if (subBtn) subBtn.disabled = true;
    if (inp) inp.focus();
  }

  function startPostRestoreReconnectPoller(preRestoreFile) {
    if (state.restoreReconnectTimer) {
      clearInterval(state.restoreReconnectTimer);
      state.restoreReconnectTimer = null;
    }
    stopPoller();
    var attempts = 0;
    var maxAttempts = 30;
    var safetyNote = preRestoreFile ? ('Safety snapshot: ' + preRestoreFile + '. ') : '';

    setTimeout(function () {
      state.restoreReconnectTimer = setInterval(function () {
        attempts++;
        setText(
          'restore-progress-text',
          safetyNote + 'Daemon restarting — checking WebAdmin status (' + attempts + '/' + maxAttempts + ')…'
        );
        fetch(basePrefix + '/api/auth/me', {
          method: 'GET',
          credentials: 'same-origin',
          cache: 'no-store'
        })
          .then(function (res) {
            if (res.status === 200) {
              clearInterval(state.restoreReconnectTimer);
              state.restoreReconnectTimer = null;
              setText('restore-progress-text', 'Database restored and daemon is online. Reloading console…');
              setTimeout(function () { window.location.reload(); }, 350);
              return;
            }
            if (res.status === 401) {
              clearInterval(state.restoreReconnectTimer);
              state.restoreReconnectTimer = null;
              setText('restore-progress-text', 'Database restored and daemon is online. Redirecting to sign in…');
              setTimeout(function () { window.location.replace(basePrefix + '/'); }, 450);
            }
          })
          .catch(function () {});

        if (attempts >= maxAttempts && state.restoreReconnectTimer) {
          clearInterval(state.restoreReconnectTimer);
          state.restoreReconnectTimer = null;
          state.modalLocked = false;
          var closeX = byId('restore-close-x-btn');
          if (closeX) closeX.classList.remove('is-hidden');
          showModalAlert('restore-modal-error', 'Reconnect timed out after 45s. Refresh the page manually once the daemon finishes restarting.');
        }
      }, 1500);
    }, 1200);
  }

  function submitRestoreConfirm(ev) {
    ev.preventDefault();
    var target = state.restoreTarget;
    if (!target) return;

    var inp = byId('restore-confirm-input');
    var word = inp ? inp.value.trim() : '';
    if (word !== 'RESTORE') {
      showModalAlert('restore-modal-error', 'Type RESTORE in uppercase to confirm.');
      if (inp) inp.focus();
      return;
    }

    clearModalAlert('restore-modal-error');
    var subBtn = byId('restore-confirm-submit-btn');
    var cancelBtn = byId('restore-cancel-btn');
    var prog = byId('restore-progress-box');
    if (inp) inp.disabled = true;
    if (subBtn) subBtn.disabled = true;
    if (cancelBtn) cancelBtn.disabled = true;
    if (prog) prog.classList.remove('is-hidden');
    setText('restore-progress-text', 'Validating snapshot, saving pre-restore backup, and staging restore…');

    var reqPromise;
    if (target.mode === 'upload') {
      reqPromise = fetch(basePrefix + '/api/v1/backups/restore/upload', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          'Accept': 'application/json',
          'Content-Type': 'application/octet-stream',
          'X-Vex-CSRF': state.csrfToken,
          'X-Vex-Confirm': 'RESTORE'
        },
        body: target.file
      }).then(function (res) {
        if (res.status === 401) {
          window.location.replace(basePrefix + '/');
          return Promise.reject(new Error('Session expired'));
        }
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) {
            throw new Error((data && data.error) ? data.error : ('HTTP ' + res.status));
          }
          return data;
        });
      });
    } else {
      reqPromise = apiFetch('/api/v1/backups/restore', {
        method: 'POST',
        body: { filename: target.filename, confirm: 'RESTORE' }
      });
    }

    reqPromise
      .then(function (res) {
        state.modalLocked = true;
        var closeX = byId('restore-close-x-btn');
        var foot = byId('restore-modal-foot');
        var inRow = byId('restore-confirm-input-row');
        if (closeX) closeX.classList.add('is-hidden');
        if (foot) foot.classList.add('is-hidden');
        if (inRow) inRow.classList.add('is-hidden');
        if (target.mode === 'upload') clearSelectedUploadFile();
        var preSnap = (res && res.pre_restore_backup) ? res.pre_restore_backup : '';
        setText(
          'restore-progress-text',
          (preSnap ? ('Saved ' + preSnap + '. ') : '') + 'Restore staged — restarting VexTunnel daemon…'
        );
        startPostRestoreReconnectPoller(preSnap);
      })
      .catch(function (err) {
        if (prog) prog.classList.add('is-hidden');
        if (inp) inp.disabled = false;
        if (cancelBtn) cancelBtn.disabled = false;
        if (subBtn) subBtn.disabled = (inp ? inp.value.trim() !== 'RESTORE' : true);
        showModalAlert('restore-modal-error', err.message || 'Database restore failed.');
      });
  }

  /* Event Wiring */
  function bindEvents() {
    setText('admin-username-label', state.username);
    setText('settings-sum-operator', state.username);
    var opChip = byId('rail-operator-chip');
    if (opChip) opChip.setAttribute('title', 'Signed in as ' + state.username);
    applySidebarState();
    syncDaemonPauseUI();
    syncAuditClearState();
    syncPasswordChecklist();
    syncBrandingPreview();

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
      renderOverviewInbounds();
      renderWARPTraceComparison();
    });

    var ovCopyInbBtn = byId('ov-copy-inbounds-cmd-btn');
    if (ovCopyInbBtn) {
      ovCopyInbBtn.addEventListener('click', function () {
        copyText('sudo vextunnel cli inbounds list', 'Copied CLI command');
      });
    }

    byId('ov-act-new-user').addEventListener('click', openCreateUserModal);
    byId('ov-act-backup').addEventListener('click', function () { createSQLiteBackup(this); });

    document.addEventListener('visibilitychange', restartPoller);
    initChartHover();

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

      var winBtn = t.closest('[data-speed-window]');
      if (winBtn) {
        var wsel = winBtn.getAttribute('data-speed-window');
        if (HIST_WINDOWS[wsel] && wsel !== speedWindow) {
          speedWindow = wsel;
          renderSpeedCard();
          if (wsel !== '2m') fetchHistory(wsel);
        }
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
        var qPick = cuQuota.getAttribute('data-cu-quota');
        byId('cu-quota-gb').value = qPick;
        syncCreateQuotaChips(qPick);
        return;
      }

      var euQuota = t.closest('[data-eu-quota]');
      if (euQuota) {
        var qv = euQuota.getAttribute('data-eu-quota');
        byId('eu-quota-gb').value = qv;
        syncEditQuotaChips(qv);
        return;
      }

      var cuDays = t.closest('[data-cu-days]');
      if (cuDays) {
        var dVal = cuDays.getAttribute('data-cu-days');
        byId('cu-expiry-days').value = dVal;
        if (dVal === '0') byId('cu-first-use').checked = false;
        syncCreateDaysChips(dVal);
        return;
      }

      var cuSpeed = t.closest('[data-cu-speed]');
      if (cuSpeed) {
        var sv = cuSpeed.getAttribute('data-cu-speed');
        byId('cu-speed-mbps').value = sv;
        syncCreateSpeedChips(sv);
        return;
      }

      var euSpeed = t.closest('[data-eu-speed]');
      if (euSpeed) {
        var esv = euSpeed.getAttribute('data-eu-speed');
        byId('eu-speed-mbps').value = esv;
        syncEditSpeedChips(esv);
        return;
      }

      var planSpeed = t.closest('[data-plan-speed]');
      if (planSpeed) {
        var psv = planSpeed.getAttribute('data-plan-speed');
        byId('plan-speed-mbps').value = psv;
        syncPlanSpeedChips(psv);
        return;
      }

      var applyPlanBtn = t.closest('[data-apply-plan]');
      if (applyPlanBtn) {
        applyPlanToCreateForm(applyPlanBtn.getAttribute('data-apply-plan'));
        return;
      }

      var planPresetBtn = t.closest('[data-plan-preset]');
      if (planPresetBtn) {
        applyPlanFormPreset(planPresetBtn.getAttribute('data-plan-preset'));
        return;
      }

      var plQuotaBtn = t.closest('[data-pl-quota]');
      if (plQuotaBtn) {
        var pq = plQuotaBtn.getAttribute('data-pl-quota');
        byId('pl-quota-gb').value = pq;
        syncPlanQuotaChips(pq);
        return;
      }

      var plDaysBtn = t.closest('[data-pl-days]');
      if (plDaysBtn) {
        var pd = plDaysBtn.getAttribute('data-pl-days');
        byId('pl-expiry-days').value = pd;
        if (pd === '0') byId('pl-first-use').checked = false;
        syncPlanDaysChips(pd);
        return;
      }

      var planEditBtn = t.closest('[data-plan-edit]');
      if (planEditBtn) {
        startEditPlan(planEditBtn.getAttribute('data-plan-edit'));
        return;
      }

      var planDelBtn = t.closest('[data-plan-del]');
      if (planDelBtn) {
        state.confirmDeletePlanId = Number(planDelBtn.getAttribute('data-plan-del'));
        renderPlansModalList();
        return;
      }

      var planDelCancel = t.closest('[data-plan-del-cancel]');
      if (planDelCancel) {
        state.confirmDeletePlanId = null;
        renderPlansModalList();
        return;
      }

      var planDelConfirm = t.closest('[data-plan-del-confirm]');
      if (planDelConfirm) {
        deletePlanById(planDelConfirm.getAttribute('data-plan-del-confirm'));
        return;
      }

      var bulkActBtn = t.closest('[data-bulk-act]');
      if (bulkActBtn) {
        handleBulkBarAction(bulkActBtn.getAttribute('data-bulk-act'));
        return;
      }

      var bulkExtDaysBtn = t.closest('[data-bulk-ext-days]');
      if (bulkExtDaysBtn) {
        var bd = bulkExtDaysBtn.getAttribute('data-bulk-ext-days');
        var bdInp = byId('bulk-extend-days-input');
        if (bdInp && bd) bdInp.value = bd;
        var extChips = document.querySelectorAll('[data-bulk-ext-days]');
        for (var ec = 0; ec < extChips.length; ec++) {
          extChips[ec].classList.toggle('is-active', extChips[ec] === bulkExtDaysBtn);
        }
        return;
      }

      var bulkGrpPickBtn = t.closest('[data-bulk-grp-pick]');
      if (bulkGrpPickBtn) {
        var bgInp = byId('bulk-group-input');
        if (bgInp) bgInp.value = bulkGrpPickBtn.getAttribute('data-bulk-grp-pick') || '';
        return;
      }

      var inbModeBtn = t.closest('[data-inb-mode]');
      if (inbModeBtn) {
        setInboundMode(inbModeBtn.getAttribute('data-inb-mode'), inbModeBtn.getAttribute('data-inb-val'));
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

      var sessViewBtn = t.closest('[data-sess-view]');
      if (sessViewBtn) {
        state.sessionsView = sessViewBtn.getAttribute('data-sess-view') === 'raw' ? 'raw' : 'grouped';
        try { localStorage.setItem('vex_sessions_view', state.sessionsView); } catch (e) {}
        renderLiveSessions();
        return;
      }

      var kickUserBtn = t.closest('[data-kick-user]');
      if (kickUserBtn) {
        var targetUser = kickUserBtn.getAttribute('data-kick-user');
        if (targetUser) {
          askConfirm('Kick User Sessions', 'Disconnect all active sessions for "' + targetUser + '" right now?', function () {
            apiFetch('/api/v1/users/' + encodeURIComponent(targetUser) + '/kick', { method: 'POST' })
              .then(function (r) {
                showToast('Kicked ' + (r.kicked || 0) + ' active session(s) for ' + targetUser, false);
                closeModals();
                loadLiveSessions();
              })
              .catch(function (err) { showToast(err.message, true); });
          });
        }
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

      var toggleUserEl = t.closest('[data-sess-toggle-user]');
      if (toggleUserEl) {
        var uName = toggleUserEl.getAttribute('data-sess-toggle-user');
        if (uName) {
          if (state.expandedSessionUsers[uName]) delete state.expandedSessionUsers[uName];
          else state.expandedSessionUsers[uName] = true;
          renderLiveSessions();
        }
        return;
      }

      var logTabBtn = t.closest('[data-log-tab]');
      if (logTabBtn) {
        state.logTab = logTabBtn.getAttribute('data-log-tab');
        var tBtns = document.querySelectorAll('[data-log-tab]');
        for (var lt = 0; lt < tBtns.length; lt++) {
          var isActTab = tBtns[lt] === logTabBtn;
          tBtns[lt].classList.toggle('is-active', isActTab);
          tBtns[lt].setAttribute('aria-selected', isActTab ? 'true' : 'false');
        }
        byId('panel-logs-daemon').classList.toggle('is-hidden', state.logTab !== 'daemon');
        byId('panel-logs-audit').classList.toggle('is-hidden', state.logTab !== 'audit');
        restartPoller();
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

      var ttlBtn = t.closest('[data-ttl-hours]');
      if (ttlBtn) {
        var picked = Number(ttlBtn.getAttribute('data-ttl-hours'));
        if (picked > 0) {
          state.security.selectedTTLHours = picked;
          renderSessionTTLPicker();
        }
        return;
      }

      var setTabBtn = t.closest('[data-settings-tab]');
      if (setTabBtn) {
        switchSettingsTab(setTabBtn.getAttribute('data-settings-tab'));
        return;
      }

      var bkpIntBtn = t.closest('[data-bkp-interval]');
      if (bkpIntBtn) {
        var hrsPick = bkpIntBtn.getAttribute('data-bkp-interval');
        var hrsInp = byId('backup-interval-hours');
        if (hrsInp && hrsPick) {
          hrsInp.value = hrsPick;
          syncBackupIntervalChips(hrsPick);
        }
        return;
      }

      var bkpActBtn = t.closest('[data-backup-act]');
      if (bkpActBtn) {
        var bAct = bkpActBtn.getAttribute('data-backup-act');
        var bName = bkpActBtn.getAttribute('data-backup-name');
        if (bAct === 'download') {
          downloadBackupSnapshot(bName, bkpActBtn);
        } else if (bAct === 'delete') {
          deleteBackupSnapshot(bName);
        } else if (bAct === 'restore') {
          openRestoreConfirmModal({
            mode: 'server',
            filename: bName,
            sizeBytes: Number(bkpActBtn.getAttribute('data-backup-size') || 0)
          });
        }
        return;
      }

      var pwToggle = t.closest('[data-pw-toggle]');
      if (pwToggle) {
        var targetInputId = pwToggle.getAttribute('data-pw-toggle');
        var pwInp = targetInputId ? byId(targetInputId) : null;
        if (pwInp) {
          var show = pwInp.type === 'password';
          pwInp.type = show ? 'text' : 'password';
          pwToggle.classList.toggle('is-visible', show);
          pwToggle.setAttribute('aria-pressed', show ? 'true' : 'false');
          pwToggle.setAttribute('title', show ? 'Hide password' : 'Show password');
        }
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
    var openPlansBtn = byId('open-plans-btn');
    if (openPlansBtn) openPlansBtn.addEventListener('click', openPlansModal);

    var cuSavePlanToggle = byId('cu-save-plan-toggle-btn');
    if (cuSavePlanToggle) cuSavePlanToggle.addEventListener('click', toggleCreateSavePlanBox);
    var cuManagePlansBtn = byId('cu-manage-plans-btn');
    if (cuManagePlansBtn) cuManagePlansBtn.addEventListener('click', openPlansModal);
    var cuSavePlanConfirm = byId('cu-save-plan-confirm-btn');
    if (cuSavePlanConfirm) cuSavePlanConfirm.addEventListener('click', saveCurrentCreateFormAsPlan);
    var cuSavePlanCancel = byId('cu-save-plan-cancel-btn');
    if (cuSavePlanCancel) cuSavePlanCancel.addEventListener('click', hideCreateSavePlanBox);
    var cuSavePlanName = byId('cu-save-plan-name');
    if (cuSavePlanName) {
      cuSavePlanName.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          saveCurrentCreateFormAsPlan();
        }
      });
    }

    var plansNewResetBtn = byId('plans-new-reset-btn');
    if (plansNewResetBtn) plansNewResetBtn.addEventListener('click', resetPlanEditorForm);
    var planCancelEditBtn = byId('plan-cancel-edit-btn');
    if (planCancelEditBtn) planCancelEditBtn.addEventListener('click', resetPlanEditorForm);
    var planEditorForm = byId('plan-editor-form');
    if (planEditorForm) planEditorForm.addEventListener('submit', submitPlanEditorForm);
    var plDaysInp = byId('pl-expiry-days');
    if (plDaysInp) {
      plDaysInp.addEventListener('input', function () {
        syncPlanDaysChips(this.value.trim());
        if (this.value.trim() === '0') byId('pl-first-use').checked = false;
      });
    }
    var plQuotaInp = byId('pl-quota-gb');
    if (plQuotaInp) {
      plQuotaInp.addEventListener('input', function () {
        syncPlanQuotaChips(this.value.trim());
      });
    }
    var planSpeedInp = byId('plan-speed-mbps');
    if (planSpeedInp) {
      planSpeedInp.addEventListener('input', function () {
        syncPlanSpeedChips(this.value.trim());
      });
    }
    var cuSpeedInp = byId('cu-speed-mbps');
    if (cuSpeedInp) {
      cuSpeedInp.addEventListener('input', function () {
        syncCreateSpeedChips(this.value.trim());
      });
    }
    var euSpeedInp = byId('eu-speed-mbps');
    if (euSpeedInp) {
      euSpeedInp.addEventListener('input', function () {
        syncEditSpeedChips(this.value.trim());
      });
    }
    var euResetSel = byId('eu-reset-cycle');
    if (euResetSel) euResetSel.addEventListener('change', updateEditNextResetHint);
    var euFirstUseChk = byId('eu-first-use');
    if (euFirstUseChk) euFirstUseChk.addEventListener('change', updateEditNextResetHint);
    var euClearExpChk = byId('eu-clear-expiry');
    if (euClearExpChk) euClearExpChk.addEventListener('change', updateEditNextResetHint);
    var euExpDaysInp = byId('eu-expiry-days');
    if (euExpDaysInp) euExpDaysInp.addEventListener('input', updateEditNextResetHint);

    var usersTableWrap = byId('users-table-wrap');
    if (usersTableWrap) {
      usersTableWrap.addEventListener('change', function (ev) {
        var target = ev.target;
        if (!target) return;
        if (target.id === 'users-select-all-chk') {
          toggleSelectCurrentPage(Boolean(target.checked));
          return;
        }
        var uname = target.getAttribute('data-bulk-user');
        if (uname) {
          toggleSelectUser(uname, Boolean(target.checked));
        }
      });
    }

    var bulkClearBtn = byId('bulk-clear-btn');
    if (bulkClearBtn) bulkClearBtn.addEventListener('click', clearBulkSelection);
    var bulkExtToggle = byId('bulk-extend-toggle-btn');
    if (bulkExtToggle) bulkExtToggle.addEventListener('click', function () { setBulkSubpanel('extend'); });
    var bulkExtCancel = byId('bulk-extend-cancel-btn');
    if (bulkExtCancel) bulkExtCancel.addEventListener('click', function () { setBulkSubpanel(''); });
    var bulkExtApply = byId('bulk-extend-apply-btn');
    if (bulkExtApply) {
      bulkExtApply.addEventListener('click', function () {
        var days = parseInt((byId('bulk-extend-days-input') || {}).value || '0', 10);
        if (isNaN(days) || days < 1 || days > 3650) {
          showToast('Extension days must be between 1 and 3650.', true);
          return;
        }
        executeBulkAction('extend_expiry', { days: days });
      });
    }

    var bulkGrpToggle = byId('bulk-group-toggle-btn');
    if (bulkGrpToggle) bulkGrpToggle.addEventListener('click', function () { setBulkSubpanel('group'); });
    var bulkGrpCancel = byId('bulk-group-cancel-btn');
    if (bulkGrpCancel) bulkGrpCancel.addEventListener('click', function () { setBulkSubpanel(''); });
    var bulkGrpApply = byId('bulk-group-apply-btn');
    if (bulkGrpApply) {
      bulkGrpApply.addEventListener('click', function () {
        var grp = ((byId('bulk-group-input') || {}).value || '').trim();
        if (grp.length > 64) {
          showToast('Group name must be at most 64 characters.', true);
          return;
        }
        executeBulkAction('change_group', { group_name: grp });
      });
    }
    var bulkGrpClearVal = byId('bulk-group-clear-val-btn');
    if (bulkGrpClearVal) {
      bulkGrpClearVal.addEventListener('click', function () {
        executeBulkAction('change_group', { group_name: '' });
      });
    }

    var bulkInbToggle = byId('bulk-inbounds-toggle-btn');
    if (bulkInbToggle) bulkInbToggle.addEventListener('click', function () { setBulkSubpanel('inbounds'); });
    var bulkInbCancel = byId('bulk-inbounds-cancel-btn');
    if (bulkInbCancel) bulkInbCancel.addEventListener('click', function () { setBulkSubpanel(''); });
    var bulkInbApply = byId('bulk-inbounds-apply-btn');
    if (bulkInbApply) {
      bulkInbApply.addEventListener('click', function () {
        var sel = readInboundSelection('bulk');
        if (sel.restricted && !sel.ids.length) {
          showToast('Select at least one inbound or click Reset to All.', true);
          return;
        }
        executeBulkAction('change_inbounds', { allowed_inbounds: sel.ids });
      });
    }
    var bulkInbReset = byId('bulk-inbounds-reset-btn');
    if (bulkInbReset) {
      bulkInbReset.addEventListener('click', function () {
        executeBulkAction('change_inbounds', { allowed_inbounds: [] });
      });
    }

    var bulkDelInput = byId('bulk-delete-confirm-input');
    if (bulkDelInput) {
      bulkDelInput.addEventListener('input', function () {
        var subBtn = byId('bulk-delete-submit-btn');
        if (subBtn) subBtn.disabled = (this.value.trim() !== 'DELETE');
      });
    }
    var bulkDelForm = byId('bulk-delete-form');
    if (bulkDelForm) {
      bulkDelForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var val = (byId('bulk-delete-confirm-input') || {}).value || '';
        if (val.trim() !== 'DELETE') return;
        executeBulkAction('delete');
      });
    }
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

    var usersInbSel = byId('users-inbound-select');
    if (usersInbSel) {
      usersInbSel.addEventListener('change', function () {
        state.userFilter.inbound = this.value;
        state.usersOffset = 0;
        renderUsersTable();
      });
    }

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

    byId('sessions-refresh-btn').addEventListener('click', triggerSessionsRefresh);
    byId('sessions-filter-input').addEventListener('input', function () {
      state.sessFilter.q = this.value.trim();
      renderLiveSessions();
    });
    byId('sessions-proto-select').addEventListener('change', function () {
      state.sessFilter.proto = this.value;
      renderLiveSessions();
    });

    byId('logs-refresh-btn').addEventListener('click', triggerLogsRefresh);
    byId('daemon-logs-search').addEventListener('input', function () {
      state.daemonFilter.q = this.value.trim();
      renderDaemonLogs();
    });
    byId('daemon-pause-btn').addEventListener('click', function () {
      state.daemonPaused = !state.daemonPaused;
      syncDaemonPauseUI();
      restartPoller();
      if (!state.daemonPaused) loadDaemonLogs();
    });
    byId('daemon-copy-btn').addEventListener('click', function () {
      var text = buildVisibleDaemonLogsPlainText();
      if (!text) {
        showToast('No visible logs to copy', true);
        return;
      }
      copyText(text, 'Copied ' + state.daemonVisibleLogs.length + ' log line(s)');
    });
    byId('daemon-download-btn').addEventListener('click', downloadVisibleDaemonLogs);

    byId('audit-search-input').addEventListener('input', function () {
      state.auditFilter.q = this.value.trim();
      renderAuditLogs();
    });
    byId('audit-category-select').addEventListener('change', function () {
      state.auditFilter.category = this.value;
      renderAuditLogs();
    });
    byId('audit-user-input').addEventListener('input', syncAuditClearState);
    byId('audit-user-input').addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        state.auditFilter.username = this.value.trim();
        syncAuditClearState();
        loadAuditLogs();
      }
    });
    byId('audit-apply-btn').addEventListener('click', function () {
      state.auditFilter.username = byId('audit-user-input').value.trim();
      syncAuditClearState();
      loadAuditLogs();
    });
    byId('audit-clear-btn').addEventListener('click', function () {
      byId('audit-user-input').value = '';
      byId('audit-search-input').value = '';
      byId('audit-category-select').value = '';
      state.auditFilter = { username: '', q: '', category: '' };
      syncAuditClearState();
      loadAuditLogs();
    });

    byId('create-backup-btn').addEventListener('click', function () {
      createSQLiteBackup(this);
    });

    byId('pw-new').addEventListener('input', syncPasswordChecklist);
    byId('pw-confirm').addEventListener('input', syncPasswordChecklist);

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
          resetPasswordEyeToggles();
          syncPasswordChecklist();
          showToast('Password updated. Revoked ' + (res.revoked_sessions || 0) + ' other session(s).', false);
          loadAdminSessions();
        })
        .catch(function (err) { showToast(err.message, true); })
        .finally(function () { btn.disabled = false; });
    });

    byId('portal-title-input').addEventListener('input', syncBrandingPreview);
    byId('portal-notice-input').addEventListener('input', syncBrandingPreview);
    byId('portal-clear-btn').addEventListener('click', function () {
      byId('portal-title-input').value = '';
      byId('portal-notice-input').value = '';
      syncBrandingPreview();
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

    byId('sessions-auth-refresh-btn').addEventListener('click', triggerAdminSessionsRefresh);
    byId('revoke-other-sessions-btn').addEventListener('click', function () {
      apiFetch('/api/auth/sessions/revoke-others', { method: 'POST' })
        .then(function (res) {
          showToast('Revoked ' + (res.revoked || 0) + ' other browser session(s)', false);
          loadAdminSessions();
        })
        .catch(function (err) { showToast(err.message, true); });
    });

    var copyCliBtn = byId('copy-cli-cmd-btn');
    if (copyCliBtn) {
      copyCliBtn.addEventListener('click', function () {
        copyText('sudo vextunnel cli', 'Copied: sudo vextunnel cli');
      });
    }

    var copyReset2faBtn = byId('copy-reset-2fa-cmd-btn');
    if (copyReset2faBtn) {
      copyReset2faBtn.addEventListener('click', function () {
        copyText('sudo vextunnel admin reset-2fa', 'Copied: sudo vextunnel admin reset-2fa');
      });
    }

    var sessPolicyForm = byId('session-policy-form');
    if (sessPolicyForm) {
      sessPolicyForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var btn = byId('session-policy-save-btn');
        var revokeEl = byId('session-revoke-others');
        var revokeOthers = Boolean(revokeEl && revokeEl.checked);
        var ttlHours = Number(state.security.selectedTTLHours) || 12;
        if (btn) btn.disabled = true;
        apiFetch('/api/settings/session-policy', {
          method: 'PUT',
          body: {
            session_ttl_hours: ttlHours,
            revoke_other_sessions: revokeOthers
          }
        })
          .then(function (res) {
            state.security.sessionTTLHours = Number(res.session_ttl_hours) || ttlHours;
            state.security.selectedTTLHours = state.security.sessionTTLHours;
            if (Array.isArray(res.allowed_ttl_hours) && res.allowed_ttl_hours.length) {
              state.security.allowedTTLHours = res.allowed_ttl_hours;
            }
            if (revokeEl) revokeEl.checked = false;
            syncSecuritySettingsUI();
            var revoked = Number(res.revoked_sessions) || 0;
            var msg = 'Session timeout set to ' + state.security.sessionTTLHours + 'h';
            if (revoked > 0) msg += ' · revoked ' + revoked + ' other session(s)';
            showToast(msg, false);
            loadAdminSessions();
          })
          .catch(function (err) { showToast(err.message, true); })
          .finally(function () { if (btn) btn.disabled = false; });
      });
    }

    var open2faSetupBtn = byId('open-2fa-setup-btn');
    if (open2faSetupBtn) open2faSetupBtn.addEventListener('click', open2FASetupModal);

    var open2faRegenBtn = byId('open-2fa-regen-btn');
    if (open2faRegenBtn) open2faRegenBtn.addEventListener('click', open2FARegenModal);

    var tfaStep1Form = byId('tfa-step-1');
    if (tfaStep1Form) {
      tfaStep1Form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var pwEl = byId('tfa-cur-password');
        var cur = pwEl ? pwEl.value : '';
        if (!cur) {
          showModalAlert('tfa-setup-error', 'Enter your current operator password.');
          if (pwEl) pwEl.focus();
          return;
        }
        clearModalAlert('tfa-setup-error');
        var btn = byId('tfa-step1-submit-btn');
        if (btn) btn.disabled = true;
        apiFetch('/api/settings/2fa/setup', {
          method: 'POST',
          body: { current_password: cur }
        })
          .then(function (res) {
            state.twoFASetup.setupToken = res.setup_token || '';
            state.twoFASetup.secret = res.secret || '';
            if (pwEl) pwEl.value = '';
            resetPasswordEyeToggles();
            var qrImg = byId('tfa-qr-img');
            if (qrImg && res.qr_data_url) qrImg.setAttribute('src', res.qr_data_url);
            setText('tfa-secret-code', state.twoFASetup.secret || '—');
            var codeIn = byId('tfa-verify-code');
            if (codeIn) codeIn.value = '';
            show2FAStep(2);
            if (codeIn) codeIn.focus();
          })
          .catch(function (err) {
            showModalAlert('tfa-setup-error', err.message || 'Password verification failed.');
            if (pwEl) {
              pwEl.value = '';
              pwEl.focus();
            }
          })
          .finally(function () { if (btn) btn.disabled = false; });
      });
    }

    var tfaStep2BackBtn = byId('tfa-step2-back-btn');
    if (tfaStep2BackBtn) {
      tfaStep2BackBtn.addEventListener('click', function () {
        state.twoFASetup.setupToken = '';
        state.twoFASetup.secret = '';
        var qrImg = byId('tfa-qr-img');
        if (qrImg) qrImg.removeAttribute('src');
        show2FAStep(1);
        var pw = byId('tfa-cur-password');
        if (pw) pw.focus();
      });
    }

    var tfaCopySecretBtn = byId('tfa-copy-secret-btn');
    if (tfaCopySecretBtn) {
      tfaCopySecretBtn.addEventListener('click', function () {
        if (state.twoFASetup.secret) {
          copyText(state.twoFASetup.secret, 'Copied Base32 setup key');
        }
      });
    }

    var tfaStep2Form = byId('tfa-step-2');
    if (tfaStep2Form) {
      tfaStep2Form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var codeIn = byId('tfa-verify-code');
        var code = codeIn ? codeIn.value.replace(/\s+/g, '') : '';
        if (!/^\d{6}$/.test(code)) {
          showModalAlert('tfa-setup-error', 'Enter a valid 6-digit verification code.');
          if (codeIn) codeIn.focus();
          return;
        }
        clearModalAlert('tfa-setup-error');
        var btn = byId('tfa-step2-submit-btn');
        if (btn) btn.disabled = true;
        apiFetch('/api/settings/2fa/confirm', {
          method: 'POST',
          body: {
            setup_token: state.twoFASetup.setupToken,
            code: code
          }
        })
          .then(function (res) {
            showToast('Two-factor authentication enabled', false);
            showOneTimeRecoveryCodes(
              res.recovery_codes || [],
              'Save One-Time Recovery Codes',
              'Step 3 of 3'
            );
          })
          .catch(function (err) {
            showModalAlert('tfa-setup-error', err.message || 'Verification failed.');
            if (codeIn) {
              codeIn.value = '';
              codeIn.focus();
            }
          })
          .finally(function () { if (btn) btn.disabled = false; });
      });
    }

    var tfaCopyCodesBtn = byId('tfa-copy-codes-btn');
    if (tfaCopyCodesBtn) {
      tfaCopyCodesBtn.addEventListener('click', function () {
        var codes = state.twoFASetup.recoveryCodes || [];
        if (codes.length) {
          copyText(codes.join('\n'), 'Copied ' + codes.length + ' recovery codes');
        }
      });
    }

    var tfaDownloadCodesBtn = byId('tfa-download-codes-btn');
    if (tfaDownloadCodesBtn) {
      tfaDownloadCodesBtn.addEventListener('click', downloadRecoveryCodesTxt);
    }

    var tfaFinishBtn = byId('tfa-finish-btn');
    if (tfaFinishBtn) {
      tfaFinishBtn.addEventListener('click', function () {
        closeModals(true);
        loadSecuritySettings();
        loadAdminSessions();
      });
    }

    var tfaRegenForm = byId('tfa-regen-form');
    if (tfaRegenForm) {
      tfaRegenForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var pwEl = byId('tfa-regen-password');
        var codeEl = byId('tfa-regen-code');
        var pw = pwEl ? pwEl.value : '';
        var code = codeEl ? codeEl.value.replace(/\s+/g, '') : '';
        if (!pw) {
          showModalAlert('tfa-regen-error', 'Enter your current operator password.');
          if (pwEl) pwEl.focus();
          return;
        }
        if (!/^\d{6}$/.test(code)) {
          showModalAlert('tfa-regen-error', 'Enter a valid 6-digit authenticator code.');
          if (codeEl) codeEl.focus();
          return;
        }
        clearModalAlert('tfa-regen-error');
        var btn = byId('tfa-regen-submit-btn');
        if (btn) btn.disabled = true;
        apiFetch('/api/settings/2fa/recovery-codes', {
          method: 'POST',
          body: { current_password: pw, code: code }
        })
          .then(function (res) {
            if (pwEl) pwEl.value = '';
            if (codeEl) codeEl.value = '';
            resetPasswordEyeToggles();
            showToast('Generated fresh recovery codes', false);
            showOneTimeRecoveryCodes(
              res.recovery_codes || [],
              'New One-Time Recovery Codes',
              'One-time view'
            );
          })
          .catch(function (err) {
            showModalAlert('tfa-regen-error', err.message || 'Could not regenerate recovery codes.');
            if (codeEl) {
              codeEl.value = '';
              codeEl.focus();
            }
          })
          .finally(function () { if (btn) btn.disabled = false; });
      });
    }

    syncSettingsSubTabUI();
    syncUploadSelectionUI();

    var settingsRefreshBtn = byId('settings-refresh-btn');
    if (settingsRefreshBtn) settingsRefreshBtn.addEventListener('click', triggerSettingsRefresh);

    var backupsRefreshBtn = byId('backups-refresh-btn');
    if (backupsRefreshBtn) backupsRefreshBtn.addEventListener('click', triggerBackupsRefresh);

    var backupsCreateBtn = byId('backups-create-btn');
    if (backupsCreateBtn) backupsCreateBtn.addEventListener('click', createBackupFromManager);

    var backupCustomName = byId('backup-custom-name');
    if (backupCustomName) {
      backupCustomName.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          createBackupFromManager();
        }
      });
    }

    var bkpIntervalInput = byId('backup-interval-hours');
    if (bkpIntervalInput) {
      bkpIntervalInput.addEventListener('input', function () {
        syncBackupIntervalChips(this.value.trim());
      });
    }

    var autoBackupForm = byId('auto-backup-form');
    if (autoBackupForm) {
      autoBackupForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var enabled = Boolean(byId('backup-auto-enabled') && byId('backup-auto-enabled').checked);
        var intervalHours = parseInt(byId('backup-interval-hours').value || '0', 10);
        var retentionCount = parseInt(byId('backup-retention-count').value || '0', 10);
        if (isNaN(intervalHours) || intervalHours < 1 || intervalHours > 720) {
          showToast('Backup interval must be between 1 and 720 hours.', true);
          return;
        }
        if (isNaN(retentionCount) || retentionCount < 1 || retentionCount > 100) {
          showToast('Retention count must be between 1 and 100.', true);
          return;
        }
        var btn = byId('backup-schedule-save-btn');
        if (btn) btn.disabled = true;
        apiFetch('/api/v1/backups/schedule', {
          method: 'PUT',
          body: {
            enabled: enabled,
            interval_hours: intervalHours,
            retention_count: retentionCount
          }
        })
          .then(function (res) {
            if (res && res.auto) state.backupAuto = res.auto;
            syncAutoBackupUI();
            showToast(enabled ? ('Auto-backup enabled (every ' + intervalHours + 'h, keep ' + retentionCount + ')') : 'Auto-backup disabled', false);
            loadBackups();
          })
          .catch(function (err) { showToast(err.message, true); })
          .finally(function () { if (btn) btn.disabled = false; });
      });
    }

    var uploadInput = byId('backup-upload-input');
    if (uploadInput) {
      uploadInput.addEventListener('change', function () {
        var f = (this.files && this.files.length) ? this.files[0] : null;
        if (!f) {
          state.uploadFile = null;
          syncUploadSelectionUI();
          return;
        }
        if (f.size > MAX_RESTORE_UPLOAD_BYTES) {
          showToast('Selected file exceeds 64 MiB web upload limit.', true);
        } else if (f.size < 16) {
          showToast('Selected file is too small to be a valid SQLite database.', true);
        }
        state.uploadFile = f;
        syncUploadSelectionUI();
      });
    }

    var uploadClearBtn = byId('backup-upload-clear-btn');
    if (uploadClearBtn) uploadClearBtn.addEventListener('click', clearSelectedUploadFile);

    var uploadRestoreBtn = byId('backup-upload-restore-btn');
    if (uploadRestoreBtn) {
      uploadRestoreBtn.addEventListener('click', function () {
        if (!state.uploadFile) return;
        if (state.uploadFile.size > MAX_RESTORE_UPLOAD_BYTES) {
          showToast('Selected file exceeds 64 MiB web upload limit.', true);
          return;
        }
        openRestoreConfirmModal({ mode: 'upload', file: state.uploadFile });
      });
    }

    var restoreConfirmInput = byId('restore-confirm-input');
    if (restoreConfirmInput) {
      restoreConfirmInput.addEventListener('input', function () {
        var subBtn = byId('restore-confirm-submit-btn');
        if (subBtn) subBtn.disabled = (this.value.trim() !== 'RESTORE');
      });
    }

    var restoreConfirmForm = byId('restore-confirm-form');
    if (restoreConfirmForm) {
      restoreConfirmForm.addEventListener('submit', submitRestoreConfirm);
    }

    bindNotifyEvents();
    bindWARPEvents();
  }

  /* 5C. ALERTS & NOTIFICATIONS SUB-TAB (v2.6.0) */
  var NOTIFY_HTTP_URL_RE = /^https?:\/\/[^/\s]+/i;
  var NOTIFY_DISCORD_URL_RE = /^https?:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/[^/\s]+/i;

  function detectClientWebhookKind(raw) {
    var trimmed = String(raw || '').trim();
    if (!trimmed) return 'none';
    if (NOTIFY_DISCORD_URL_RE.test(trimmed)) return 'discord';
    return 'generic';
  }

  function renderNotifyStats(stats) {
    var s = stats || {};
    setText('notify-stat-delivered', String(Number(s.delivered) || 0));
    setText('notify-stat-failed', String(Number(s.failed) || 0));
    setText('notify-stat-suppressed', String(Number(s.suppressed) || 0));
    setText('notify-stat-dropped', String(Number(s.dropped) || 0));
  }

  function updateWebhookKindBadge(kind) {
    var badge = byId('notify-webhook-badge');
    if (!badge) return;
    if (kind === 'discord') {
      badge.textContent = 'Discord Embed';
      badge.className = 'pill pill-violet';
    } else if (kind === 'generic') {
      badge.textContent = 'Generic JSON + HMAC';
      badge.className = 'pill pill-accent';
    } else {
      badge.textContent = 'Not configured';
      badge.className = 'pill';
    }
  }

  function syncNotifyMonitorBadges() {
    var digOn = Boolean(byId('notify-digest-enabled') && byId('notify-digest-enabled').checked);
    var digHour = byId('notify-digest-hour') ? byId('notify-digest-hour').value : '0';
    var digBadge = byId('notify-digest-badge');
    if (digBadge) {
      var hh = String(digHour).padStart(2, '0');
      digBadge.textContent = digOn ? (hh + ':00 UTC') : 'Off';
      digBadge.className = digOn ? 'pill pill-ok mono-num' : 'pill mono-num';
    }
    var resOn = Boolean(byId('notify-resource-enabled') && byId('notify-resource-enabled').checked);
    var diskPct = byId('notify-disk-pct') ? byId('notify-disk-pct').value : '85';
    var ramPct = byId('notify-ram-pct') ? byId('notify-ram-pct').value : '90';
    var resBadge = byId('notify-resource-badge');
    if (resBadge) {
      resBadge.textContent = resOn ? ('Disk ' + diskPct + '% · RAM ' + ramPct + '%') : 'Off';
      resBadge.className = resOn ? 'pill pill-ok mono-num' : 'pill mono-num';
    }
  }

  function syncBotStatusPill(botStatus) {
    var st = (botStatus && botStatus.state) ? String(botStatus.state).toLowerCase() : 'off';
    var uname = (botStatus && botStatus.bot_username) ? String(botStatus.bot_username).trim() : '';
    var lastErr = (botStatus && botStatus.last_error) ? String(botStatus.last_error).trim() : '';
    var pill = byId('notify-bot-status-pill');
    if (pill) {
      if (st === 'active') {
        pill.textContent = uname ? ('Active · @' + uname) : 'Active';
        pill.className = 'pill pill-ok';
      } else if (st === 'conflict') {
        pill.textContent = 'Conflict';
        pill.className = 'pill pill-warn';
      } else if (st === 'error') {
        pill.textContent = 'Error';
        pill.className = 'pill pill-danger';
      } else {
        pill.textContent = 'Off';
        pill.className = 'pill';
      }
    }
    var errBox = byId('notify-bot-error-box');
    if (errBox) {
      if (st !== 'off' && lastErr) {
        errBox.textContent = lastErr;
        errBox.classList.remove('is-hidden');
      } else {
        errBox.textContent = '';
        errBox.classList.add('is-hidden');
      }
    }
  }

  function hasTelegramChatTarget(cfg) {
    if (!cfg) return false;
    var adminID = Number(cfg.admin_chat_id) || 0;
    var alertChat = String(cfg.telegram_chat_id || '').trim();
    return adminID > 0 || Boolean(alertChat);
  }

  function syncNotifyUI() {
    var cfg = state.notify || {};
    var enabled = Boolean(cfg.enabled);

    var pill = byId('notify-status-pill');
    if (pill) {
      pill.textContent = enabled ? 'Active' : 'Disabled';
      pill.className = enabled ? 'pill pill-ok' : 'pill';
    }
    var tabPill = byId('settings-notify-pill');
    if (tabPill) tabPill.textContent = enabled ? 'On' : 'Off';

    var enChk = byId('notify-enabled');
    if (enChk) enChk.checked = enabled;

    var cdEl = byId('notify-cooldown-sec');
    if (cdEl) cdEl.value = String(cfg.cooldown_sec !== undefined ? cfg.cooldown_sec : 300);

    var tgTokenEl = byId('notify-tg-token');
    if (tgTokenEl) tgTokenEl.value = '';
    var tgAdminEl = byId('notify-tg-admin-chat-id');
    if (tgAdminEl) tgAdminEl.value = (Number(cfg.admin_chat_id) > 0) ? String(cfg.admin_chat_id) : '';
    var tgChatEl = byId('notify-tg-chat-id');
    if (tgChatEl) tgChatEl.value = cfg.telegram_chat_id || '';
    var botEnEl = byId('notify-bot-enabled');
    if (botEnEl) botEnEl.checked = Boolean(cfg.bot_enabled);
    var autoBkTgEl = byId('notify-auto-backup-tg');
    if (autoBkTgEl) autoBkTgEl.checked = Boolean(cfg.auto_backup_telegram);

    var tgSet = Boolean(cfg.telegram_bot_token_set);
    var tgHasChat = hasTelegramChatTarget(cfg);
    var tgState = byId('notify-tg-state');
    if (tgState) {
      tgState.textContent = (tgSet && tgHasChat) ? 'Configured ••••' : 'Not configured';
      tgState.className = (tgSet && tgHasChat) ? 'pill pill-ok' : 'pill';
    }
    syncBotStatusPill(cfg.bot_status);
    setText('notify-tg-token-hint', tgSet
      ? ('Configured · ' + (cfg.telegram_bot_token_masked || '••••••••') + ' (leave blank to keep)')
      : 'Not configured');
    var tgClear = byId('notify-tg-clear-btn');
    if (tgClear) tgClear.disabled = !tgSet && !tgHasChat && !cfg.bot_enabled && !cfg.auto_backup_telegram;

    var whUrlEl = byId('notify-webhook-url');
    if (whUrlEl) whUrlEl.value = '';
    var whSet = Boolean(cfg.webhook_url_set);
    updateWebhookKindBadge(whSet ? (cfg.webhook_kind || 'generic') : 'none');
    setText('notify-webhook-url-hint', whSet
      ? ('Configured · ' + (cfg.webhook_url_masked || '••••••••') + ' (leave blank to keep)')
      : 'Not configured');
    var whClear = byId('notify-webhook-clear-btn');
    if (whClear) whClear.disabled = !whSet;

    var whSecEl = byId('notify-webhook-secret');
    if (whSecEl) whSecEl.value = '';
    var whSecSet = Boolean(cfg.webhook_secret_set);
    setText('notify-webhook-secret-hint', whSecSet
      ? ('Configured · ' + (cfg.webhook_secret_masked || '••••••••') + ' (leave blank to keep)')
      : 'Optional · Not configured');
    var whSecClear = byId('notify-webhook-secret-clear-btn');
    if (whSecClear) whSecClear.disabled = !whSecSet;

    var evs = cfg.events || {};
    var evMap = [
      ['notify-ev-daemon', evs.daemon_lifecycle !== false],
      ['notify-ev-ban', evs.brute_force_ban !== false],
      ['notify-ev-quota', evs.quota_alerts !== false],
      ['notify-ev-expired', evs.user_expired !== false],
      ['notify-ev-backup', evs.backup_complete !== false],
      ['notify-ev-evicted', Boolean(evs.device_evicted)]
    ];
    for (var i = 0; i < evMap.length; i++) {
      var chk = byId(evMap[i][0]);
      if (chk) chk.checked = evMap[i][1];
    }

    var digChk = byId('notify-digest-enabled');
    if (digChk) digChk.checked = Boolean(cfg.daily_digest_enabled);
    var digHour = byId('notify-digest-hour');
    if (digHour) digHour.value = String(cfg.daily_digest_hour_utc !== undefined ? cfg.daily_digest_hour_utc : 0);

    var resChk = byId('notify-resource-enabled');
    if (resChk) resChk.checked = Boolean(cfg.resource_alert_enabled);
    var diskEl = byId('notify-disk-pct');
    if (diskEl) diskEl.value = String(cfg.disk_threshold_pct || 85);
    var ramEl = byId('notify-ram-pct');
    if (ramEl) ramEl.value = String(cfg.ram_threshold_pct || 90);

    syncNotifyMonitorBadges();
    renderNotifyStats(cfg.stats);

    var testBtn = byId('notify-test-btn');
    if (testBtn) {
      var hasAnyChannel = (tgSet && tgHasChat) || whSet;
      testBtn.disabled = !hasAnyChannel;
    }
  }

  function loadNotifySettings() {
    return apiFetch('/api/v1/settings/notifications')
      .then(function (data) {
        state.notify = data || {};
        state.notifyDirty = {
          clearTgToken: false,
          clearWebhookURL: false,
          clearWebhookSecret: false
        };
        syncNotifyUI();
      })
      .catch(function (err) {
        showToast('Failed to load notification settings: ' + err.message, true);
      });
  }

  function renderNotifyTestResults(results) {
    var box = byId('notify-test-results');
    if (!box) return;
    clearNode(box);
    if (!results || !results.length) {
      box.classList.add('is-hidden');
      return;
    }
    box.classList.remove('is-hidden');
    for (var i = 0; i < results.length; i++) {
      var r = results[i] || {};
      var row = el('div', 'notify-test-row');
      row.appendChild(el('span', 'notify-test-ch', r.channel || 'channel'));
      row.appendChild(el('span', r.ok ? 'pill pill-ok' : 'pill pill-danger', r.ok ? 'Delivered' : 'Failed'));
      if (r.status_code) {
        row.appendChild(el('span', 'pill mono-num', 'HTTP ' + r.status_code));
      }
      if (r.error) {
        row.appendChild(el('span', 'notify-test-err mono-num', r.error));
      }
      box.appendChild(row);
    }
  }

  function submitNotifySettings(ev) {
    ev.preventDefault();
    var enabled = Boolean(byId('notify-enabled') && byId('notify-enabled').checked);
    var cooldownSec = parseInt((byId('notify-cooldown-sec') || {}).value || '300', 10);
    var digestHour = parseInt((byId('notify-digest-hour') || {}).value || '0', 10);
    var diskPct = parseInt((byId('notify-disk-pct') || {}).value || '85', 10);
    var ramPct = parseInt((byId('notify-ram-pct') || {}).value || '90', 10);

    if (isNaN(cooldownSec) || cooldownSec < 0 || cooldownSec > 86400) {
      showToast('Cooldown must be between 0 and 86400 seconds.', true);
      return;
    }
    if (isNaN(diskPct) || diskPct < 50 || diskPct > 99) {
      showToast('Disk threshold must be between 50% and 99%.', true);
      return;
    }
    if (isNaN(ramPct) || ramPct < 50 || ramPct > 99) {
      showToast('RAM threshold must be between 50% and 99%.', true);
      return;
    }

    var clearTg = Boolean(state.notifyDirty.clearTgToken);
    var tgTokenRaw = (byId('notify-tg-token') ? byId('notify-tg-token').value : '').trim();
    var tgAdminRaw = (byId('notify-tg-admin-chat-id') ? byId('notify-tg-admin-chat-id').value : '').trim();
    var tgChatRaw = (byId('notify-tg-chat-id') ? byId('notify-tg-chat-id').value : '').trim();
    var botEnabled = !clearTg && Boolean(byId('notify-bot-enabled') && byId('notify-bot-enabled').checked);
    var autoBackupTg = !clearTg && Boolean(byId('notify-auto-backup-tg') && byId('notify-auto-backup-tg').checked);
    var whUrlRaw = (byId('notify-webhook-url') ? byId('notify-webhook-url').value : '').trim();
    var whSecRaw = (byId('notify-webhook-secret') ? byId('notify-webhook-secret').value : '').trim();

    if (!clearTg && tgAdminRaw && !/^[1-9][0-9]*$/.test(tgAdminRaw)) {
      showToast('Admin Chat ID must be a positive private numeric user ID (negative group/channel IDs are not allowed).', true);
      return;
    }
    if (!clearTg && (botEnabled || autoBackupTg) && !tgAdminRaw) {
      showToast('Admin Chat ID is required to enable Interactive Admin Bot or Telegram Auto-Backups.', true);
      return;
    }
    if (whUrlRaw && !NOTIFY_HTTP_URL_RE.test(whUrlRaw)) {
      showToast('Webhook URL must start with http or https and include a host.', true);
      return;
    }

    var payload = {
      enabled: enabled,
      admin_chat_id: clearTg ? 0 : (tgAdminRaw || 0),
      telegram_chat_id: clearTg ? '' : tgChatRaw,
      bot_enabled: botEnabled,
      auto_backup_telegram: autoBackupTg,
      cooldown_sec: cooldownSec,
      events: {
        daemon_lifecycle: Boolean(byId('notify-ev-daemon') && byId('notify-ev-daemon').checked),
        brute_force_ban: Boolean(byId('notify-ev-ban') && byId('notify-ev-ban').checked),
        quota_alerts: Boolean(byId('notify-ev-quota') && byId('notify-ev-quota').checked),
        user_expired: Boolean(byId('notify-ev-expired') && byId('notify-ev-expired').checked),
        backup_complete: Boolean(byId('notify-ev-backup') && byId('notify-ev-backup').checked),
        device_evicted: Boolean(byId('notify-ev-evicted') && byId('notify-ev-evicted').checked)
      },
      daily_digest_enabled: Boolean(byId('notify-digest-enabled') && byId('notify-digest-enabled').checked),
      daily_digest_hour_utc: isNaN(digestHour) ? 0 : digestHour,
      resource_alert_enabled: Boolean(byId('notify-resource-enabled') && byId('notify-resource-enabled').checked),
      disk_threshold_pct: diskPct,
      ram_threshold_pct: ramPct
    };

    if (tgTokenRaw) {
      payload.telegram_bot_token = tgTokenRaw;
    } else if (state.notifyDirty.clearTgToken) {
      payload.telegram_bot_token = '';
    }

    if (whUrlRaw) {
      payload.webhook_url = whUrlRaw;
    } else if (state.notifyDirty.clearWebhookURL) {
      payload.webhook_url = '';
    }

    if (whSecRaw) {
      payload.webhook_secret = whSecRaw;
    } else if (state.notifyDirty.clearWebhookSecret) {
      payload.webhook_secret = '';
    }

    var saveBtn = byId('notify-save-btn');
    if (saveBtn) saveBtn.disabled = true;

    apiFetch('/api/v1/settings/notifications', {
      method: 'PUT',
      body: payload
    })
      .then(function (data) {
        state.notify = data || {};
        state.notifyDirty = {
          clearTgToken: false,
          clearWebhookURL: false,
          clearWebhookSecret: false
        };
        resetPasswordEyeToggles();
        syncNotifyUI();
        showToast('Alert & notification settings saved', false);
      })
      .catch(function (err) {
        showToast(err.message || 'Failed to save notification settings', true);
      })
      .finally(function () {
        if (saveBtn) saveBtn.disabled = false;
      });
  }

  function triggerSendTestAlert() {
    var btn = byId('notify-test-btn');
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    var origText = btn.textContent;
    btn.textContent = 'Sending…';

    apiFetch('/api/v1/notifications/test', { method: 'POST', body: {} })
      .then(function (data) {
        var results = (data && data.results) ? data.results : [];
        renderNotifyTestResults(results);
        if (data && data.stats) {
          if (state.notify) state.notify.stats = data.stats;
          renderNotifyStats(data.stats);
        }
        if (data && data.ok) {
          showToast('Test alert delivered successfully', false);
        } else {
          showToast('One or more test alert channels failed', true);
        }
      })
      .catch(function (err) {
        showToast(err.message || 'Test alert failed', true);
      })
      .finally(function () {
        btn.textContent = origText;
        var cfg = state.notify || {};
        var hasAnyChannel = (Boolean(cfg.telegram_bot_token_set) && hasTelegramChatTarget(cfg)) || Boolean(cfg.webhook_url_set);
        btn.disabled = !hasAnyChannel;
      });
  }

  function bindNotifyEvents() {
    var form = byId('notify-settings-form');
    if (form) form.addEventListener('submit', submitNotifySettings);

    var testBtn = byId('notify-test-btn');
    if (testBtn) testBtn.addEventListener('click', triggerSendTestAlert);

    var tgTokenEl = byId('notify-tg-token');
    if (tgTokenEl) {
      tgTokenEl.addEventListener('input', function () {
        if (this.value.trim()) state.notifyDirty.clearTgToken = false;
      });
    }
    var tgClearBtn = byId('notify-tg-clear-btn');
    if (tgClearBtn) {
      tgClearBtn.addEventListener('click', function () {
        state.notifyDirty.clearTgToken = true;
        if (tgTokenEl) tgTokenEl.value = '';
        var adminEl = byId('notify-tg-admin-chat-id');
        if (adminEl) adminEl.value = '';
        var chatEl = byId('notify-tg-chat-id');
        if (chatEl) chatEl.value = '';
        var botEnEl = byId('notify-bot-enabled');
        if (botEnEl) botEnEl.checked = false;
        var autoBkTgEl = byId('notify-auto-backup-tg');
        if (autoBkTgEl) autoBkTgEl.checked = false;
        setText('notify-tg-token-hint', 'Telegram credentials will be cleared on save');
      });
    }

    var whUrlEl = byId('notify-webhook-url');
    if (whUrlEl) {
      whUrlEl.addEventListener('input', function () {
        var val = this.value.trim();
        if (val) {
          state.notifyDirty.clearWebhookURL = false;
          updateWebhookKindBadge(detectClientWebhookKind(val));
        } else if (state.notifyDirty.clearWebhookURL) {
          updateWebhookKindBadge('none');
        } else {
          var cfg = state.notify || {};
          updateWebhookKindBadge(cfg.webhook_url_set ? (cfg.webhook_kind || 'generic') : 'none');
        }
      });
    }
    var whClearBtn = byId('notify-webhook-clear-btn');
    if (whClearBtn) {
      whClearBtn.addEventListener('click', function () {
        state.notifyDirty.clearWebhookURL = true;
        if (whUrlEl) whUrlEl.value = '';
        updateWebhookKindBadge('none');
        setText('notify-webhook-url-hint', 'Webhook URL will be cleared on save');
      });
    }

    var whSecEl = byId('notify-webhook-secret');
    if (whSecEl) {
      whSecEl.addEventListener('input', function () {
        if (this.value.trim()) state.notifyDirty.clearWebhookSecret = false;
      });
    }
    var whSecClearBtn = byId('notify-webhook-secret-clear-btn');
    if (whSecClearBtn) {
      whSecClearBtn.addEventListener('click', function () {
        state.notifyDirty.clearWebhookSecret = true;
        if (whSecEl) whSecEl.value = '';
        setText('notify-webhook-secret-hint', 'Webhook secret will be cleared on save');
      });
    }

    var monitorInputs = ['notify-digest-enabled', 'notify-digest-hour', 'notify-resource-enabled', 'notify-disk-pct', 'notify-ram-pct'];
    for (var i = 0; i < monitorInputs.length; i++) {
      var node = byId(monitorInputs[i]);
      if (node) {
        node.addEventListener('change', syncNotifyMonitorBadges);
        node.addEventListener('input', syncNotifyMonitorBadges);
      }
    }
  }

  /* 5D. CLOUDFLARE WARP SUB-TAB (v2.12.0 / v2.13.0) */
  function isIPv4Literal(s) {
    var parts = s.split('.');
    if (parts.length !== 4) return false;
    for (var i = 0; i < 4; i++) {
      var p = parts[i];
      if (!p || p.length > 3) return false;
      for (var j = 0; j < p.length; j++) {
        var ch = p.charCodeAt(j);
        if (ch < 48 || ch > 57) return false;
      }
      var n = parseInt(p, 10);
      if (isNaN(n) || n < 0 || n > 255) return false;
    }
    return true;
  }

  function normalizeWARPDomainRule(raw) {
    var s = String(raw || '').trim();
    if (!s) {
      return { value: '', error: 'Empty domain entry' };
    }
    if (s.indexOf('://') !== -1) {
      return { value: '', error: 'Enter bare domains only (no URL scheme, path, or port): ' + s };
    }
    for (var i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code >= 0x80 || code < 0x20 || code === 0x7f) {
        return { value: '', error: 'Non-ASCII or control characters are not allowed: ' + s };
      }
      var ch = s.charAt(i);
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        return { value: '', error: 'Internal spaces are not allowed (separate entries by comma or newline): ' + s };
      }
      if (ch === '*') {
        return { value: '', error: 'Wildcards are not allowed (enter bare domain apex/subdomain): ' + s };
      }
      if (ch === '/' || ch === '?' || ch === '#' || ch === '\\') {
        return { value: '', error: 'Paths, queries, and fragments are not allowed: ' + s };
      }
      if (ch === '[' || ch === ']' || ch === ':') {
        return { value: '', error: 'Ports and IPv6 literals are not allowed: ' + s };
      }
    }
    if (isIPv4Literal(s)) {
      return { value: '', error: 'IP literals are not allowed: ' + s };
    }
    if (s.charAt(s.length - 1) === '.') {
      s = s.slice(0, -1);
    }
    if (!s || s.charAt(0) === '.' || s.charAt(s.length - 1) === '.') {
      return { value: '', error: 'Invalid leading or trailing dot: ' + raw.trim() };
    }
    if (s.length > 253) {
      return { value: '', error: 'Exceeds 253 characters: ' + raw.trim() };
    }
    if (isIPv4Literal(s)) {
      return { value: '', error: 'IP literals are not allowed: ' + raw.trim() };
    }

    var lower = s.toLowerCase();
    var labels = lower.split('.');
    if (labels.length < 2) {
      return { value: '', error: 'Must include at least two DNS labels (e.g. example.com): ' + raw.trim() };
    }
    for (var l = 0; l < labels.length; l++) {
      var lbl = labels[l];
      if (!lbl || lbl.length > 63) {
        return { value: '', error: 'Invalid empty or overlong label (no ".."): ' + raw.trim() };
      }
      if (lbl.charAt(0) === '-' || lbl.charAt(lbl.length - 1) === '-') {
        return { value: '', error: 'Labels cannot start or end with "-": ' + raw.trim() };
      }
      for (var k = 0; k < lbl.length; k++) {
        var c = lbl.charCodeAt(k);
        var okLower = c >= 97 && c <= 122;
        var okDigit = c >= 48 && c <= 57;
        if (!okLower && !okDigit && c !== 45) {
          return { value: '', error: 'Invalid character in domain: ' + raw.trim() };
        }
      }
    }
    var tld = labels[labels.length - 1];
    var allDigits = true;
    for (var t = 0; t < tld.length; t++) {
      var tc = tld.charCodeAt(t);
      if (tc < 48 || tc > 57) {
        allDigits = false;
        break;
      }
    }
    if (allDigits) {
      return { value: '', error: 'Top-level domain cannot be all digits: ' + raw.trim() };
    }
    if (tld === 'localhost' || tld === 'local' || tld === 'internal') {
      return { value: '', error: 'Reserved local/internal domain is not allowed: ' + raw.trim() };
    }
    return { value: lower, error: '' };
  }

  function parseAndValidateWARPDomains(rawText) {
    var text = String(rawText || '');
    var rawParts = text.split(/[\r\n,]+/);
    var out = [];
    var seen = {};
    var firstErr = '';
    var uniqueCount = 0;

    for (var i = 0; i < rawParts.length; i++) {
      var tok = rawParts[i].trim();
      if (!tok) continue;
      var res = normalizeWARPDomainRule(tok);
      if (res.error) {
        if (!firstErr) firstErr = res.error;
        continue;
      }
      if (seen[res.value]) continue;
      seen[res.value] = true;
      uniqueCount++;
      if (out.length < WARP_MAX_DOMAINS) {
        out.push(res.value);
      } else if (!firstErr) {
        firstErr = 'Exceeds maximum of ' + WARP_MAX_DOMAINS + ' unique domains (remove ' + (uniqueCount - WARP_MAX_DOMAINS) + ' entry)';
      }
    }
    if (uniqueCount > WARP_MAX_DOMAINS && !firstErr) {
      firstErr = 'Exceeds maximum of ' + WARP_MAX_DOMAINS + ' unique domains';
    }
    return {
      domains: out,
      count: uniqueCount,
      valid: !firstErr && uniqueCount <= WARP_MAX_DOMAINS,
      error: firstErr
    };
  }

  function syncWARPDomainEditorsUI() {
    var customArea = byId('warp-custom-domains');
    var excludeArea = byId('warp-exclude-domains');
    var customRes = parseAndValidateWARPDomains(customArea ? customArea.value : '');
    var excludeRes = parseAndValidateWARPDomains(excludeArea ? excludeArea.value : '');

    function applyEditorState(areaEl, countId, errId, res) {
      var countEl = byId(countId);
      if (countEl) {
        countEl.textContent = res.count + ' / ' + WARP_MAX_DOMAINS;
        countEl.classList.toggle('is-near-max', res.valid && res.count >= 130);
        countEl.classList.toggle('is-err', !res.valid || res.count > WARP_MAX_DOMAINS);
      }
      if (areaEl) {
        areaEl.classList.toggle('is-invalid', !res.valid);
        areaEl.setAttribute('aria-invalid', res.valid ? 'false' : 'true');
      }
      var errEl = byId(errId);
      if (errEl) {
        if (res.error) {
          errEl.textContent = res.error;
          errEl.classList.remove('is-hidden');
        } else {
          errEl.textContent = '';
          errEl.classList.add('is-hidden');
        }
      }
    }

    applyEditorState(customArea, 'warp-custom-count', 'warp-custom-error', customRes);
    applyEditorState(excludeArea, 'warp-exclude-count', 'warp-exclude-error', excludeRes);

    var saveBtn = byId('warp-save-config-btn');
    if (saveBtn && !saveBtn.getAttribute('data-warp-busy')) {
      saveBtn.disabled = !(customRes.valid && excludeRes.valid);
    }
    return { custom: customRes, exclude: excludeRes };
  }

  function hasWARPFailClosedImpact(st) {
    var s = st || {};
    var inbs = Array.isArray(s.warp_inbounds) ? s.warp_inbounds : [];
    var uCount = Math.max(0, parseInt(s.warp_users_count || 0, 10) || 0);
    return inbs.length > 0 || uCount > 0;
  }

  function formatWARPImpactSummary(st) {
    var s = st || {};
    var inbs = Array.isArray(s.warp_inbounds) ? s.warp_inbounds : [];
    var uCount = Math.max(0, parseInt(s.warp_users_count || 0, 10) || 0);
    var uPrev = Array.isArray(s.warp_users_preview) ? s.warp_users_preview : [];
    var parts = [];
    if (inbs.length > 0) {
      parts.push('WARP inbounds (' + inbs.length + '): ' + inbs.join(', '));
    }
    if (uCount > 0) {
      var uDesc = uCount + ' Force WARP subscriber' + (uCount === 1 ? '' : 's');
      if (uPrev.length > 0) {
        var more = uCount - uPrev.length;
        uDesc += ' (' + uPrev.join(', ') + (more > 0 ? ', +' + more + ' more' : '') + ')';
      }
      parts.push(uDesc);
    }
    return parts.join('; ');
  }

  function updateWARPSubtabPill(st) {
    var pill = byId('settings-warp-pill');
    if (!pill) return;
    var s = st || {};
    var label = 'Off';
    if (s.state === 'error') label = 'Error';
    else if (s.state === 'active') label = s.warp_plus ? 'WARP+' : 'Active';
    pill.textContent = label;
  }

  function renderWARPTraceComparison() {
    var st = state.warp || {};
    var test = st.last_test || null;
    var masked = state.privacyMasked;

    function applyTile(prefix, res) {
      var ipEl = byId(prefix + '-ip');
      var locEl = byId(prefix + '-loc');
      var latEl = byId(prefix + '-latency');
      var modeEl = byId(prefix + '-mode');
      var errEl = byId(prefix + '-err');
      if (!res) {
        if (ipEl) ipEl.textContent = '—';
        if (locEl) locEl.textContent = '—';
        if (latEl) latEl.textContent = '—';
        if (modeEl) {
          modeEl.textContent = prefix === 'warp-direct' ? 'off' : '—';
          modeEl.className = 'pill pill-mono';
        }
        if (errEl) {
          errEl.textContent = '';
          errEl.classList.add('is-hidden');
        }
        return;
      }
      var rawIP = res.ip || '';
      if (ipEl) ipEl.textContent = rawIP ? (masked ? '•••.•••.•••.•••' : rawIP) : '—';
      var locParts = [];
      if (res.country) locParts.push(res.country);
      if (res.colo) locParts.push(res.colo);
      if (locEl) locEl.textContent = locParts.length ? locParts.join(' / ') : '—';
      if (latEl) latEl.textContent = res.latency_ms ? (res.latency_ms + ' ms') : '—';
      if (modeEl) {
        var wm = String(res.warp || 'off').toLowerCase();
        modeEl.textContent = wm;
        modeEl.className = 'pill pill-mono' + (wm === 'plus' ? ' pill-warp' : (wm === 'on' ? ' pill-ok' : ''));
      }
      if (errEl) {
        if (res.error) {
          errEl.textContent = res.error;
          errEl.classList.remove('is-hidden');
        } else {
          errEl.textContent = '';
          errEl.classList.add('is-hidden');
        }
      }
    }

    applyTile('warp-direct', test ? test.direct : null);
    applyTile('warp-egress', test ? test.warp : null);

    var chgPill = byId('warp-ip-changed-pill');
    var testedEl = byId('warp-tested-at');
    if (!test) {
      if (chgPill) {
        chgPill.textContent = 'Not tested yet';
        chgPill.className = 'pill';
      }
      if (testedEl) testedEl.textContent = 'Run Test Egress to probe Direct vs WARP paths.';
      return;
    }
    if (chgPill) {
      if (test.ip_changed) {
        chgPill.textContent = 'Egress IP Changed';
        chgPill.className = 'pill pill-ok';
      } else if (test.warp && test.warp.error) {
        chgPill.textContent = 'WARP Probe Failed';
        chgPill.className = 'pill pill-err';
      } else {
        chgPill.textContent = 'Same Egress IP';
        chgPill.className = 'pill pill-warn';
      }
    }
    if (testedEl) {
      testedEl.textContent = test.tested_at ? ('Last tested ' + formatCompactUTC(test.tested_at)) : 'Probe completed.';
    }
  }

  function renderWARPUI(st, warningMsg) {
    state.warp = st || {};
    var s = state.warp;
    updateWARPSubtabPill(s);

    var statePill = byId('warp-state-pill');
    if (statePill) {
      var stName = String(s.state || 'not_configured');
      if (stName === 'active' && s.warp_plus) {
        statePill.textContent = 'WARP+';
        statePill.className = 'pill pill-warp';
      } else if (stName === 'active') {
        statePill.textContent = 'Active';
        statePill.className = 'pill pill-ok';
      } else if (stName === 'error') {
        statePill.textContent = 'Error';
        statePill.className = 'pill pill-err';
      } else if (stName === 'disabled') {
        statePill.textContent = 'Disabled';
        statePill.className = 'pill pill-warn';
      } else {
        statePill.textContent = 'Not Configured';
        statePill.className = 'pill';
      }
    }

    var errBanner = byId('warp-error-banner');
    if (errBanner) {
      if (s.last_error) {
        errBanner.textContent = s.last_error;
        errBanner.classList.remove('is-hidden');
      } else {
        errBanner.textContent = '';
        errBanner.classList.add('is-hidden');
      }
    }

    var warnBanner = byId('warp-warning-banner');
    if (warnBanner) {
      if (warningMsg) {
        warnBanner.textContent = warningMsg;
        warnBanner.classList.remove('is-hidden');
      } else {
        warnBanner.textContent = '';
        warnBanner.classList.add('is-hidden');
      }
    }

    var enEl = byId('warp-enabled-toggle');
    if (enEl) {
      enEl.checked = Boolean(s.enabled);
      enEl.disabled = !s.configured;
    }
    var rtEl = byId('warp-routing-select');
    if (rtEl) rtEl.value = s.routing_mode || 'inbounds';
    var epEl = byId('warp-endpoint-input');
    if (epEl) epEl.value = s.endpoint || '';

    var customArea = byId('warp-custom-domains');
    if (customArea) {
      customArea.value = Array.isArray(s.custom_domains) ? s.custom_domains.join('\n') : '';
    }
    var excludeArea = byId('warp-exclude-domains');
    if (excludeArea) {
      excludeArea.value = Array.isArray(s.exclude_domains) ? s.exclude_domains.join('\n') : '';
    }
    syncWARPDomainEditorsUI();

    var acctText = '—';
    if (s.configured) {
      if (s.source === 'manual') acctText = 'Manual WireGuard';
      else acctText = (s.warp_plus ? 'WARP+ (' : 'Free (') + (s.account_type || 'managed') + ')';
    }
    setText('warp-meta-account', acctText);
    setText('warp-meta-device', s.device_id_masked || '—');
    setText('warp-meta-license', s.license_key_set ? (s.license_key_masked || 'Configured') : 'None');
    setText('warp-meta-ipv4', s.ipv4 || '—');
    var epDisplay = s.endpoint || '—';
    if (s.resolved_endpoint && s.resolved_endpoint !== s.endpoint) {
      epDisplay += ' (' + s.resolved_endpoint + ')';
    }
    setText('warp-meta-endpoint', epDisplay);
    var resArr = Array.isArray(s.reserved) ? s.reserved : [0, 0, 0];
    var resText = '[' + resArr.join(', ') + ']';
    if (s.client_id) resText += ' · ' + s.client_id;
    setText('warp-meta-reserved', s.configured ? resText : '—');
    setText('warp-meta-pubkey', s.public_key || '—');
    var wInb = Array.isArray(s.warp_inbounds) ? s.warp_inbounds : [];
    setText('warp-meta-inbounds', wInb.length ? wInb.join(', ') : 'None');

    var wUsersCount = Math.max(0, parseInt(s.warp_users_count || 0, 10) || 0);
    var wUsersPrev = Array.isArray(s.warp_users_preview) ? s.warp_users_preview : [];
    var wUsersText = '0 (None)';
    if (wUsersCount > 0) {
      wUsersText = String(wUsersCount);
      if (wUsersPrev.length > 0) {
        var extraUsers = wUsersCount - wUsersPrev.length;
        wUsersText += ' (' + wUsersPrev.join(', ') + (extraUsers > 0 ? ', +' + extraUsers + ' more' : '') + ')';
      }
    }
    var wUsersEl = byId('warp-meta-users');
    if (wUsersEl) {
      wUsersEl.textContent = wUsersText;
      wUsersEl.setAttribute('title', wUsersText);
      wUsersEl.classList.toggle('is-warn', wUsersCount > 0 && !s.enabled);
    }

    var rotBtn = byId('warp-rotate-btn');
    if (rotBtn) rotBtn.disabled = !s.configured;
    var delBtn = byId('warp-delete-btn');
    if (delBtn) delBtn.disabled = !s.configured;
    var licBtn = byId('warp-license-btn');
    if (licBtn) licBtn.disabled = !(s.configured && s.source === 'managed');

    renderWARPTraceComparison();
  }

  function loadWARPStatus() {
    return apiFetch('/api/v1/warp/status')
      .then(function (data) {
        renderWARPUI(data || {}, '');
      })
      .catch(function (err) {
        if (state.settingsTab === 'warp') {
          showToast(err.message || 'Failed to load WARP status', true);
        }
      });
  }

  function setWARPActionBusy(btn, busy, busyLabel) {
    if (!btn) return;
    if (busy) {
      btn.setAttribute('data-orig-label', btn.textContent);
      btn.setAttribute('data-warp-busy', '1');
      btn.textContent = busyLabel;
      btn.disabled = true;
    } else {
      var orig = btn.getAttribute('data-orig-label');
      if (orig) btn.textContent = orig;
      btn.removeAttribute('data-warp-busy');
      btn.disabled = false;
    }
  }

  function sendWARPConfigPatch(payload) {
    var btn = byId('warp-save-config-btn');
    setWARPActionBusy(btn, true, 'Saving…');
    apiFetch('/api/v1/warp/config', { method: 'PATCH', body: payload })
      .then(function (data) {
        renderWARPUI(data, '');
        showToast('Cloudflare WARP config saved', false);
      })
      .catch(function (err) {
        showToast(err.message || 'Failed to update WARP config', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
        syncWARPDomainEditorsUI();
      });
  }

  function submitWARPConfig(ev) {
    ev.preventDefault();
    var validation = syncWARPDomainEditorsUI();
    if (!validation.custom.valid) {
      showToast('Custom domains error: ' + validation.custom.error, true);
      var customEl = byId('warp-custom-domains');
      if (customEl) customEl.focus();
      return;
    }
    if (!validation.exclude.valid) {
      showToast('Exclude domains error: ' + validation.exclude.error, true);
      var excludeEl = byId('warp-exclude-domains');
      if (excludeEl) excludeEl.focus();
      return;
    }

    var payload = {
      routing_mode: (byId('warp-routing-select') || {}).value || 'inbounds',
      custom_domains: validation.custom.domains,
      exclude_domains: validation.exclude.domains
    };
    var epVal = ((byId('warp-endpoint-input') || {}).value || '').trim();
    if (epVal) payload.endpoint = epVal;
    var st = state.warp || {};
    if (st.configured) {
      payload.enabled = Boolean((byId('warp-enabled-toggle') || {}).checked);
    }

    if (Boolean(st.enabled) && payload.enabled === false && hasWARPFailClosedImpact(st)) {
      askConfirm(
        'Disable Cloudflare WARP Egress',
        'Disabling WARP will immediately fail-closed traffic for ' + formatWARPImpactSummary(st) + '. Their connections will be blocked (zero VPS IP leak) until WARP is re-enabled or their egress mode is updated. Continue?',
        function () {
          closeModals(true);
          sendWARPConfigPatch(payload);
        }
      );
      return;
    }

    sendWARPConfigPatch(payload);
  }

  function triggerWARPRegister() {
    var btn = byId('warp-register-btn');
    setWARPActionBusy(btn, true, 'Registering…');
    apiFetch('/api/v1/warp/register', { method: 'POST', body: { enable: true } })
      .then(function (data) {
        renderWARPUI(data, '');
        showToast('Cloudflare WARP device registered and active', false);
      })
      .catch(function (err) {
        showToast(err.message || 'WARP registration failed', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
      });
  }

  function triggerWARPRotate() {
    var btn = byId('warp-rotate-btn');
    setWARPActionBusy(btn, true, 'Rotating…');
    apiFetch('/api/v1/warp/rotate', { method: 'POST', body: {} })
      .then(function (data) {
        var warn = (data && data.warning) ? data.warning : '';
        renderWARPUI(data, warn);
        showToast(warn ? ('WARP rotated with warning: ' + warn) : 'Cloudflare WARP keys and IP rotated', Boolean(warn));
      })
      .catch(function (err) {
        showToast(err.message || 'WARP rotation failed', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
      });
  }

  function submitWARPLicense(ev) {
    ev.preventDefault();
    var inp = byId('warp-license-input');
    var key = ((inp || {}).value || '').trim();
    if (!key) {
      showToast('Enter a WARP+ license key first', true);
      return;
    }
    var btn = byId('warp-license-btn');
    setWARPActionBusy(btn, true, 'Applying…');
    apiFetch('/api/v1/warp/license', { method: 'POST', body: { license_key: key } })
      .then(function (data) {
        if (inp) inp.value = '';
        renderWARPUI(data, '');
        showToast('WARP+ license applied', false);
      })
      .catch(function (err) {
        showToast(err.message || 'Failed to apply WARP+ license', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
      });
  }

  function triggerWARPDelete() {
    var st = state.warp || {};
    var confirmMsg = 'Tear down the active userspace WireGuard tunnel (0 MiB) and remove stored WARP credentials?';
    if (hasWARPFailClosedImpact(st)) {
      confirmMsg += ' Fail-closed warning: ' + formatWARPImpactSummary(st) + ' will lose connectivity (zero VPS IP leak) until WARP is reconfigured.';
    }
    askConfirm(
      'Delete Cloudflare WARP Account',
      confirmMsg,
      function () {
        closeModals(true);
        var btn = byId('warp-delete-btn');
        setWARPActionBusy(btn, true, 'Deleting…');
        apiFetch('/api/v1/warp/account', { method: 'DELETE' })
          .then(function (data) {
            var affInbs = (data && Array.isArray(data.warp_inbounds_affected)) ? data.warp_inbounds_affected : [];
            var affUsers = Math.max(0, parseInt((data && data.warp_users_affected) || 0, 10) || 0);
            var warnParts = [];
            if (affInbs.length) warnParts.push('WARP inbounds: ' + affInbs.join(', '));
            if (affUsers > 0) warnParts.push(affUsers + ' Force WARP subscriber' + (affUsers === 1 ? '' : 's'));
            var warn = warnParts.length ? ('Now fail-closed — ' + warnParts.join(' · ')) : '';
            renderWARPUI((data && data.status) ? data.status : {}, warn);
            showToast('Cloudflare WARP account deleted', false);
          })
          .catch(function (err) {
            showToast(err.message || 'Failed to delete WARP account', true);
          })
          .finally(function () {
            setWARPActionBusy(btn, false);
          });
      }
    );
  }

  function triggerWARPTest() {
    var btn = byId('warp-test-btn');
    setWARPActionBusy(btn, true, 'Probing…');
    apiFetch('/api/v1/warp/test', { method: 'POST', body: {} })
      .then(function (data) {
        if (!state.warp) state.warp = {};
        state.warp.last_test = data;
        renderWARPTraceComparison();
        if (data && data.ip_changed) {
          showToast('Egress probe passed: WARP IP differs from VPS IP', false);
        } else if (data && data.warp && data.warp.error) {
          showToast('WARP probe error: ' + data.warp.error, true);
        } else {
          showToast('Egress probe completed', false);
        }
      })
      .catch(function (err) {
        showToast(err.message || 'Egress probe failed', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
      });
  }

  function submitWARPManual(ev) {
    ev.preventDefault();
    var privKey = ((byId('warp-manual-privkey') || {}).value || '').trim();
    if (!privKey) {
      showToast('WireGuard private key is required', true);
      return;
    }
    var payload = {
      private_key: privKey,
      ipv4: ((byId('warp-manual-ipv4') || {}).value || '').trim(),
      reserved_raw: ((byId('warp-manual-reserved') || {}).value || '').trim(),
      endpoint: ((byId('warp-manual-endpoint') || {}).value || '').trim(),
      peer_public_key: ((byId('warp-manual-peerkey') || {}).value || '').trim(),
      enable: Boolean((byId('warp-manual-enable') || {}).checked)
    };
    var btn = byId('warp-manual-submit-btn');
    setWARPActionBusy(btn, true, 'Importing…');
    apiFetch('/api/v1/warp/manual', { method: 'POST', body: payload })
      .then(function (data) {
        var pkEl = byId('warp-manual-privkey');
        if (pkEl) pkEl.value = '';
        renderWARPUI(data, '');
        showToast('Manual WireGuard credentials imported', false);
      })
      .catch(function (err) {
        showToast(err.message || 'Manual credential import failed', true);
      })
      .finally(function () {
        setWARPActionBusy(btn, false);
      });
  }

  function bindWARPEvents() {
    var cfgForm = byId('warp-config-form');
    if (cfgForm) cfgForm.addEventListener('submit', submitWARPConfig);
    var regBtn = byId('warp-register-btn');
    if (regBtn) regBtn.addEventListener('click', triggerWARPRegister);
    var rotBtn = byId('warp-rotate-btn');
    if (rotBtn) rotBtn.addEventListener('click', triggerWARPRotate);
    var delBtn = byId('warp-delete-btn');
    if (delBtn) delBtn.addEventListener('click', triggerWARPDelete);
    var testBtn = byId('warp-test-btn');
    if (testBtn) testBtn.addEventListener('click', triggerWARPTest);
    var licForm = byId('warp-license-form');
    if (licForm) licForm.addEventListener('submit', submitWARPLicense);
    var manForm = byId('warp-manual-form');
    if (manForm) manForm.addEventListener('submit', submitWARPManual);

    var customArea = byId('warp-custom-domains');
    if (customArea) customArea.addEventListener('input', syncWARPDomainEditorsUI);
    var excludeArea = byId('warp-exclude-domains');
    if (excludeArea) excludeArea.addEventListener('input', syncWARPDomainEditorsUI);

    var manToggle = byId('warp-manual-toggle-btn');
    var manBody = byId('warp-manual-body');
    if (manToggle && manBody) {
      manToggle.addEventListener('click', function () {
        var hidden = manBody.classList.toggle('is-hidden');
        manToggle.setAttribute('aria-expanded', hidden ? 'false' : 'true');
        manToggle.textContent = hidden ? 'Show Manual Form' : 'Hide Manual Form';
      });
    }
  }

  bindEvents();
  loadOverview();
  loadLiveSessions();
  restartPoller();
})();
