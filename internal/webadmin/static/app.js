(function () {
  'use strict';

  var RING_CIRC = 289.03;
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
    users: [],
    usersTotal: 0,
    usersOffset: 0,
    userFilter: { q: '', group: '', status: '', protocol: '' },
    sessions: [],
    sessFilter: { q: '', proto: '' },
    logTab: 'daemon',
    daemonLogs: [],
    daemonFilter: { level: '', q: '' },
    auditLogs: [],
    auditFilter: { username: '', q: '' },
    editPendingFirstUse: false,
    confirmFn: null
  };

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

  /* 1. OVERVIEW VIEW */
  function updateRing(arcId, pctId, rawPct, avail) {
    var arc = byId(arcId);
    if (!avail) {
      setText(pctId, 'N/A');
      if (arc) arc.setAttribute('stroke-dashoffset', String(RING_CIRC));
      return;
    }
    var pct = Math.max(0, Math.min(100, Number(rawPct || 0)));
    setText(pctId, pct.toFixed(0) + '%');
    if (arc) {
      var offset = RING_CIRC * (1 - pct / 100);
      arc.setAttribute('stroke-dashoffset', offset.toFixed(2));
      arc.classList.toggle('tone-warn', pct >= 75 && pct < 90);
      arc.classList.toggle('tone-danger', pct >= 90);
    }
  }

  function renderListenersBadges(list) {
    var wrap = byId('ov-listeners-list');
    clearNode(wrap);
    if (!wrap) return;
    if (!list || !list.length) {
      wrap.appendChild(el('span', 'pill', 'No listeners reported'));
      return;
    }
    for (var i = 0; i < list.length; i++) {
      var ln = list[i];
      var mode = String(ln.mode || 'ws').toUpperCase();
      var txt = (ln.label ? ln.label + ' · ' : '') + mode + ' ' + (ln.addr || '');
      if (ln.protocols && ln.protocols.length) {
        txt += ' [' + ln.protocols.join(',') + ']';
      }
      var cls = 'pill pill-mono ' + (ln.enabled ? 'pill-ok' : '');
      wrap.appendChild(el('span', cls, txt + (ln.enabled ? '' : ' (off)')));
    }
  }

  function renderVLESSBadges(v, ver) {
    var wrap = byId('ov-vless-badges');
    clearNode(wrap);
    if (!wrap) return;
    wrap.appendChild(el('span', 'pill pill-mono pill-accent', 'Daemon ' + (ver || 'dev')));
    if (!v || !v.enabled) {
      wrap.appendChild(el('span', 'pill', 'VLESS disabled'));
      return;
    }
    wrap.appendChild(el('span', 'pill pill-ok', 'VLESS enabled'));
    wrap.appendChild(el('span', 'pill pill-mono', 'ws_path=' + (v.ws_path || '/vless')));
    if (v.allow_ws_tls) wrap.appendChild(el('span', 'pill pill-ok', 'WS+TLS'));
    if (v.allow_tcp_tls) wrap.appendChild(el('span', 'pill pill-ok', 'TCP+TLS'));
    if (v.allow_ws_plain) wrap.appendChild(el('span', 'pill pill-warn', 'WS-Plain'));
    if (v.udp_enabled) wrap.appendChild(el('span', 'pill pill-accent', 'UDP Mux'));
    if (v.max_streams_per_user) wrap.appendChild(el('span', 'pill pill-mono', 'max_streams=' + v.max_streams_per_user));
  }

  function loadOverview() {
    var dot = byId('poll-dot');
    apiFetch('/api/v1/system')
      .then(function (sys) {
        if (dot) dot.classList.remove('is-err');
        var h = sys.host || {};
        var db = sys.db || {};
        setText('sidebar-version', sys.version ? ('v' + String(sys.version).replace(/^v/, '')) : 'Operator Console');
        setText('overview-uptime-pill', 'Uptime ' + formatDuration(sys.uptime_sec));
        var hostMeta = (h.hostname || 'host') + ' · ' + (h.os || 'linux') + '/' + (h.arch || 'amd64');
        if (h.uptime) hostMeta += ' · Host up ' + h.uptime;
        setText('overview-host-meta', hostMeta);

        updateRing('gauge-cpu-arc', 'gauge-cpu-pct', h.cpu_percent, h.cpu_available !== false);
        setText('gauge-cpu-sub', (h.cpus || 1) + ((h.cpus || 1) === 1 ? ' vCPU core' : ' vCPU cores'));

        updateRing('gauge-ram-arc', 'gauge-ram-pct', h.ram_used_pct, Boolean(h.ram_available));
        setText('gauge-ram-sub', h.ram_available ? (Math.round(h.ram_used_mib) + ' / ' + Math.round(h.ram_total_mib) + ' MiB') : 'Unavailable');

        updateRing('gauge-disk-arc', 'gauge-disk-pct', h.disk_used_pct, Boolean(h.disk_available));
        setText('gauge-disk-sub', h.disk_available ? (Number(h.disk_used_gib || 0).toFixed(1) + ' / ' + Number(h.disk_total_gib || 0).toFixed(1) + ' GiB') : 'Unavailable');

        setText('ov-tun-up', formatBPS(sys.live_up_bps));
        setText('ov-tun-dn', formatBPS(sys.live_down_bps));
        setText('ov-total-persisted', 'Persisted total: ' + formatBytes(db.total_used_bytes));

        setText('ov-nic-tx', h.net_available ? formatBPS(h.net_tx_bps) : 'N/A');
        setText('ov-nic-rx', h.net_available ? formatBPS(h.net_rx_bps) : 'N/A');
        setText('ov-nic-totals', h.net_available ? ('TX ' + formatBytes(h.net_tx_bytes) + ' · RX ' + formatBytes(h.net_rx_bytes)) : 'Host NIC counters unavailable');

        setText('ov-active-devices', sys.active_devices || 0);
        setText('ov-active-tcp', sys.active_tcp_conns || 0);
        setText('ov-active-udp', sys.active_udp_streams || 0);
        setText('ov-go-runtime', 'Go heap ' + Number(h.go_heap_alloc_mib || 0).toFixed(1) + ' MiB · ' + (h.go_goroutines || 0) + ' goroutines');

        setText('hc-total', db.total_users || 0);
        setText('hc-active', db.active_users || 0);
        setText('hc-depleting', db.depleting_users || 0);
        setText('hc-exhausted', db.exhausted_users || 0);
        setText('hc-expired', db.expired_users || 0);
        setText('hc-locked', db.locked_users || 0);
        setText('nav-users-count', db.total_users || 0);
        setText('nav-sessions-count', sys.active_sessions || 0);

        renderListenersBadges(sys.listeners || []);
        renderVLESSBadges(sys.vless, sys.version);
      })
      .catch(function () {
        if (dot) dot.classList.add('is-err');
      });
  }

  /* 2. USERS VIEW */
  function loadGroups() {
    apiFetch('/api/v1/groups')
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

  function buildQuotaCell(u) {
    var box = el('div', 'quota-cell');
    var used = Number(u.live_used_bytes || u.used_bytes || 0);
    var quota = Number(u.quota_bytes || 0);
    var labelText = quota > 0 ? (formatBytes(used) + ' / ' + formatBytes(quota)) : (formatBytes(used) + ' / ∞');
    box.appendChild(el('div', 'mono-num', labelText));

    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'quota-svg');
    svg.setAttribute('viewBox', '0 0 100 6');
    svg.setAttribute('preserveAspectRatio', 'none');

    var track = document.createElementNS(SVG_NS, 'rect');
    track.setAttribute('class', 'quota-track');
    track.setAttribute('x', '0');
    track.setAttribute('y', '0');
    track.setAttribute('width', '100');
    track.setAttribute('height', '6');
    track.setAttribute('rx', '3');
    svg.appendChild(track);

    var pct = quota > 0 ? Math.min(100, Math.max(0, (used / quota) * 100)) : 100;
    var fill = document.createElementNS(SVG_NS, 'rect');
    var tone = quota <= 0 ? 'tone-ok' : (pct >= 95 ? 'tone-danger' : (pct >= 80 ? 'tone-warn' : ''));
    fill.setAttribute('class', 'quota-fill' + (tone ? ' ' + tone : ''));
    fill.setAttribute('x', '0');
    fill.setAttribute('y', '0');
    fill.setAttribute('width', pct.toFixed(1));
    fill.setAttribute('height', '6');
    fill.setAttribute('rx', '3');
    svg.appendChild(fill);

    box.appendChild(svg);
    return box;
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
    if (diffDays <= 0) return el('span', 'pill pill-danger pill-mono', 'Expired');
    var cls = diffDays <= 3 ? 'pill pill-warn pill-mono' : 'pill pill-mono';
    return el('span', cls, diffDays + 'd left');
  }

  function makeActionBtn(label, action, username, extraCls) {
    var b = el('button', 'btn btn-sm ' + (extraCls || 'btn-subtle'), label);
    b.type = 'button';
    b.setAttribute('data-user-act', action);
    b.setAttribute('data-username', username);
    return b;
  }

  function renderUsersTable() {
    var wrap = byId('users-table-wrap');
    clearNode(wrap);
    if (!wrap) return;

    setText('users-total-label', state.usersTotal);
    setText('nav-users-count', state.usersTotal);

    var start = state.usersTotal === 0 ? 0 : (state.usersOffset + 1);
    var end = Math.min(state.usersOffset + state.users.length, state.usersTotal);
    setText('users-page-info', 'Showing ' + start + '–' + end + ' of ' + state.usersTotal);

    var prevBtn = byId('users-prev-btn');
    var nextBtn = byId('users-next-btn');
    if (prevBtn) prevBtn.disabled = state.usersOffset <= 0;
    if (nextBtn) nextBtn.disabled = (state.usersOffset + PAGE_LIMIT) >= state.usersTotal;

    if (!state.users.length) {
      wrap.appendChild(el('div', 'empty-box', 'No subscribers match the current filter.'));
      return;
    }

    var tbl = el('table', 'data-table');
    var thead = el('thead');
    var hr = el('tr');
    var cols = ['Subscriber', 'Status', 'Protocols', 'Quota Usage', 'Devices & Speed', 'Expiry', 'Actions'];
    for (var c = 0; c < cols.length; c++) hr.appendChild(el('th', '', cols[c]));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    for (var i = 0; i < state.users.length; i++) {
      var u = state.users[i];
      var tr = el('tr');

      var tdUser = el('td');
      var titleRow = el('div', 'user-cell-title');
      if (u.online) titleRow.appendChild(el('span', 'online-dot'));
      titleRow.appendChild(el('span', 'mono-num', u.username));
      if (u.group_name) titleRow.appendChild(el('span', 'pill pill-accent', u.group_name));
      tdUser.appendChild(titleRow);
      if (u.note) tdUser.appendChild(el('div', 'user-cell-note', u.note));
      tr.appendChild(tdUser);

      var tdStatus = el('td');
      tdStatus.appendChild(el('span', 'pill ' + statusToneClass(u.status), u.status || 'active'));
      tr.appendChild(tdStatus);

      var tdProtos = el('td');
      var pWrap = el('div', 'badge-wrap');
      var protos = u.protocols || ['ssh'];
      for (var p = 0; p < protos.length; p++) {
        pWrap.appendChild(el('span', 'pill pill-mono', String(protos[p]).toUpperCase().replace('_', '-')));
      }
      tdProtos.appendChild(pWrap);
      tr.appendChild(tdProtos);

      var tdQuota = el('td');
      tdQuota.appendChild(buildQuotaCell(u));
      tr.appendChild(tdQuota);

      var tdLive = el('td');
      var devCls = 'pill pill-mono ' + (u.online ? 'pill-ok' : '');
      tdLive.appendChild(el('span', devCls, (u.active_devices || 0) + '/' + (u.max_devices || 1) + ' dev'));
      if (u.online || u.live_up_bps > 0 || u.live_down_bps > 0) {
        tdLive.appendChild(el('div', 'field-hint mono-num', '↑' + formatBPS(u.live_up_bps) + ' ↓' + formatBPS(u.live_down_bps)));
      }
      tr.appendChild(tdLive);

      var tdExp = el('td');
      tdExp.appendChild(buildExpiryBadge(u));
      tr.appendChild(tdExp);

      var tdAct = el('td');
      var acts = el('div', 'row-actions');
      acts.appendChild(makeActionBtn('QR', 'qr', u.username, 'btn-primary'));
      acts.appendChild(makeActionBtn('Edit', 'edit', u.username));
      acts.appendChild(makeActionBtn(u.locked ? 'Unlock' : 'Lock', 'toggle-lock', u.username));
      acts.appendChild(makeActionBtn('Reset', 'reset-quota', u.username));
      acts.appendChild(makeActionBtn('Kick', 'kick', u.username));
      acts.appendChild(makeActionBtn('New Token', 'rotate-token', u.username));
      acts.appendChild(makeActionBtn('New UUID', 'rotate-uuid', u.username));
      acts.appendChild(makeActionBtn('Delete', 'delete', u.username, 'btn-danger'));
      tdAct.appendChild(acts);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
  }

  function loadUsers() {
    var params = [
      'limit=' + PAGE_LIMIT,
      'offset=' + state.usersOffset
    ];
    if (state.userFilter.q) params.push('q=' + encodeURIComponent(state.userFilter.q));
    if (state.userFilter.group) params.push('group=' + encodeURIComponent(state.userFilter.group));
    if (state.userFilter.status) params.push('status=' + encodeURIComponent(state.userFilter.status));
    if (state.userFilter.protocol) params.push('protocol=' + encodeURIComponent(state.userFilter.protocol));

    apiFetch('/api/v1/users?' + params.join('&'))
      .then(function (data) {
        state.users = (data && data.users) ? data.users : [];
        state.usersTotal = (data && typeof data.total === 'number') ? data.total : state.users.length;
        renderUsersTable();
      })
      .catch(function (err) {
        showToast('Failed to load users: ' + err.message, true);
      });
  }

  function syncStatusChipUI() {
    var chips = document.querySelectorAll('[data-user-status]');
    for (var i = 0; i < chips.length; i++) {
      chips[i].classList.toggle('is-active', chips[i].getAttribute('data-user-status') === state.userFilter.status);
    }
  }

  /* Modals Management */
  function closeModals() {
    var bd = byId('modal-backdrop');
    if (bd) bd.classList.add('is-hidden');
    var boxes = ['modal-create-user', 'modal-edit-user', 'modal-user-qr', 'modal-confirm'];
    for (var i = 0; i < boxes.length; i++) {
      var b = byId(boxes[i]);
      if (b) b.classList.add('is-hidden');
    }
    state.confirmFn = null;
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

  /* Edit User Modal & Row Actions */
  function findUserInState(username) {
    for (var i = 0; i < state.users.length; i++) {
      if (state.users[i].username === username) return state.users[i];
    }
    return null;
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

  function handleUserRowAction(action, username) {
    var u = findUserInState(username);
    var enc = encodeURIComponent(username);
    if (action === 'qr') {
      openUserQRModal(username, '');
    } else if (action === 'edit') {
      openEditUserModal(u);
    } else if (action === 'toggle-lock' && u) {
      apiFetch('/api/v1/users/' + enc, { method: 'PATCH', body: { locked: !u.locked } })
        .then(function () {
          showToast((u.locked ? 'Unlocked ' : 'Locked ') + username, false);
          loadUsers();
        })
        .catch(function (err) { showToast(err.message, true); });
    } else if (action === 'kick') {
      apiFetch('/api/v1/users/' + enc + '/kick', { method: 'POST' })
        .then(function (r) {
          showToast('Kicked ' + (r.kicked || 0) + ' active session(s) for ' + username, false);
          loadUsers();
        })
        .catch(function (err) { showToast(err.message, true); });
    } else if (action === 'reset-quota') {
      askConfirm('Reset Traffic Usage', 'Reset persisted and live traffic counters for "' + username + '" to 0 B?', function () {
        apiFetch('/api/v1/users/' + enc + '/reset-quota', { method: 'POST' })
          .then(function () {
            showToast('Reset usage for ' + username, false);
            closeModals();
            loadUsers();
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'rotate-token') {
      askConfirm('Rotate Subscription Token', 'Issue a new /sub/ URL for "' + username + '"? Existing subscription links will stop working.', function () {
        apiFetch('/api/v1/users/' + enc + '/rotate-token', { method: 'POST' })
          .then(function () {
            showToast('Rotated /sub/ token for ' + username, false);
            loadUsers();
            openUserQRModal(username, '');
          })
          .catch(function (err) { showToast(err.message, true); });
      });
    } else if (action === 'rotate-uuid') {
      askConfirm('Rotate VLESS UUID', 'Generate a new VLESS UUID and disconnect active VLESS streams for "' + username + '"?', function () {
        apiFetch('/api/v1/users/' + enc + '/rotate-uuid', { method: 'POST' })
          .then(function () {
            showToast('Rotated VLESS UUID for ' + username, false);
            loadUsers();
            openUserQRModal(username, '');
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
      tdP.appendChild(el('span', 'pill pill-mono pill-accent', String(row.proto || 'ssh').toUpperCase().replace('_', '-')));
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

    byId('theme-toggle-desktop').addEventListener('click', toggleTheme);
    byId('theme-toggle-mobile').addEventListener('click', toggleTheme);
    byId('logout-btn').addEventListener('click', doLogout);
    byId('logout-btn-mobile').addEventListener('click', doLogout);

    document.addEventListener('visibilitychange', restartPoller);

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') closeModals();
    });

    document.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) return;

      var navBtn = t.closest('[data-nav]');
      if (navBtn) {
        switchView(navBtn.getAttribute('data-nav'));
        return;
      }

      var jumpTile = t.closest('[data-jump-status]');
      if (jumpTile) {
        state.userFilter.status = jumpTile.getAttribute('data-jump-status') || '';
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
        state.userFilter.status = stChip.getAttribute('data-user-status') || '';
        state.usersOffset = 0;
        syncStatusChipUI();
        loadUsers();
        return;
      }

      var prChip = t.closest('[data-user-proto]');
      if (prChip) {
        state.userFilter.protocol = prChip.getAttribute('data-user-proto') || '';
        state.usersOffset = 0;
        var pChips = document.querySelectorAll('[data-user-proto]');
        for (var p = 0; p < pChips.length; p++) pChips[p].classList.toggle('is-active', pChips[p] === prChip);
        loadUsers();
        return;
      }

      var userAct = t.closest('[data-user-act]');
      if (userAct) {
        handleUserRowAction(userAct.getAttribute('data-user-act'), userAct.getAttribute('data-username'));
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

    byId('overview-refresh-btn').addEventListener('click', loadOverview);
    byId('users-refresh-btn').addEventListener('click', function () { loadGroups(); loadUsers(); });
    byId('open-create-user-btn').addEventListener('click', openCreateUserModal);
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
        loadUsers();
      }, 250);
    });

    byId('users-group-select').addEventListener('change', function () {
      state.userFilter.group = this.value;
      state.usersOffset = 0;
      loadUsers();
    });

    byId('users-prev-btn').addEventListener('click', function () {
      if (state.usersOffset >= PAGE_LIMIT) {
        state.usersOffset -= PAGE_LIMIT;
        loadUsers();
      }
    });
    byId('users-next-btn').addEventListener('click', function () {
      if (state.usersOffset + PAGE_LIMIT < state.usersTotal) {
        state.usersOffset += PAGE_LIMIT;
        loadUsers();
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
      var btn = this;
      btn.disabled = true;
      apiFetch('/api/v1/backup', { method: 'POST', body: {} })
        .then(function (res) {
          showToast('SQLite backup created: ' + (res.file || 'ok'), false);
          if (state.logTab === 'audit') loadAuditLogs();
        })
        .catch(function (err) { showToast('Backup failed: ' + err.message, true); })
        .finally(function () { btn.disabled = false; });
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
