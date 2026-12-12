// Komunikasi dengan server: ambil feed, simpan perubahan, dan tindakan respons.
'use strict';

function runResponseAction(alertId, action, target) {
  if (typeof window.fetch !== 'function' || state.actionPending) return;
  state.actionPending = true;
  updateTriageDynamic();
  window
    .fetch('/api/response-actions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ alertId: alertId, action: action, target: target })
    })
    .then(function (res) {
      return res.json().catch(function () { return {}; });
    })
    .then(function (data) {
      var ok = data && data.ok;
      if (ok) {
        state.alerts.forEach(function (a) {
          if (a.id === alertId) a.hostIsolated = true;
        });
      }
      var okMsg =
        action === 'block_ip'
          ? 'IP ' + target + ' diblokir di aplikasi ZenPrimax.'
          : action === 'lock_account'
            ? 'Akun ' + target + ' dikunci di aplikasi ZenPrimax.'
            : 'Refund untuk ' + target + ' ditahan di aplikasi ZenPrimax.';
      announce(
        ok
          ? okMsg
          : 'Tindakan untuk ' + target + ' dicatat di audit log, tetapi belum terkirim ke aplikasi ZenPrimax (' +
            ((data && data.result && data.result.message) || 'webhook tidak tersedia') + ').'
      );
    })
    .catch(function () {
      announce('Gagal menghubungi server SIEM untuk menjalankan tindakan.');
    })
    .then(function () {
      state.actionPending = false;
  state.pendingConfirmAction = null;
      updateTriageDynamic();
    });
}

function persistIncident(inc) {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:' || !inc) return;
  window
    .fetch('/api/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(inc)
    })
    .catch(function () {});
}

function persistAlertPatch(alertId, patch) {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:' || !alertId) return;
  window
    .fetch('/api/alerts/' + encodeURIComponent(alertId), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(patch)
    })
    .catch(function () {});
}

function loadCurrentUser() {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:') {
    return;
  }
  window
    .fetch('/api/me', { credentials: 'same-origin' })
    .then(function (res) {
      return res.ok ? res.json() : null;
    })
    .then(function (me) {
      if (!me || typeof me !== 'object') return;
      var username = String(me.username || '').trim();
      var role = String(me.role || '').trim();
      var el = document.getElementById('topbar-user-email');
      var roleEl = document.getElementById('topbar-user-role');
      var avatarEl = document.getElementById('topbar-avatar');
      if (!el) return;
      var isPerson = username && username !== 'anonymous-dev' && username !== 'api-token';
      state.currentUser = isPerson ? username : '';
      state.currentRole = role;
      el.textContent = isPerson ? username : username === 'api-token' ? 'Akses token API' : 'Mode tanpa login';
      el.title = el.textContent;
      if (roleEl) roleEl.textContent = role || 'Konsol WARDEN';
      if (avatarEl) avatarEl.textContent = (isPerson ? username : 'W').charAt(0).toUpperCase();
    })
    .catch(function () {
      // Abaikan kalau server tidak bisa dihubungi.
    });
}

function loadRuntimeConfig() {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:') {
    return;
  }
  window
    .fetch('/api/runtime-config', { credentials: 'same-origin' })
    .then(function (res) {
      return res.ok ? res.json() : null;
    })
    .then(function (cfg) {
      if (!cfg || typeof cfg !== 'object') return;
      state.runtimeConfig = {
        appName: cfg.appName || 'WARDEN',
        environment: cfg.environment || 'development',
        defaultTheme: cfg.defaultTheme === 'dark' ? 'dark' : 'light',
        liveTailIntervalMs: Number(cfg.liveTailIntervalMs) || 2500,
        retentionWindow: cfg.retentionWindow || '30 hari',
        upstreamConfigured: Boolean(cfg.upstreamConfigured)
      };
      syncRuntimeBranding();
    })
    .catch(function () {
      // Tetap pakai nilai bawaan kalau konfigurasi server tidak tersedia.
    });
}

function mergeTelemetryFeed(feed) {
  if (!feed || typeof feed !== 'object') return;
  var containersChanged = false;
  if (typeof feed.dockerCollectorActive === 'boolean' && state.dockerCollectorActive !== feed.dockerCollectorActive) {
    state.dockerCollectorActive = feed.dockerCollectorActive;
    containersChanged = true;
  }
  if (Array.isArray(feed.containers)) {
    var prevJson = JSON.stringify(state.discoveredContainers || []);
    var nextJson = JSON.stringify(feed.containers);
    if (prevJson !== nextJson) {
      state.discoveredContainers = feed.containers;
      containersChanged = true;
    }
  }
  var rulesChanged = false;
  if (Array.isArray(feed.rules) && feed.rules.length > 0) {
    var prevRules = JSON.stringify(state.rules.map(function (r) { return [r.id, r.enabled, r.hits24h]; }));
    var nextRules = JSON.stringify(feed.rules.map(function (r) { return [r.id, r.enabled, r.hits24h]; }));
    var localOnly = state.rules.filter(function (r) {
      return !feed.rules.some(function (fr) { return fr.id === r.id; });
    });
    if (prevRules !== nextRules) {
      state.rules = feed.rules.concat(localOnly);
      rulesChanged = true;
    }
  }
  if (feed.updatedAt && feed.updatedAt === lastTelemetryUpdatedAt && !containersChanged && !rulesChanged) return;
  lastTelemetryUpdatedAt = feed.updatedAt || String(Date.now());

  var incomingAlerts = Array.isArray(feed.alerts) ? feed.alerts : [];
  var incomingLogs = Array.isArray(feed.logs) ? feed.logs : [];
  var incomingIncidents = Array.isArray(feed.incidents) ? feed.incidents : [];
  var changed = false;

  incomingIncidents.forEach(function (inc) {
    var exists = state.incidents.some(function (i) { return i.id === inc.id; });
    if (!exists) {
      state.incidents.unshift(inc);
      changed = true;
    }
  });

  incomingAlerts.forEach(function (item) {
    var idx = state.alerts.findIndex(function (a) { return a.id === item.id; });
    if (idx >= 0) {
      var existing = state.alerts[idx];
      if (
        existing.eventCount !== item.eventCount ||
        existing.lastSeenUtc !== item.lastSeenUtc ||
        existing.disposition !== item.disposition ||
        existing.hostIsolated !== item.hostIsolated ||
        existing.severity !== item.severity
      ) {
        state.alerts[idx] = Object.assign({}, existing, item);
        changed = true;
      }
    } else {
      state.alerts.unshift(item);
      changed = true;

    }
  });

  incomingLogs.forEach(function (logItem) {
    var exists = state.logs.some(function (l) { return l.id === logItem.id; });
    if (!exists) {
      state.logs.unshift(logItem);
      changed = true;
    }
  });

  if (changed || containersChanged || rulesChanged) {
    state.alerts.sort(function (a, b) {
      return String(b.lastSeenUtc).localeCompare(String(a.lastSeenUtc));
    });
    state.alerts = state.alerts.slice(0, 300);
    state.logs.sort(function (a, b) {
      return String(b.timestampUtc).localeCompare(String(a.timestampUtc));
    });
    state.logs = state.logs.slice(0, 500);
    syncShellChrome();
    if (state.telemetryState === 'sample') {
      renderCurrentView(false);
    }
  }
}

function pollLiveTelemetryFeed() {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:') {
    return;
  }
  window
    .fetch('/api/telemetry/feed', { credentials: 'same-origin' })
    .then(function (res) {
      if (!res.ok) {
        state.connectionOk = false;
        updateConnectionStatus();
        return null;
      }
      state.connectionOk = true;
      state.lastSyncAt = Date.now();
      updateConnectionStatus();
      return res.json();
    })
    .then(function (feed) {
      if (feed) mergeTelemetryFeed(feed);
      if (state.route === 'triage') {
        fetchActivity(false);
        fetchKpiActivity(false);
      }
    })
    .catch(function () {
      state.connectionOk = false;
      updateConnectionStatus();
    });
}

function startTelemetryPolling() {
  if (telemetryPollTimerId !== null) return;
  pollLiveTelemetryFeed();
  telemetryPollTimerId = window.setInterval(pollLiveTelemetryFeed, 2500);
}
