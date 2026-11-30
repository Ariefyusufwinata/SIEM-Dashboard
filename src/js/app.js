(function () {
  'use strict';

  function cloneData(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function readSavedTheme() {
    try {
      var saved = localStorage.getItem('warden_siem_theme_v2');
      if (saved === 'light' || saved === 'dark') {
        return saved;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  var savedThemePref = readSavedTheme();
  var seed = cloneData(window.WARDEN_INITIAL_DATA);

  var state = {
    route: 'triage',
    mountedRoute: null,
    mountedTelemetryState: null,
    theme: savedThemePref || 'light',
    hasExplicitThemePref: Boolean(savedThemePref),
    runtimeConfig: {
      appName: '[WARDEN]',
      environment: 'standalone',
      defaultTheme: 'light',
      liveTailIntervalMs: 2500,
      retentionWindow: '12h',
      upstreamConfigured: false
    },
    telemetryState: 'sample',
    sidebarCollapsed: false,
    mobileMenuOpen: false,
    ruleModalOpen: false,
    lastModalTrigger: null,
    liveTailRunning: false,
    liveTimerId: null,
    syntheticCounter: 88211,

    alerts: seed.alerts,
    hourlyBuckets: seed.hourlyBuckets,
    logs: seed.logs,
    rules: seed.rules,
    incidents: seed.incidents,

    triageSearch: '',
    triageSeverity: 'all',
    triageDisposition: 'all',
    selectedHour: null,
    selectedAlertId: 'ALT-9408',
    mobileInspectorOpen: false,

    logSearchQuery: '',
    logFacility: 'all',
    logAction: 'all',
    logSeverity: 'all',
    expandedLogId: 'LOG-88210',

    ruleTactic: 'all',
    ruleSearch: '',
    expandedRuleId: 'RUL-101',

    incidentStatusFilter: 'all',
    selectedIncidentId: 'INC-310',
    noteAuthor: '[SOC-T1]',
    noteDraft: '',
    noteError: ''
  };

  var SUN_SVG =
    '<svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
    '<circle cx="8" cy="8" r="3.5" fill="none" stroke="currentColor" stroke-width="1.6"/>' +
    '<path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.5 1.5M11.5 11.5L13 13M13 3l-1.5 1.5M4.5 11.5L3 13" stroke="currentColor" stroke-width="1.5"/>' +
    '</svg>';

  var MOON_SVG =
    '<svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
    '<path d="M13.2 10.4A5.8 5.8 0 0 1 5.6 2.8a6 6 0 1 0 7.6 7.6Z" fill="none" stroke="currentColor" stroke-width="1.6"/>' +
    '</svg>';

  function renderSeverityBadge(severity) {
    var labels = {
      critical: 'Critical',
      high: 'High',
      medium: 'Medium',
      low: 'Low'
    };
    var icon = '';
    if (severity === 'critical') {
      icon =
        '<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><polygon points="3.5,1 8.5,1 11,3.5 11,8.5 8.5,11 3.5,11 1,8.5 1,3.5" fill="currentColor"/></svg>';
    } else if (severity === 'high') {
      icon =
        '<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><polygon points="6,1 11.5,10.5 0.5,10.5" fill="currentColor"/></svg>';
    } else if (severity === 'medium') {
      icon =
        '<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><polygon points="6,1 11,6 6,11 1,6" fill="currentColor"/></svg>';
    } else {
      icon =
        '<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><rect x="1.5" y="4.5" width="9" height="3" fill="currentColor"/></svg>';
    }
    var safeSev = labels[severity] ? severity : 'low';
    return (
      '<span class="sev-chip sev-' +
      safeSev +
      '">' +
      icon +
      '<span>' +
      labels[safeSev] +
      '</span></span>'
    );
  }

  function formatDisposition(disp) {
    var map = {
      unacknowledged: 'Unacknowledged',
      investigating: 'Investigating',
      escalated: 'Escalated',
      suppressed: 'Suppressed FP'
    };
    return map[disp] || disp;
  }

  function formatIncidentStatus(status) {
    var map = {
      open: 'Open',
      containment: 'Containment',
      eradicated: 'Eradicated',
      closed: 'Closed'
    };
    return map[status] || status;
  }

  function getUrgentUnackedCount() {
    return state.alerts.filter(function (a) {
      return (
        a.disposition === 'unacknowledged' &&
        (a.severity === 'critical' || a.severity === 'high')
      );
    }).length;
  }

  function getIsolatedHostCount() {
    var hosts = {};
    state.alerts.forEach(function (a) {
      if (a.hostIsolated) {
        hosts[a.affectedHost] = true;
      }
    });
    return Object.keys(hosts).length;
  }

  function getActiveRulesCount() {
    return state.rules.filter(function (r) {
      return r.enabled;
    }).length;
  }

  function getOpenIncidentsCount() {
    return state.incidents.filter(function (inc) {
      return inc.status !== 'closed';
    }).length;
  }

  function announce(msg) {
    var toast = document.getElementById('action-toast');
    var msgEl = document.getElementById('action-toast-msg');
    if (!toast || !msgEl) {
      return;
    }
    msgEl.textContent = msg;
    toast.hidden = false;
  }

  function clearToast() {
    var toast = document.getElementById('action-toast');
    if (toast) {
      toast.hidden = true;
    }
  }

  var COLLAPSE_RAIL_SVG =
    '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
    '<rect x="2" y="2.5" width="12" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.25"/>' +
    '<path d="M6 2.5v11M10.5 6l-2 2 2 2" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>' +
    '</svg>';

  var EXPAND_RAIL_SVG =
    '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
    '<rect x="2" y="2.5" width="12" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.25"/>' +
    '<path d="M6 2.5v11M8.5 6l2 2-2 2" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>' +
    '</svg>';

  function applyTheme(theme, persist) {
    state.theme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    if (persist !== false) {
      state.hasExplicitThemePref = true;
      try {
        localStorage.setItem('warden_siem_theme_v2', theme);
      } catch (_err) {
        // Storage unavailable in restricted browser contexts.
      }
    }
    var btn = document.getElementById('theme-toggle-btn');
    var iconEl = document.getElementById('theme-toggle-icon');
    var labelEl = document.getElementById('theme-toggle-label');
    if (btn && iconEl && labelEl) {
      if (theme === 'dark') {
        iconEl.innerHTML = SUN_SVG;
        labelEl.textContent = 'Light Mode';
        btn.setAttribute('aria-label', 'Switch to Solid Stone Light theme');
      } else {
        iconEl.innerHTML = MOON_SVG;
        labelEl.textContent = 'Dark Mode';
        btn.setAttribute('aria-label', 'Switch to Solid Slate Dark theme');
      }
    }
  }

  function syncShellChrome() {
    var urgent = getUrgentUnackedCount();
    var logsLen = state.logs.length;
    var activeRules = getActiveRulesCount();
    var openInc = getOpenIncidentsCount();

    var cTriage = document.getElementById('nav-count-triage');
    var cLogs = document.getElementById('nav-count-logs');
    var cRules = document.getElementById('nav-count-rules');
    var cInc = document.getElementById('nav-count-incidents');
    if (cTriage) cTriage.textContent = String(urgent);
    if (cLogs) cLogs.textContent = String(logsLen);
    if (cRules) cRules.textContent = String(activeRules);
    if (cInc) cInc.textContent = String(openInc);

    var navLinks = document.querySelectorAll('.nav-link[data-route]');
    navLinks.forEach(function (link) {
      var r = link.getAttribute('data-route');
      var isActive = r === state.route;
      link.classList.toggle('nav-link-active', isActive);
      if (isActive) {
        link.setAttribute('aria-current', 'page');
      } else {
        link.removeAttribute('aria-current');
      }
      if (r === 'triage') {
        link.setAttribute('aria-label', 'Alert Triage (' + urgent + ' urgent unacknowledged)');
      } else if (r === 'incidents') {
        link.setAttribute('aria-label', 'Incidents (' + openInc + ' open)');
      }
    });

    var feedSelect = document.getElementById('telemetry-feed-mode');
    if (feedSelect && feedSelect.value !== state.telemetryState) {
      feedSelect.value = state.telemetryState;
    }

    var shell = document.getElementById('console-shell');
    var collapseBtn = document.getElementById('rail-collapse-btn');
    var collapseGlyph = document.getElementById('rail-collapse-glyph');
    if (shell) {
      shell.classList.toggle('shell-collapsed', state.sidebarCollapsed);
    }
    if (collapseBtn && collapseGlyph) {
      collapseBtn.setAttribute('aria-expanded', String(!state.sidebarCollapsed));
      collapseBtn.setAttribute(
        'aria-label',
        state.sidebarCollapsed ? 'Expand navigation rail' : 'Collapse navigation rail'
      );
      collapseGlyph.innerHTML = state.sidebarCollapsed ? EXPAND_RAIL_SVG : COLLAPSE_RAIL_SVG;
    }
  }

  function setMobileMenu(open, restoreFocus) {
    state.mobileMenuOpen = open;
    var nav = document.getElementById('primary-soc-nav');
    var scrim = document.getElementById('mobile-scrim');
    var trigger = document.getElementById('mobile-menu-btn');
    if (nav) {
      nav.classList.toggle('nav-rail-open', open);
    }
    if (scrim) {
      scrim.hidden = !open;
    }
    if (trigger) {
      trigger.setAttribute('aria-expanded', String(open));
      if (!open && restoreFocus) {
        trigger.focus();
      }
    }
  }

  function stopLiveTail() {
    if (state.liveTimerId !== null) {
      window.clearInterval(state.liveTimerId);
      state.liveTimerId = null;
    }
    state.liveTailRunning = false;
  }

  function appendSyntheticLog() {
    var templates = window.WARDEN_INITIAL_DATA.syntheticTemplates;
    var pick = templates[state.syntheticCounter % templates.length];
    var id = 'LOG-' + state.syntheticCounter++;
    var entry = {
      id: id,
      timestampUtc: new Date().toISOString(),
      severity: pick.severity,
      facility: pick.facility,
      host: pick.host,
      sourceIp: pick.sourceIp,
      destinationIp: pick.destinationIp,
      action: pick.action,
      protocol: pick.protocol,
      summary: pick.summary,
      rawSyslog: pick.rawSyslog
    };
    state.logs = [entry].concat(state.logs.slice(0, 99));
    syncShellChrome();
    if (state.route === 'logs' && state.telemetryState === 'sample') {
      updateLogsDynamic();
    }
  }

  function toggleLiveTail() {
    if (state.liveTailRunning) {
      stopLiveTail();
      announce('Live log tail paused.');
    } else {
      if (state.telemetryState !== 'sample') {
        state.telemetryState = 'sample';
      }
      var intervalMs = state.runtimeConfig.liveTailIntervalMs || 2500;
      var secs = (intervalMs / 1000).toFixed(1).replace(/\.0$/, '');
      state.liveTailRunning = true;
      state.liveTimerId = window.setInterval(appendSyntheticLog, intervalMs);
      announce('Live sample log tail resumed (1 event every ' + secs + 's).');
    }
    renderCurrentView(false);
  }

  function setTelemetryState(next) {
    state.telemetryState = next;
    if (next !== 'sample' && state.liveTailRunning) {
      stopLiveTail();
    }
    var labels = {
      sample: 'Loaded [SAMPLE TELEMETRY] feed.',
      loading: 'Simulating collector shard synchronization state.',
      empty: 'Simulating empty telemetry workspace state.',
      error: 'Simulating TLS collector ingestion failure state.'
    };
    announce(labels[next] || 'Updated telemetry state.');
    renderCurrentView(true);
  }

  function parseRouteFromHash() {
    var raw = (window.location.hash || '#triage').replace(/^#\/?/, '').trim();
    if (raw === 'logs' || raw === 'rules' || raw === 'incidents' || raw === 'triage') {
      return raw;
    }
    return 'triage';
  }

  function navigateTo(route) {
    if (window.location.hash !== '#' + route) {
      window.location.hash = '#' + route;
    } else {
      state.route = route;
      renderCurrentView(true);
    }
  }

  function updateDocumentTitle() {
    var titles = {
      triage: 'Alert Triage // WARDEN SIEM',
      logs: 'Log Stream // WARDEN SIEM',
      rules: 'Detection Rules // WARDEN SIEM',
      incidents: 'Incident Cases // WARDEN SIEM'
    };
    document.title = titles[state.route] || 'WARDEN SIEM';
  }

  function renderTelemetryStateOverride(kind) {
    if (state.telemetryState === 'loading') {
      var loadCopy = {
        triage:
          'Reading recent correlation hits from <code class="mono">ingest-bus-01.internal</code> (partitions 0 through 7). Triage controls unlock as soon as shard state settles.',
        logs:
          'Fetching hot-tier index blocks from <code class="mono">log-store-hot-02.internal</code>. Stream rows will populate once block checksums complete.',
        rules:
          'Fetching compiled SIGMA definitions from <code class="mono">rule-engine-01.internal</code>.',
        incidents:
          'Reading active response records and playbook states from <code class="mono">case-ledger-01.internal</code>.'
      };
      return (
        '<section class="state-panel" role="status" aria-live="polite">' +
        '<h2 class="state-title">Synchronizing collector telemetry shards</h2>' +
        '<p class="state-desc">' +
        loadCopy[kind] +
        '</p>' +
        '<button type="button" class="btn" data-action="restore-sample">Load Sample Telemetry Immediately</button>' +
        '</section>'
      );
    }
    if (state.telemetryState === 'error') {
      var errCopy = {
        triage:
          'Mutual TLS handshake timed out against <code class="mono">ingest-bus-01.internal:6514</code>. Verify collector certificate rotation or restore the local sample feed.',
        logs:
          'gRPC query channel to <code class="mono">log-store-hot-02.internal:9400</code> closed unexpectedly (code UNAVAILABLE). Restore the sample feed to continue hunting.',
        rules:
          'Failed to read ruleset revision manifest from <code class="mono">rule-engine-01.internal</code>. Restore sample telemetry to inspect local rules.',
        incidents:
          'Database replica <code class="mono">case-ledger-01.internal:5432</code> refused connection. Restore the sample workspace feed to inspect response playbooks.'
      };
      return (
        '<section class="state-panel state-panel-error" role="alert">' +
        '<h2 class="state-title">Collector telemetry stream interrupted</h2>' +
        '<p class="state-desc">' +
        errCopy[kind] +
        '</p>' +
        '<button type="button" class="btn btn-primary" data-action="restore-sample">Reconnect Using Sample Feed</button>' +
        '</section>'
      );
    }
    if (state.telemetryState === 'empty') {
      var extraBtn =
        kind === 'rules'
          ? '<button type="button" class="btn" data-action="open-rule-modal">Create First Detection Rule</button>'
          : '<a href="#rules" class="btn">Review Detection Rules</a>';
      return (
        '<section class="state-panel">' +
        '<h2 class="state-title">No telemetry records in this workspace slice</h2>' +
        '<p class="state-desc">Forwarders have not shipped events into the active retention window yet. Load the RFC 5737 sample dataset to exercise SOC workflows.</p>' +
        '<div class="state-actions">' +
        '<button type="button" class="btn btn-primary" data-action="restore-sample">Load Sample Telemetry</button>' +
        extraBtn +
        '</div>' +
        '</section>'
      );
    }
    return '';
  }

  // Alert Triage rendering
  function getFilteredAlerts() {
    var q = state.triageSearch.trim().toLowerCase();
    return state.alerts.filter(function (a) {
      if (state.triageSeverity !== 'all' && a.severity !== state.triageSeverity) {
        return false;
      }
      if (state.triageDisposition !== 'all' && a.disposition !== state.triageDisposition) {
        return false;
      }
      if (state.selectedHour !== null && a.hourBucket !== state.selectedHour) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        a.id.toLowerCase().indexOf(q) !== -1 ||
        a.title.toLowerCase().indexOf(q) !== -1 ||
        a.affectedHost.toLowerCase().indexOf(q) !== -1 ||
        a.sourceIp.toLowerCase().indexOf(q) !== -1 ||
        a.mitreTechniqueId.toLowerCase().indexOf(q) !== -1 ||
        a.mitreTactic.toLowerCase().indexOf(q) !== -1
      );
    });
  }

  function mountTriageScaffold(main) {
    var headHtml =
      '<div class="page-stack">' +
      '<header class="page-head">' +
      '<div>' +
      '<div class="title-row"><h1>Alert Triage Workbench</h1><span class="sample-marker">[SAMPLE TELEMETRY]</span></div>' +
      '<p class="page-lead">Prioritize unacknowledged detections, verify raw event payloads, and isolate compromised hosts from one queue.</p>' +
      '</div>' +
      '</header>';

    if (state.telemetryState !== 'sample') {
      main.innerHTML = headHtml + renderTelemetryStateOverride('triage') + '</div>';
      return;
    }

    main.innerHTML =
      headHtml +
      '<div id="triage-posture-zone"></div>' +
      '<div id="triage-chart-zone"></div>' +
      '<section class="panel filter-bar" aria-label="Alert triage filters">' +
      '<div class="filter-grid">' +
      '<div class="field-group filter-search">' +
      '<label class="field-label" for="triage-search">Search host, IP, alert ID, or MITRE ID</label>' +
      '<input id="triage-search" type="search" class="field-input" placeholder="e.g. win-fin-ws14, 203.0.113.88, T1003" value="' +
      escapeHtml(state.triageSearch) +
      '">' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="triage-severity">Severity</label>' +
      '<select id="triage-severity" class="field-select">' +
      '<option value="all">All severities</option>' +
      '<option value="critical">Critical</option>' +
      '<option value="high">High</option>' +
      '<option value="medium">Medium</option>' +
      '<option value="low">Low</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="triage-disposition">Disposition</label>' +
      '<select id="triage-disposition" class="field-select">' +
      '<option value="all">All dispositions</option>' +
      '<option value="unacknowledged">Unacknowledged</option>' +
      '<option value="investigating">Investigating</option>' +
      '<option value="escalated">Escalated</option>' +
      '<option value="suppressed">Suppressed FP</option>' +
      '</select>' +
      '</div>' +
      '<div id="triage-clear-zone"></div>' +
      '</div>' +
      '</section>' +
      '<div id="triage-workbench-zone"></div>' +
      '</div>';

    var sevEl = document.getElementById('triage-severity');
    var dispEl = document.getElementById('triage-disposition');
    if (sevEl) sevEl.value = state.triageSeverity;
    if (dispEl) dispEl.value = state.triageDisposition;

    updateTriageDynamic();
  }

  function updateTriageDynamic() {
    var postureZone = document.getElementById('triage-posture-zone');
    var chartZone = document.getElementById('triage-chart-zone');
    var clearZone = document.getElementById('triage-clear-zone');
    var wbZone = document.getElementById('triage-workbench-zone');
    if (!postureZone || !chartZone || !clearZone || !wbZone) {
      return;
    }

    var searchInput = document.getElementById('triage-search');
    if (searchInput && document.activeElement !== searchInput && searchInput.value !== state.triageSearch) {
      searchInput.value = state.triageSearch;
    }
    var sevSelect = document.getElementById('triage-severity');
    if (sevSelect && sevSelect.value !== state.triageSeverity) {
      sevSelect.value = state.triageSeverity;
    }
    var dispSelect = document.getElementById('triage-disposition');
    if (dispSelect && dispSelect.value !== state.triageDisposition) {
      dispSelect.value = state.triageDisposition;
    }

    var totalAlerts = Math.max(1, state.alerts.length);
    var critTotal = state.alerts.filter(function (a) { return a.severity === 'critical'; }).length;
    var highTotal = state.alerts.filter(function (a) { return a.severity === 'high'; }).length;
    var medTotal = state.alerts.filter(function (a) { return a.severity === 'medium'; }).length;
    var lowTotal = state.alerts.filter(function (a) { return a.severity === 'low'; }).length;

    postureZone.innerHTML =
      '<section class="posture-strip" aria-label="Operational security posture">' +
      '<div class="posture-primary panel">' +
      '<div><span class="panel-index">01</span><span class="posture-label">Unacknowledged Critical &amp; High Queue</span></div>' +
      '<div class="posture-focal-body">' +
      '<div class="posture-focal-figure">' +
      '<span class="focal-number mono">' +
      getUrgentUnackedCount() +
      '</span>' +
      '<span class="focal-unit">urgent alerts awaiting disposition [SAMPLE TELEMETRY]</span>' +
      '</div>' +
      '<button type="button" class="btn btn-primary btn-compact" data-action="focus-urgent">Filter Unacknowledged Queue</button>' +
      '</div>' +
      '<div class="sev-meter-wrap" aria-label="Severity distribution across sample queue">' +
      '<div class="sev-meter-track" aria-hidden="true">' +
      '<span class="sev-meter-seg meter-crit" style="width:' + Math.round((critTotal / totalAlerts) * 100) + '%"></span>' +
      '<span class="sev-meter-seg meter-high" style="width:' + Math.round((highTotal / totalAlerts) * 100) + '%"></span>' +
      '<span class="sev-meter-seg meter-med" style="width:' + Math.round((medTotal / totalAlerts) * 100) + '%"></span>' +
      '<span class="sev-meter-seg meter-low" style="width:' + Math.round((lowTotal / totalAlerts) * 100) + '%"></span>' +
      '</div>' +
      '<div class="sev-meter-legend mono">' +
      '<span>Critical: ' + critTotal + '</span>' +
      '<span>High: ' + highTotal + '</span>' +
      '<span>Medium: ' + medTotal + '</span>' +
      '<span>Low: ' + lowTotal + '</span>' +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="posture-secondary panel">' +
      '<div class="metric-cell"><span class="metric-label">Contained Endpoints</span><strong class="metric-value mono">' +
      getIsolatedHostCount() +
      '</strong><span class="metric-sub">EDR network isolation active</span></div>' +
      '<div class="metric-cell"><span class="metric-label">Enabled SIGMA Rules</span><strong class="metric-value mono">' +
      getActiveRulesCount() +
      ' / ' +
      state.rules.length +
      '</strong><span class="metric-sub">Correlation engine ruleset</span></div>' +
      '<div class="metric-cell"><span class="metric-label">Open Response Cases</span><strong class="metric-value mono">' +
      getOpenIncidentsCount() +
      '</strong><a href="#incidents" class="metric-link">Open Case Board</a></div>' +
      '</div>' +
      '</section>';

    var maxTotal = 30;
    state.hourlyBuckets.forEach(function (b) {
      var t = b.authAlerts + b.endpointAlerts + b.networkAlerts;
      if (t > maxTotal) maxTotal = t;
    });
    var baselineLimit = state.hourlyBuckets[0] ? state.hourlyBuckets[0].baselineLimit : 24;
    var baselinePct = Math.round((baselineLimit / maxTotal) * 100);

    var barsHtml = state.hourlyBuckets
      .map(function (b) {
        var total = b.authAlerts + b.endpointAlerts + b.networkAlerts;
        var selected = state.selectedHour === b.hourUtc;
        var breach = total > b.baselineLimit;
        var netPct = Math.round((b.networkAlerts / maxTotal) * 100);
        var edrPct = Math.round((b.endpointAlerts / maxTotal) * 100);
        var authPct = Math.round((b.authAlerts / maxTotal) * 100);
        var cls =
          'hour-col' +
          (selected ? ' hour-col-selected' : '') +
          (breach ? ' hour-col-breach' : '');
        var ariaLabel =
          b.hourUtc +
          ' UTC: ' +
          total +
          ' total alerts (' +
          b.authAlerts +
          ' auth, ' +
          b.endpointAlerts +
          ' endpoint, ' +
          b.networkAlerts +
          ' network)';
        return (
          '<button type="button" class="' +
          cls +
          '" data-action="toggle-hour" data-hour="' +
          escapeHtml(b.hourUtc) +
          '" aria-pressed="' +
          String(selected) +
          '" aria-label="' +
          escapeHtml(ariaLabel) +
          '">' +
          '<span class="bar-count mono">' +
          total +
          '</span>' +
          '<span class="bar-track" aria-hidden="true">' +
          '<span class="bar-seg seg-net" style="height:' +
          netPct +
          '%"></span>' +
          '<span class="bar-seg seg-edr" style="height:' +
          edrPct +
          '%"></span>' +
          '<span class="bar-seg seg-auth" style="height:' +
          authPct +
          '%"></span>' +
          '</span>' +
          '<span class="bar-hour mono">' +
          escapeHtml(b.hourUtc) +
          '</span>' +
          '</button>'
        );
      })
      .join('');

    var peakBucket = state.hourlyBuckets.reduce(function (best, cur) {
      var curSum = cur.authAlerts + cur.endpointAlerts + cur.networkAlerts;
      var bestSum = best.authAlerts + best.endpointAlerts + best.networkAlerts;
      return curSum > bestSum ? cur : best;
    }, state.hourlyBuckets[0]);
    var peakSum = peakBucket
      ? peakBucket.authAlerts + peakBucket.endpointAlerts + peakBucket.networkAlerts
      : 0;
    var windowReadout = state.selectedHour
      ? 'Filtered window: ' + state.selectedHour + ' UTC'
      : 'Peak spike: ' + (peakBucket ? peakBucket.hourUtc : '19:00') + ' UTC (' + peakSum + ' alerts)';

    chartZone.innerHTML =
      '<section class="panel" aria-labelledby="spike-chart-heading">' +
      '<div class="panel-header">' +
      '<div>' +
      '<h2 id="spike-chart-heading" class="section-heading"><span class="panel-index">02</span>Are authentication and endpoint alerts spiking above the 12-hour baseline?</h2>' +
      '<p class="section-sub">Hourly alert volume (09:00 to 20:00 UTC) compared with the 24-alert hourly threshold [SAMPLE TELEMETRY]. Select a bar to filter the queue below.</p>' +
      '</div>' +
      '<div class="chart-header-meta">' +
      '<span class="sample-marker">' + escapeHtml(windowReadout) + '</span>' +
      '<div class="chart-legend" aria-label="Alert source categories">' +
      '<span class="legend-item"><span class="swatch swatch-auth" aria-hidden="true"></span>Auth</span>' +
      '<span class="legend-item"><span class="swatch swatch-edr" aria-hidden="true"></span>Endpoint</span>' +
      '<span class="legend-item"><span class="swatch swatch-net" aria-hidden="true"></span>Network</span>' +
      '<span class="legend-item"><span class="swatch-line" aria-hidden="true"></span>Baseline (24/h)</span>' +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="chart-body">' +
      '<div class="bars-stage">' +
      '<div class="baseline-rule" style="bottom:' +
      baselinePct +
      '%" aria-hidden="true"><span class="baseline-tag mono">24/h baseline</span></div>' +
      '<div class="bars-grid" role="group" aria-label="Hourly alert volume filter bars">' +
      barsHtml +
      '</div>' +
      '</div>' +
      '</div>' +
      '</section>';

    var hasFilters =
      state.triageSearch.trim().length > 0 ||
      state.triageSeverity !== 'all' ||
      state.triageDisposition !== 'all' ||
      state.selectedHour !== null;

    clearZone.innerHTML = hasFilters
      ? '<button type="button" class="btn btn-compact" data-action="reset-triage-filters">Clear Filters' +
      (state.selectedHour ? ' <span class="mono">(' + escapeHtml(state.selectedHour) + ')</span>' : '') +
      '</button>'
      : '';

    var filtered = getFilteredAlerts();
    if (filtered.length === 0) {
      wbZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">No alerts match your active filter criteria</h2>' +
        '<p class="state-desc">Zero alerts matched the current combination of search text, severity, disposition, or hour bucket. Clear the active filters to return to the full sample queue.</p>' +
        '<button type="button" class="btn btn-primary" data-action="reset-triage-filters">Clear Active Filters</button>' +
        '</section>';
      return;
    }

    var activeAlert =
      filtered.find(function (a) {
        return a.id === state.selectedAlertId;
      }) || filtered[0];

    var rowsHtml = filtered
      .map(function (alert) {
        var isSel = activeAlert.id === alert.id;
        return (
          '<tr class="triage-row' +
          (isSel ? ' triage-row-selected' : '') +
          '">' +
          '<td data-label="Severity">' +
          renderSeverityBadge(alert.severity) +
          '</td>' +
          '<td data-label="Detection">' +
          '<button type="button" class="row-select-btn" data-action="select-alert" data-alert-id="' +
          escapeHtml(alert.id) +
          '"' +
          (isSel ? ' aria-current="true"' : '') +
          '>' +
          '<span class="alert-id-line mono">' +
          escapeHtml(alert.id) +
          ' · ' +
          escapeHtml(alert.mitreTechniqueId) +
          ' (' +
          escapeHtml(alert.mitreTactic) +
          ')</span>' +
          '<span class="alert-title-text">' +
          escapeHtml(alert.title) +
          '</span>' +
          '</button>' +
          '</td>' +
          '<td data-label="Host & Source">' +
          '<div class="host-cell">' +
          '<span class="mono host-name">' +
          escapeHtml(alert.affectedHost) +
          '</span>' +
          (alert.hostIsolated ? '<span class="status-tag status-ok">Isolated</span>' : '') +
          '<span class="mono ip-sub">src ' +
          escapeHtml(alert.sourceIp) +
          '</span>' +
          '</div>' +
          '</td>' +
          '<td data-label="Events"><span class="mono">' +
          alert.eventCount +
          ' events</span><span class="ip-sub mono">' +
          escapeHtml(alert.hourBucket) +
          ' UTC</span></td>' +
          '<td data-label="Disposition"><span class="status-tag">' +
          escapeHtml(formatDisposition(alert.disposition)) +
          '</span></td>' +
          '</tr>'
        );
      })
      .join('');

    var ackBtnHtml =
      activeAlert.disposition === 'unacknowledged'
        ? '<button type="button" class="btn btn-primary" data-action="set-disposition" data-alert-id="' +
        escapeHtml(activeAlert.id) +
        '" data-disposition="investigating">Acknowledge &amp; Investigate</button>'
        : '<button type="button" class="btn" data-action="set-disposition" data-alert-id="' +
        escapeHtml(activeAlert.id) +
        '" data-disposition="unacknowledged">Return to Unacknowledged</button>';

    var inspectorCls =
      'panel inspector-panel' + (state.mobileInspectorOpen ? ' inspector-open-mobile' : '');

    wbZone.innerHTML =
      '<div class="workbench-split">' +
      '<section class="panel queue-panel" aria-labelledby="queue-heading">' +
      '<div class="panel-header">' +
      '<h2 id="queue-heading" class="section-heading"><span class="panel-index">03</span>Priority Alert Queue (' +
      filtered.length +
      ')</h2>' +
      '<span class="queue-hint">Select any alert row to inspect evidence</span>' +
      '</div>' +
      '<div class="queue-table-wrap">' +
      '<table class="queue-table">' +
      '<thead><tr><th scope="col">Severity</th><th scope="col">Detection &amp; MITRE</th><th scope="col">Affected Host &amp; Source</th><th scope="col">Count / Bucket</th><th scope="col">Status</th></tr></thead>' +
      '<tbody>' +
      rowsHtml +
      '</tbody>' +
      '</table>' +
      '</div>' +
      '</section>' +
      '<aside class="' +
      inspectorCls +
      '" aria-labelledby="inspector-heading">' +
      '<div class="panel-header">' +
      '<h2 id="inspector-heading" class="section-heading"><span class="panel-index">04</span>Evidence Inspector: <span class="mono">' +
      escapeHtml(activeAlert.id) +
      '</span></h2>' +
      '<button type="button" class="btn btn-compact mobile-close-btn" data-action="close-inspector" aria-label="Close evidence inspector">Close</button>' +
      '</div>' +
      '<div class="inspector-body">' +
      '<div class="inspector-badges">' +
      renderSeverityBadge(activeAlert.severity) +
      '<span class="status-tag">' +
      escapeHtml(formatDisposition(activeAlert.disposition)) +
      '</span>' +
      (activeAlert.hostIsolated ? '<span class="status-tag status-ok">Host Contained</span>' : '') +
      (activeAlert.linkedIncidentId
        ? '<a href="#incidents" class="status-tag inspector-inc-link mono">Case ' +
        escapeHtml(activeAlert.linkedIncidentId) +
        '</a>'
        : '') +
      '</div>' +
      '<h3 class="inspector-alert-title">' +
      escapeHtml(activeAlert.title) +
      '</h3>' +
      '<dl class="evidence-grid">' +
      '<div class="ev-item"><dt>MITRE Technique</dt><dd class="mono">' +
      escapeHtml(activeAlert.mitreTechniqueId) +
      ' · ' +
      escapeHtml(activeAlert.mitreTechniqueName) +
      '</dd></div>' +
      '<div class="ev-item"><dt>Target Endpoint</dt><dd class="mono">' +
      escapeHtml(activeAlert.affectedHost) +
      '</dd></div>' +
      '<div class="ev-item"><dt>Network Tuple</dt><dd class="mono">' +
      escapeHtml(activeAlert.sourceIp) +
      ' -&gt; ' +
      escapeHtml(activeAlert.destinationIp) +
      ':' +
      activeAlert.destinationPort +
      ' (' +
      escapeHtml(activeAlert.protocol) +
      ')</dd></div>' +
      '<div class="ev-item"><dt>Observed Window</dt><dd class="mono">' +
      escapeHtml(activeAlert.firstSeenUtc) +
      ' to ' +
      escapeHtml(activeAlert.lastSeenUtc) +
      '</dd></div>' +
      '<div class="ev-item ev-full"><dt>Process Image</dt><dd class="mono break-all">' +
      escapeHtml(activeAlert.processName) +
      '</dd></div>' +
      '<div class="ev-item ev-full"><dt>Process SHA-256</dt><dd class="mono break-all">' +
      escapeHtml(activeAlert.processSha256) +
      '</dd></div>' +
      '</dl>' +
      '<div class="payload-box">' +
      '<div class="payload-head">' +
      '<span class="field-label">Raw Event Payload [SAMPLE TELEMETRY]</span>' +
      '<button type="button" class="btn btn-compact" data-action="pivot-logs" data-query="' +
      escapeHtml(activeAlert.affectedHost) +
      '">Pivot Host in Log Stream</button>' +
      '</div>' +
      '<pre class="payload-pre mono">' +
      escapeHtml(activeAlert.rawPayload) +
      '</pre>' +
      '</div>' +
      '<div class="inspector-actions">' +
      ackBtnHtml +
      '<button type="button" class="btn btn-danger" data-action="toggle-isolation" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.hostIsolated ? 'Lift Host Isolation' : 'Isolate Endpoint') +
      '</button>' +
      '<button type="button" class="btn" data-action="promote-incident" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.linkedIncidentId
        ? 'Linked to ' + escapeHtml(activeAlert.linkedIncidentId)
        : 'Promote to Incident') +
      '</button>' +
      '<button type="button" class="btn" data-action="set-disposition" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '" data-disposition="suppressed">Suppress False Positive</button>' +
      '</div>' +
      '</div>' +
      '</aside>' +
      '</div>';
  }

  // Log Stream Explorer rendering
  function getFilteredLogs() {
    var q = state.logSearchQuery.trim().toLowerCase();
    return state.logs.filter(function (entry) {
      if (state.logFacility !== 'all' && entry.facility !== state.logFacility) return false;
      if (state.logAction !== 'all' && entry.action !== state.logAction) return false;
      if (state.logSeverity !== 'all' && entry.severity !== state.logSeverity) return false;
      if (!q) return true;
      return (
        entry.id.toLowerCase().indexOf(q) !== -1 ||
        entry.host.toLowerCase().indexOf(q) !== -1 ||
        entry.sourceIp.toLowerCase().indexOf(q) !== -1 ||
        entry.destinationIp.toLowerCase().indexOf(q) !== -1 ||
        entry.summary.toLowerCase().indexOf(q) !== -1 ||
        entry.rawSyslog.toLowerCase().indexOf(q) !== -1 ||
        entry.protocol.toLowerCase().indexOf(q) !== -1
      );
    });
  }

  function mountLogsScaffold(main) {
    var headHtml =
      '<div class="page-stack">' +
      '<header class="page-head">' +
      '<div>' +
      '<div class="title-row"><h1>Log Stream Explorer</h1><span class="sample-marker">[SAMPLE TELEMETRY]</span></div>' +
      '<p class="page-lead">Inspect normalized syslog and audit frames across collector facilities, pivot by endpoint or IP, and export filtered slices.</p>' +
      '</div>' +
      '<div id="logs-header-actions" class="stream-controls"></div>' +
      '</header>';

    if (state.telemetryState !== 'sample') {
      main.innerHTML = headHtml + renderTelemetryStateOverride('logs') + '</div>';
      updateLogsHeaderActions([]);
      return;
    }

    main.innerHTML =
      headHtml +
      '<section class="panel query-panel" aria-label="Log stream query controls">' +
      '<div class="query-grid">' +
      '<div class="field-group query-main">' +
      '<label class="field-label" for="log-query-input">Filter by host, IP, protocol, or raw payload substring</label>' +
      '<input id="log-query-input" type="search" class="field-input mono" placeholder="e.g. prod-auth-gw-01.internal, 198.51.100.42, EventID=10" value="' +
      escapeHtml(state.logSearchQuery) +
      '">' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-facility">Facility</label>' +
      '<select id="log-facility" class="field-select">' +
      '<option value="all">All facilities</option>' +
      '<option value="auth">auth</option>' +
      '<option value="edr">edr</option>' +
      '<option value="dns">dns</option>' +
      '<option value="firewall">firewall</option>' +
      '<option value="k8s-audit">k8s-audit</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-action">Action</label>' +
      '<select id="log-action" class="field-select">' +
      '<option value="all">All actions</option>' +
      '<option value="AUTH_FAIL">AUTH_FAIL</option>' +
      '<option value="EXEC">EXEC</option>' +
      '<option value="DENY">DENY</option>' +
      '<option value="QUERY">QUERY</option>' +
      '<option value="ALLOW">ALLOW</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-severity">Severity</label>' +
      '<select id="log-severity" class="field-select">' +
      '<option value="all">All severities</option>' +
      '<option value="critical">Critical</option>' +
      '<option value="high">High</option>' +
      '<option value="medium">Medium</option>' +
      '<option value="low">Low</option>' +
      '</select>' +
      '</div>' +
      '</div>' +
      '<div id="logs-pivots-zone" class="quick-pivots"></div>' +
      '</section>' +
      '<div id="logs-results-zone"></div>' +
      '</div>';

    var fEl = document.getElementById('log-facility');
    var aEl = document.getElementById('log-action');
    var sEl = document.getElementById('log-severity');
    if (fEl) fEl.value = state.logFacility;
    if (aEl) aEl.value = state.logAction;
    if (sEl) sEl.value = state.logSeverity;

    updateLogsDynamic();
  }

  function updateLogsHeaderActions(filtered) {
    var hdr = document.getElementById('logs-header-actions');
    if (!hdr) return;
    var disabledAttr =
      filtered.length === 0 || state.telemetryState !== 'sample' ? ' disabled' : '';
    hdr.innerHTML =
      '<button type="button" class="btn' +
      (state.liveTailRunning ? ' btn-primary' : '') +
      '" data-action="toggle-live-tail" aria-pressed="' +
      String(state.liveTailRunning) +
      '">' +
      '<span class="tail-indicator' +
      (state.liveTailRunning ? ' tail-indicator-live' : '') +
      '" aria-hidden="true"></span>' +
      (state.liveTailRunning ? 'Pause Live Tail' : 'Resume Live Tail') +
      '</button>' +
      '<button type="button" class="btn" data-action="export-logs"' +
      disabledAttr +
      '>Export JSON (' +
      filtered.length +
      ')</button>';
  }

  function updateLogsDynamic() {
    var filtered = getFilteredLogs();
    updateLogsHeaderActions(filtered);

    var pivotsZone = document.getElementById('logs-pivots-zone');
    var resultsZone = document.getElementById('logs-results-zone');
    if (!pivotsZone || !resultsZone) return;

    var qInput = document.getElementById('log-query-input');
    if (qInput && document.activeElement !== qInput && qInput.value !== state.logSearchQuery) {
      qInput.value = state.logSearchQuery;
    }
    var fEl = document.getElementById('log-facility');
    if (fEl && fEl.value !== state.logFacility) fEl.value = state.logFacility;
    var aEl = document.getElementById('log-action');
    if (aEl && aEl.value !== state.logAction) aEl.value = state.logAction;
    var sEl = document.getElementById('log-severity');
    if (sEl && sEl.value !== state.logSeverity) sEl.value = state.logSeverity;

    var hasFilters =
      state.logSearchQuery.trim().length > 0 ||
      state.logFacility !== 'all' ||
      state.logAction !== 'all' ||
      state.logSeverity !== 'all';

    pivotsZone.innerHTML =
      '<span class="pivot-caption">Quick pivots:</span>' +
      '<button type="button" class="btn btn-compact mono" data-action="quick-log-search" data-term="win-fin-ws14.internal">win-fin-ws14.internal</button>' +
      '<button type="button" class="btn btn-compact mono" data-action="quick-log-search" data-term="203.0.113.88">203.0.113.88</button>' +
      '<button type="button" class="btn btn-compact mono" data-action="quick-log-search" data-term="lsass.exe">lsass.exe</button>' +
      (hasFilters
        ? '<button type="button" class="btn btn-compact" data-action="reset-log-filters">Reset Query</button>'
        : '');

    if (filtered.length === 0) {
      resultsZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">Zero log entries matched your query</h2>' +
        '<p class="state-desc">No events in the sample buffer matched the current substring or facility/action filters. Reset the query to inspect all ingested events.</p>' +
        '<button type="button" class="btn btn-primary" data-action="reset-log-filters">Reset Log Query</button>' +
        '</section>';
      return;
    }

    var itemsHtml = filtered
      .map(function (entry) {
        var expanded = state.expandedLogId === entry.id;
        return (
          '<article class="log-item' +
          (expanded ? ' log-item-expanded' : '') +
          '">' +
          '<button type="button" class="log-expand-btn" data-action="toggle-log-expand" data-log-id="' +
          escapeHtml(entry.id) +
          '" aria-expanded="' +
          String(expanded) +
          '" aria-controls="raw-' +
          escapeHtml(entry.id) +
          '">' +
          '<span class="expand-glyph mono" aria-hidden="true">' +
          (expanded ? '[-]' : '[+]') +
          '</span>' +
          '<span class="log-time mono">' +
          escapeHtml(entry.timestampUtc) +
          '</span>' +
          renderSeverityBadge(entry.severity) +
          '<span class="status-tag mono">' +
          escapeHtml(entry.facility) +
          '</span>' +
          '<span class="status-tag mono">' +
          escapeHtml(entry.action) +
          '</span>' +
          '<span class="log-host mono">' +
          escapeHtml(entry.host) +
          '</span>' +
          '<span class="log-msg">' +
          escapeHtml(entry.summary) +
          '</span>' +
          '</button>' +
          (expanded
            ? '<div class="log-detail" id="raw-' +
            escapeHtml(entry.id) +
            '">' +
            '<div class="detail-meta mono"><span>Event ID: ' +
            escapeHtml(entry.id) +
            '</span><span>Tuple: ' +
            escapeHtml(entry.sourceIp) +
            ' -&gt; ' +
            escapeHtml(entry.destinationIp) +
            ' (' +
            escapeHtml(entry.protocol) +
            ')</span></div>' +
            '<pre class="raw-syslog mono">' +
            escapeHtml(entry.rawSyslog) +
            '</pre>' +
            '<div class="detail-pivots">' +
            '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
            escapeHtml(entry.host) +
            '">Filter Host (' +
            escapeHtml(entry.host) +
            ')</button>' +
            '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
            escapeHtml(entry.sourceIp) +
            '">Filter Source IP (' +
            escapeHtml(entry.sourceIp) +
            ')</button>' +
            '</div>' +
            '</div>'
            : '') +
          '</article>'
        );
      })
      .join('');

    resultsZone.innerHTML =
      '<section class="panel" aria-labelledby="stream-results-heading">' +
      '<div class="panel-header">' +
      '<h2 id="stream-results-heading" class="section-heading"><span class="panel-index">01</span>Ingested Event Buffer (' +
      filtered.length +
      ' events)</h2>' +
      '<span class="stream-status mono">Tail status: ' +
      (state.liveTailRunning ? 'LIVE (2.5s interval)' : 'PAUSED') +
      '</span>' +
      '</div>' +
      '<div class="log-list">' +
      itemsHtml +
      '</div>' +
      '</section>';
  }

  // Detection Rules rendering
  function getFilteredRules() {
    var q = state.ruleSearch.trim().toLowerCase();
    return state.rules.filter(function (r) {
      if (state.ruleTactic !== 'all' && r.mitreTactic !== state.ruleTactic) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().indexOf(q) !== -1 ||
        r.name.toLowerCase().indexOf(q) !== -1 ||
        r.mitreTechniqueId.toLowerCase().indexOf(q) !== -1 ||
        r.logSource.toLowerCase().indexOf(q) !== -1
      );
    });
  }

  function mountRulesScaffold(main) {
    var headHtml =
      '<div class="page-stack">' +
      '<header class="page-head">' +
      '<div>' +
      '<div class="title-row"><h1>SIGMA Correlation Rules</h1><span class="sample-marker">[SAMPLE TELEMETRY]</span></div>' +
      '<p class="page-lead">Manage active detection coverage across MITRE ATT&amp;CK tactics, inspect YAML correlation logic, and author new rules.</p>' +
      '</div>' +
      '<button type="button" id="open-rule-modal-btn" class="btn btn-primary" data-action="open-rule-modal">Create Detection Rule</button>' +
      '</header>';

    if (state.telemetryState !== 'sample') {
      main.innerHTML = headHtml + renderTelemetryStateOverride('rules') + '</div>';
      return;
    }

    main.innerHTML =
      headHtml +
      '<div id="rules-tactics-zone"></div>' +
      '<section class="panel rules-filter-bar" aria-label="Search detection rules">' +
      '<div class="field-group">' +
      '<label class="field-label" for="rule-search-input">Search by rule ID, title, MITRE technique, or log source</label>' +
      '<input id="rule-search-input" type="search" class="field-input" placeholder="e.g. RUL-104, LSASS, T1003.001, kubernetes" value="' +
      escapeHtml(state.ruleSearch) +
      '">' +
      '</div>' +
      '</section>' +
      '<div id="rules-results-zone"></div>' +
      '</div>';

    updateRulesDynamic();
  }

  function updateRulesDynamic() {
    var tacticsZone = document.getElementById('rules-tactics-zone');
    var resultsZone = document.getElementById('rules-results-zone');
    if (!tacticsZone || !resultsZone) return;

    var rInput = document.getElementById('rule-search-input');
    if (rInput && document.activeElement !== rInput && rInput.value !== state.ruleSearch) {
      rInput.value = state.ruleSearch;
    }

    var countsMap = {};
    var tacticOrder = [];
    state.rules.forEach(function (r) {
      if (!countsMap[r.mitreTactic]) {
        countsMap[r.mitreTactic] = { total: 0, enabled: 0 };
        tacticOrder.push(r.mitreTactic);
      }
      countsMap[r.mitreTactic].total += 1;
      if (r.enabled) countsMap[r.mitreTactic].enabled += 1;
    });

    var tilesHtml = tacticOrder
      .map(function (tactic) {
        var st = countsMap[tactic];
        var active = state.ruleTactic === tactic;
        return (
          '<button type="button" class="tactic-tile' +
          (active ? ' tactic-tile-active' : '') +
          '" data-action="select-tactic" data-tactic="' +
          escapeHtml(tactic) +
          '" aria-pressed="' +
          String(active) +
          '">' +
          '<span class="tactic-name">' +
          escapeHtml(tactic) +
          '</span>' +
          '<span class="tactic-stat mono">' +
          st.enabled +
          '/' +
          st.total +
          ' active</span>' +
          '</button>'
        );
      })
      .join('');

    tacticsZone.innerHTML =
      '<section class="panel" aria-labelledby="tactic-heading">' +
      '<div class="panel-header">' +
      '<h2 id="tactic-heading" class="section-heading"><span class="panel-index">01</span>MITRE ATT&amp;CK Tactic Coverage (Select tactic to filter)</h2>' +
      (state.ruleTactic !== 'all'
        ? '<button type="button" class="btn btn-compact" data-action="clear-tactic">Show All Tactics</button>'
        : '') +
      '</div>' +
      '<div class="tactic-strip" role="group" aria-label="MITRE ATT&CK tactic filters">' +
      tilesHtml +
      '</div>' +
      '</section>';

    var filtered = getFilteredRules();
    if (filtered.length === 0) {
      resultsZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">No detection rules match your filter</h2>' +
        '<p class="state-desc">Clear the active tactic or search filter to display all configured correlation rules.</p>' +
        '<button type="button" class="btn btn-primary" data-action="reset-rule-filters">Reset Rule Filters</button>' +
        '</section>';
      return;
    }

    resultsZone.innerHTML =
      '<section class="rules-list" aria-label="Configured detection rules">' +
      filtered
        .map(function (rule) {
          var expanded = state.expandedRuleId === rule.id;
          return (
            '<article class="panel rule-card' +
            (!rule.enabled ? ' rule-disabled' : '') +
            '">' +
            '<div class="rule-main">' +
            '<div class="rule-info">' +
            '<div class="rule-meta-line">' +
            '<span class="mono rule-id">' +
            escapeHtml(rule.id) +
            '</span>' +
            renderSeverityBadge(rule.severity) +
            '<span class="status-tag mono">' +
            escapeHtml(rule.mitreTechniqueId) +
            ' · ' +
            escapeHtml(rule.mitreTactic) +
            '</span>' +
            '<span class="status-tag mono">' +
            escapeHtml(rule.logSource) +
            '</span>' +
            '</div>' +
            '<h3 class="rule-title">' +
            escapeHtml(rule.name) +
            '</h3>' +
            '<p class="rule-fp-note">Tuning note: ' +
            escapeHtml(rule.falsePositiveNote) +
            '</p>' +
            '</div>' +
            '<div class="rule-controls">' +
            '<div class="rule-metrics mono"><span>Threshold: &gt;= ' +
            rule.thresholdCount +
            ' in ' +
            rule.windowMinutes +
            'm</span><span>24h hits: ' +
            rule.hits24h +
            ' [SAMPLE]</span></div>' +
            '<div class="rule-buttons">' +
            '<button type="button" role="switch" class="btn btn-compact' +
            (rule.enabled ? ' btn-primary' : '') +
            '" data-action="toggle-rule" data-rule-id="' +
            escapeHtml(rule.id) +
            '" aria-checked="' +
            String(rule.enabled) +
            '" aria-label="' +
            escapeHtml('Toggle rule ' + rule.id + ' ' + rule.name) +
            '">' +
            (rule.enabled ? 'Enabled' : 'Disabled') +
            '</button>' +
            '<button type="button" class="btn btn-compact" data-action="toggle-rule-yaml" data-rule-id="' +
            escapeHtml(rule.id) +
            '" aria-expanded="' +
            String(expanded) +
            '">' +
            (expanded ? 'Hide SIGMA YAML' : 'Inspect SIGMA YAML') +
            '</button>' +
            '</div>' +
            '</div>' +
            '</div>' +
            (expanded
              ? '<div class="rule-yaml-drawer"><pre class="yaml-pre mono">' +
              escapeHtml(rule.sigmaYaml) +
              '</pre></div>'
              : '') +
            '</article>'
          );
        })
        .join('') +
      '</section>';
  }

  // Incidents rendering
  function mountIncidentsScaffold(main) {
    var headHtml =
      '<div class="page-stack">' +
      '<header class="page-head">' +
      '<div>' +
      '<div class="title-row"><h1>Incident Response Case Board</h1><span class="sample-marker">[SAMPLE TELEMETRY]</span></div>' +
      '<p class="page-lead">Coordinate containment playbooks, update case lifecycle stages, and record station responder notes.</p>' +
      '</div>' +
      '<a href="#triage" class="btn">Promote Alerts from Triage</a>' +
      '</header>';

    if (state.telemetryState !== 'sample') {
      main.innerHTML = headHtml + renderTelemetryStateOverride('incidents') + '</div>';
      return;
    }

    main.innerHTML =
      headHtml +
      '<div id="incidents-tabs-zone"></div>' +
      '<div id="incidents-board-zone"></div>' +
      '</div>';

    updateIncidentsDynamic();
  }

  function updateIncidentsDynamic() {
    var tabsZone = document.getElementById('incidents-tabs-zone');
    var boardZone = document.getElementById('incidents-board-zone');
    if (!tabsZone || !boardZone) return;

    var stages = [
      { key: 'all', label: 'All Stages (' + state.incidents.length + ')' },
      { key: 'open', label: 'Open' },
      { key: 'containment', label: 'Containment' },
      { key: 'eradicated', label: 'Eradicated' },
      { key: 'closed', label: 'Closed' }
    ];

    tabsZone.innerHTML =
      '<section class="panel status-bar" aria-label="Filter incidents by lifecycle stage">' +
      '<div class="status-tabs" role="group" aria-label="Incident stage filters">' +
      stages
        .map(function (s) {
          var active = state.incidentStatusFilter === s.key;
          return (
            '<button type="button" class="btn btn-compact' +
            (active ? ' btn-primary' : '') +
            '" data-action="set-incident-filter" data-stage="' +
            s.key +
            '" aria-pressed="' +
            String(active) +
            '">' +
            escapeHtml(s.label) +
            '</button>'
          );
        })
        .join('') +
      '</div>' +
      '</section>';

    var filtered = state.incidents.filter(function (inc) {
      return state.incidentStatusFilter === 'all' || inc.status === state.incidentStatusFilter;
    });

    if (filtered.length === 0) {
      boardZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">No cases in "' +
        escapeHtml(formatIncidentStatus(state.incidentStatusFilter)) +
        '" stage</h2>' +
        '<p class="state-desc">Switch back to All Stages to view active and historical response cases.</p>' +
        '<button type="button" class="btn btn-primary" data-action="set-incident-filter" data-stage="all">Show All Cases</button>' +
        '</section>';
      return;
    }

    var current =
      filtered.find(function (i) {
        return i.id === state.selectedIncidentId;
      }) || filtered[0];

    var cardsHtml = filtered
      .map(function (inc) {
        var doneCount = inc.playbook.filter(function (t) {
          return t.completed;
        }).length;
        var isCur = current.id === inc.id;
        return (
          '<button type="button" class="panel case-card-btn' +
          (isCur ? ' case-card-active' : '') +
          '" data-action="select-incident" data-inc-id="' +
          escapeHtml(inc.id) +
          '"' +
          (isCur ? ' aria-current="true"' : '') +
          '>' +
          '<div class="case-card-top">' +
          '<span class="mono case-id">' +
          escapeHtml(inc.id) +
          '</span>' +
          renderSeverityBadge(inc.severity) +
          '<span class="status-tag">' +
          escapeHtml(formatIncidentStatus(inc.status)) +
          '</span>' +
          '</div>' +
          '<strong class="case-card-title">' +
          escapeHtml(inc.title) +
          '</strong>' +
          '<div class="case-card-foot mono"><span>Owner: ' +
          escapeHtml(inc.ownerStation) +
          '</span><span>Playbook: ' +
          doneCount +
          '/' +
          inc.playbook.length +
          '</span></div>' +
          '</button>'
        );
      })
      .join('');

    var curDone = current.playbook.filter(function (t) {
      return t.completed;
    }).length;

    var playbookHtml = current.playbook
      .map(function (task) {
        var chkId = 'chk-' + task.id;
        return (
          '<li class="playbook-item">' +
          '<label class="playbook-label" for="' +
          escapeHtml(chkId) +
          '">' +
          '<input id="' +
          escapeHtml(chkId) +
          '" type="checkbox" class="playbook-check" data-action="toggle-playbook" data-inc-id="' +
          escapeHtml(current.id) +
          '" data-task-id="' +
          escapeHtml(task.id) +
          '"' +
          (task.completed ? ' checked' : '') +
          '>' +
          '<span class="' +
          (task.completed ? 'task-done' : '') +
          '">' +
          escapeHtml(task.label) +
          '</span>' +
          '</label>' +
          '</li>'
        );
      })
      .join('');

    var notesHtml = current.notes
      .map(function (n) {
        return (
          '<li class="note-entry">' +
          '<div class="note-meta mono"><span class="note-station">' +
          escapeHtml(n.authorStation) +
          '</span><span>' +
          escapeHtml(n.timestampUtc) +
          '</span></div>' +
          '<p class="note-text">' +
          escapeHtml(n.body) +
          '</p>' +
          '</li>'
        );
      })
      .join('');

    boardZone.innerHTML =
      '<div class="case-layout">' +
      '<section class="case-list" aria-label="Incident cases">' +
      cardsHtml +
      '</section>' +
      '<section class="panel case-workspace" aria-labelledby="case-detail-heading">' +
      '<div class="panel-header">' +
      '<div>' +
      '<h2 id="case-detail-heading" class="section-heading"><span class="panel-index">CASE</span><span class="mono">' +
      escapeHtml(current.id) +
      '</span>: ' +
      escapeHtml(current.title) +
      '</h2>' +
      '<p class="case-opened mono">Opened ' +
      escapeHtml(current.openedUtc) +
      ' · Assigned station ' +
      escapeHtml(current.ownerStation) +
      '</p>' +
      '</div>' +
      '<div class="field-group stage-picker">' +
      '<label class="field-label" for="case-stage-select">Lifecycle stage</label>' +
      '<select id="case-stage-select" class="field-select" data-inc-id="' +
      escapeHtml(current.id) +
      '">' +
      '<option value="open"' +
      (current.status === 'open' ? ' selected' : '') +
      '>Open</option>' +
      '<option value="containment"' +
      (current.status === 'containment' ? ' selected' : '') +
      '>Containment</option>' +
      '<option value="eradicated"' +
      (current.status === 'eradicated' ? ' selected' : '') +
      '>Eradicated</option>' +
      '<option value="closed"' +
      (current.status === 'closed' ? ' selected' : '') +
      '>Closed</option>' +
      '</select>' +
      '</div>' +
      '</div>' +
      '<div class="case-body">' +
      '<p class="case-summary">' +
      escapeHtml(current.summary) +
      '</p>' +
      '<div class="meta-chips">' +
      current.affectedAssets
        .map(function (a) {
          return '<span class="status-tag mono">Host: ' + escapeHtml(a) + '</span>';
        })
        .join('') +
      current.linkedAlertIds
        .map(function (aid) {
          return '<span class="status-tag mono">Alert: ' + escapeHtml(aid) + '</span>';
        })
        .join('') +
      '</div>' +
      '<div>' +
      '<h3 class="sub-heading">Containment &amp; Eradication Playbook (' +
      curDone +
      '/' +
      current.playbook.length +
      ' completed)</h3>' +
      '<ul class="playbook-list">' +
      playbookHtml +
      '</ul>' +
      '</div>' +
      '<div>' +
      '<h3 class="sub-heading">Responder Timeline Notes (' +
      current.notes.length +
      ')</h3>' +
      '<form id="incident-note-form" class="note-form" data-inc-id="' +
      escapeHtml(current.id) +
      '" novalidate>' +
      (state.noteError
        ? '<div class="form-error" role="alert">' + escapeHtml(state.noteError) + '</div>'
        : '') +
      '<div class="note-form-row">' +
      '<div class="field-group">' +
      '<label class="field-label" for="responder-station">Station ID</label>' +
      '<select id="responder-station" class="field-select mono">' +
      '<option value="[SOC-T1]"' +
      (state.noteAuthor === '[SOC-T1]' ? ' selected' : '') +
      '>[SOC-T1]</option>' +
      '<option value="[SOC-T2]"' +
      (state.noteAuthor === '[SOC-T2]' ? ' selected' : '') +
      '>[SOC-T2]</option>' +
      '<option value="[IR-LEAD]"' +
      (state.noteAuthor === '[IR-LEAD]' ? ' selected' : '') +
      '>[IR-LEAD]</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="responder-note-input">Investigation finding or containment update</label>' +
      '<input id="responder-note-input" type="text" class="field-input" placeholder="Record verified IOC, firewall rule ID, or containment result..." value="' +
      escapeHtml(state.noteDraft) +
      '">' +
      '</div>' +
      '<button type="submit" class="btn btn-primary">Append Note</button>' +
      '</div>' +
      '</form>' +
      '<ul class="notes-list">' +
      notesHtml +
      '</ul>' +
      '</div>' +
      '</div>' +
      '</section>' +
      '</div>';
  }

  function renderCurrentView(forceRemount) {
    syncShellChrome();
    updateDocumentTitle();
    var main = document.getElementById('main-workspace');
    if (!main) return;

    var needsMount =
      forceRemount ||
      state.mountedRoute !== state.route ||
      state.mountedTelemetryState !== state.telemetryState;

    if (needsMount) {
      state.mountedRoute = state.route;
      state.mountedTelemetryState = state.telemetryState;
      if (state.route === 'triage') {
        mountTriageScaffold(main);
      } else if (state.route === 'logs') {
        mountLogsScaffold(main);
      } else if (state.route === 'rules') {
        mountRulesScaffold(main);
      } else if (state.route === 'incidents') {
        mountIncidentsScaffold(main);
      }
      return;
    }

    if (state.telemetryState === 'sample') {
      if (state.route === 'triage') updateTriageDynamic();
      else if (state.route === 'logs') updateLogsDynamic();
      else if (state.route === 'rules') updateRulesDynamic();
      else if (state.route === 'incidents') updateIncidentsDynamic();
    }
  }

  // Rule creation modal actions
  function openRuleModal(triggerEl) {
    state.ruleModalOpen = true;
    state.lastModalTrigger = triggerEl || document.activeElement;
    var backdrop = document.getElementById('rule-modal-backdrop');
    var errBox = document.getElementById('rule-form-error');
    if (errBox) {
      errBox.hidden = true;
      errBox.textContent = '';
    }
    if (backdrop) {
      backdrop.hidden = false;
    }
    var nameInput = document.getElementById('new-rule-name');
    if (nameInput) {
      nameInput.focus();
    }
  }

  function closeRuleModal() {
    state.ruleModalOpen = false;
    var backdrop = document.getElementById('rule-modal-backdrop');
    var errBox = document.getElementById('rule-form-error');
    if (backdrop) backdrop.hidden = true;
    if (errBox) {
      errBox.hidden = true;
      errBox.textContent = '';
    }
    if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === 'function') {
      state.lastModalTrigger.focus();
    }
  }

  function handleRuleFormSubmit(ev) {
    ev.preventDefault();
    var nameEl = document.getElementById('new-rule-name');
    var sevEl = document.getElementById('new-rule-sev');
    var tacticEl = document.getElementById('new-rule-tactic');
    var techEl = document.getElementById('new-rule-tech');
    var srcEl = document.getElementById('new-rule-source');
    var threshEl = document.getElementById('new-rule-threshold');
    var winEl = document.getElementById('new-rule-window');
    var yamlEl = document.getElementById('new-rule-yaml');
    var errBox = document.getElementById('rule-form-error');

    var name = nameEl ? nameEl.value.trim() : '';
    var tech = techEl ? techEl.value.trim() : '';
    var src = srcEl ? srcEl.value.trim() : '';

    if (!name) {
      if (errBox) {
        errBox.textContent = 'Enter a descriptive detection rule name before saving.';
        errBox.hidden = false;
      }
      return;
    }
    if (!/^T\d{4}(\.\d{3})?$/i.test(tech)) {
      if (errBox) {
        errBox.textContent = 'Enter a valid MITRE technique ID such as T1059 or T1059.001.';
        errBox.hidden = false;
      }
      return;
    }
    if (!src) {
      if (errBox) {
        errBox.textContent = 'Specify the collector log source (for example: linux / auditd).';
        errBox.hidden = false;
      }
      return;
    }

    var threshold = Math.max(1, parseInt(threshEl ? threshEl.value : '5', 10) || 1);
    var windowMins = Math.max(1, parseInt(winEl ? winEl.value : '10', 10) || 5);
    var yamlText = yamlEl && yamlEl.value.trim()
      ? yamlEl.value.trim()
      : 'title: ' +
      name +
      '\nlogsource:\n  service: ' +
      src +
      '\ndetection:\n  condition: selection | count() > ' +
      threshold;

    var newRule = {
      id: 'RUL-' + (101 + state.rules.length),
      name: name,
      severity: sevEl ? sevEl.value : 'high',
      mitreTactic: tacticEl ? tacticEl.value : 'Credential Access',
      mitreTechniqueId: tech.toUpperCase(),
      logSource: src,
      enabled: true,
      thresholdCount: threshold,
      windowMinutes: windowMins,
      hits24h: 0,
      falsePositiveNote: 'Custom rule added in current session [SAMPLE TELEMETRY].',
      sigmaYaml: yamlText
    };

    state.rules = [newRule].concat(state.rules);
    state.expandedRuleId = newRule.id;

    if (nameEl) nameEl.value = '';
    if (techEl) techEl.value = '';
    if (srcEl) srcEl.value = '';
    if (yamlEl) yamlEl.value = '';

    closeRuleModal();
    if (state.telemetryState !== 'sample') {
      state.telemetryState = 'sample';
    }
    announce('Created and enabled detection rule ' + newRule.id + '.');
    renderCurrentView(true);
  }

  function promoteAlertToIncident(alertId) {
    var alert = state.alerts.find(function (a) {
      return a.id === alertId;
    });
    if (!alert) return;
    if (alert.linkedIncidentId) {
      state.selectedIncidentId = alert.linkedIncidentId;
      announce('Alert ' + alert.id + ' is already linked to ' + alert.linkedIncidentId + '.');
      navigateTo('incidents');
      return;
    }
    var newIncId = 'INC-' + (311 + state.incidents.length);
    var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    var created = {
      id: newIncId,
      title: alert.title + ' (' + alert.affectedHost + ')',
      severity: alert.severity,
      status: 'open',
      ownerStation: '[SOC-T1]',
      openedUtc: nowUtc,
      affectedAssets: [alert.affectedHost],
      linkedAlertIds: [alert.id],
      summary:
        'Promoted from ' +
        alert.id +
        ' (' +
        alert.mitreTechniqueId +
        ' ' +
        alert.mitreTechniqueName +
        ') from source ' +
        alert.sourceIp +
        ' [SAMPLE TELEMETRY].',
      playbook: [
        { id: newIncId + '-pb1', label: 'Validate raw telemetry for ' + alert.affectedHost, completed: true },
        {
          id: newIncId + '-pb2',
          label: 'Contain source ' + alert.sourceIp + ' or isolate endpoint',
          completed: alert.hostIsolated
        },
        { id: newIncId + '-pb3', label: 'Document root-cause indicators and close case', completed: false }
      ],
      notes: [
        {
          id: newIncId + '-nt1',
          timestampUtc: nowUtc,
          authorStation: '[SOC-T1]',
          body: 'Case created from triage queue for alert ' + alert.id + '.'
        }
      ]
    };

    state.incidents = [created].concat(state.incidents);
    alert.disposition = 'escalated';
    alert.linkedIncidentId = newIncId;
    announce('Promoted ' + alert.id + ' to incident case ' + newIncId + '.');
    renderCurrentView(false);
  }

  function exportFilteredLogsJson() {
    var rows = getFilteredLogs();
    var blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'warden-sample-logs-' + rows.length + '.json';
    a.click();
    URL.revokeObjectURL(url);
    announce('Exported ' + rows.length + ' log entries as JSON.');
  }

  function bindEvents() {
    window.addEventListener('hashchange', function () {
      state.route = parseRouteFromHash();
      setMobileMenu(false, false);
      renderCurrentView(true);
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') {
        if (state.ruleModalOpen) {
          closeRuleModal();
        } else if (state.mobileMenuOpen) {
          setMobileMenu(false, true);
        } else if (state.mobileInspectorOpen) {
          state.mobileInspectorOpen = false;
          updateTriageDynamic();
        }
      }
    });

    var themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var next = state.theme === 'dark' ? 'light' : 'dark';
        applyTheme(next, true);
        announce(
          'Theme switched to ' +
          (next === 'dark' ? 'Solid Slate Dark' : 'Solid Stone Light') +
          ' mode.'
        );
      });
    }

    var feedSelect = document.getElementById('telemetry-feed-mode');
    if (feedSelect) {
      feedSelect.addEventListener('change', function (ev) {
        setTelemetryState(ev.target.value);
      });
    }

    var collapseBtn = document.getElementById('rail-collapse-btn');
    if (collapseBtn) {
      collapseBtn.addEventListener('click', function () {
        state.sidebarCollapsed = !state.sidebarCollapsed;
        syncShellChrome();
      });
    }

    var mobileBtn = document.getElementById('mobile-menu-btn');
    var mobileClose = document.getElementById('mobile-menu-close');
    var mobileScrim = document.getElementById('mobile-scrim');
    if (mobileBtn) {
      mobileBtn.addEventListener('click', function () {
        setMobileMenu(!state.mobileMenuOpen, false);
      });
    }
    if (mobileClose) {
      mobileClose.addEventListener('click', function () {
        setMobileMenu(false, true);
      });
    }
    if (mobileScrim) {
      mobileScrim.addEventListener('click', function () {
        setMobileMenu(false, true);
      });
    }

    var toastDismiss = document.getElementById('toast-dismiss-btn');
    if (toastDismiss) {
      toastDismiss.addEventListener('click', clearToast);
    }

    var ruleBackdrop = document.getElementById('rule-modal-backdrop');
    var cancelTop = document.getElementById('rule-modal-cancel-top');
    var cancelBottom = document.getElementById('rule-modal-cancel-bottom');
    var ruleForm = document.getElementById('create-rule-form');
    if (ruleBackdrop) {
      ruleBackdrop.addEventListener('click', function (ev) {
        if (ev.target === ruleBackdrop) closeRuleModal();
      });
    }
    if (cancelTop) cancelTop.addEventListener('click', closeRuleModal);
    if (cancelBottom) cancelBottom.addEventListener('click', closeRuleModal);
    if (ruleForm) ruleForm.addEventListener('submit', handleRuleFormSubmit);

    var main = document.getElementById('main-workspace');
    if (!main) return;

    // Delegated click handler inside workspace
    main.addEventListener('click', function (ev) {
      var target = ev.target.closest('[data-action]');
      if (!target) return;
      var action = target.getAttribute('data-action');

      if (action === 'restore-sample') {
        setTelemetryState('sample');
      } else if (action === 'focus-urgent') {
        state.triageDisposition = 'unacknowledged';
        state.triageSeverity = 'all';
        state.selectedHour = null;
        state.triageSearch = '';
        announce('Filtered queue to unacknowledged alerts.');
        updateTriageDynamic();
      } else if (action === 'toggle-hour') {
        var hr = target.getAttribute('data-hour');
        if (state.selectedHour === hr) {
          state.selectedHour = null;
          announce('Cleared hourly filter ' + hr + ' UTC.');
        } else {
          state.selectedHour = hr;
          announce('Filtered triage queue to ' + hr + ' UTC window.');
        }
        updateTriageDynamic();
      } else if (action === 'reset-triage-filters') {
        state.triageSearch = '';
        state.triageSeverity = 'all';
        state.triageDisposition = 'all';
        state.selectedHour = null;
        var sInput = document.getElementById('triage-search');
        if (sInput) sInput.value = '';
        announce('Cleared all triage filters.');
        updateTriageDynamic();
      } else if (action === 'select-alert') {
        state.selectedAlertId = target.getAttribute('data-alert-id');
        state.mobileInspectorOpen = true;
        updateTriageDynamic();
      } else if (action === 'close-inspector') {
        state.mobileInspectorOpen = false;
        updateTriageDynamic();
      } else if (action === 'set-disposition') {
        var aid = target.getAttribute('data-alert-id');
        var disp = target.getAttribute('data-disposition');
        state.alerts.forEach(function (a) {
          if (a.id === aid) a.disposition = disp;
        });
        announce('Alert ' + aid + ' marked as ' + disp + '.');
        syncShellChrome();
        updateTriageDynamic();
      } else if (action === 'toggle-isolation') {
        var isoAid = target.getAttribute('data-alert-id');
        var found = state.alerts.find(function (a) {
          return a.id === isoAid;
        });
        if (found) {
          var nextIso = !found.hostIsolated;
          state.alerts.forEach(function (a) {
            if (a.affectedHost === found.affectedHost) a.hostIsolated = nextIso;
          });
          announce(
            nextIso
              ? 'Network containment isolation enabled on ' + found.affectedHost + '.'
              : 'Network containment isolation lifted on ' + found.affectedHost + '.'
          );
          updateTriageDynamic();
        }
      } else if (action === 'promote-incident') {
        promoteAlertToIncident(target.getAttribute('data-alert-id'));
      } else if (action === 'pivot-logs') {
        state.logSearchQuery = target.getAttribute('data-query') || '';
        state.mobileInspectorOpen = false;
        announce('Pivoted Log Stream to "' + state.logSearchQuery + '".');
        navigateTo('logs');
      } else if (action === 'toggle-live-tail') {
        toggleLiveTail();
      } else if (action === 'export-logs') {
        exportFilteredLogsJson();
      } else if (action === 'quick-log-search') {
        state.logSearchQuery = target.getAttribute('data-term') || '';
        var lInput = document.getElementById('log-query-input');
        if (lInput) lInput.value = state.logSearchQuery;
        announce('Filtered log stream by "' + state.logSearchQuery + '".');
        updateLogsDynamic();
      } else if (action === 'reset-log-filters') {
        state.logSearchQuery = '';
        state.logFacility = 'all';
        state.logAction = 'all';
        state.logSeverity = 'all';
        var lInputReset = document.getElementById('log-query-input');
        if (lInputReset) lInputReset.value = '';
        announce('Cleared all log stream filters.');
        updateLogsDynamic();
      } else if (action === 'toggle-log-expand') {
        var lid = target.getAttribute('data-log-id');
        state.expandedLogId = state.expandedLogId === lid ? null : lid;
        updateLogsDynamic();
      } else if (action === 'open-rule-modal') {
        openRuleModal(target);
      } else if (action === 'select-tactic') {
        var tac = target.getAttribute('data-tactic');
        state.ruleTactic = state.ruleTactic === tac ? 'all' : tac;
        updateRulesDynamic();
      } else if (action === 'clear-tactic') {
        state.ruleTactic = 'all';
        updateRulesDynamic();
      } else if (action === 'reset-rule-filters') {
        state.ruleTactic = 'all';
        state.ruleSearch = '';
        var rInputReset = document.getElementById('rule-search-input');
        if (rInputReset) rInputReset.value = '';
        updateRulesDynamic();
      } else if (action === 'toggle-rule') {
        var rid = target.getAttribute('data-rule-id');
        var nextEnabled = false;
        state.rules.forEach(function (r) {
          if (r.id === rid) {
            r.enabled = !r.enabled;
            nextEnabled = r.enabled;
          }
        });
        announce('Detection rule ' + rid + ' ' + (nextEnabled ? 'enabled' : 'disabled') + '.');
        syncShellChrome();
        updateRulesDynamic();
      } else if (action === 'toggle-rule-yaml') {
        var yid = target.getAttribute('data-rule-id');
        state.expandedRuleId = state.expandedRuleId === yid ? null : yid;
        updateRulesDynamic();
      } else if (action === 'set-incident-filter') {
        state.incidentStatusFilter = target.getAttribute('data-stage') || 'all';
        updateIncidentsDynamic();
      } else if (action === 'select-incident') {
        state.selectedIncidentId = target.getAttribute('data-inc-id');
        state.noteError = '';
        updateIncidentsDynamic();
      }
    });

    // Delegated input & change handlers (preserves focus in search inputs)
    main.addEventListener('input', function (ev) {
      var id = ev.target.id;
      if (id === 'triage-search') {
        state.triageSearch = ev.target.value;
        updateTriageDynamic();
      } else if (id === 'log-query-input') {
        state.logSearchQuery = ev.target.value;
        updateLogsDynamic();
      } else if (id === 'rule-search-input') {
        state.ruleSearch = ev.target.value;
        updateRulesDynamic();
      } else if (id === 'responder-note-input') {
        state.noteDraft = ev.target.value;
      }
    });

    main.addEventListener('change', function (ev) {
      var el = ev.target;
      if (el.id === 'triage-severity') {
        state.triageSeverity = el.value;
        updateTriageDynamic();
      } else if (el.id === 'triage-disposition') {
        state.triageDisposition = el.value;
        updateTriageDynamic();
      } else if (el.id === 'log-facility') {
        state.logFacility = el.value;
        updateLogsDynamic();
      } else if (el.id === 'log-action') {
        state.logAction = el.value;
        updateLogsDynamic();
      } else if (el.id === 'log-severity') {
        state.logSeverity = el.value;
        updateLogsDynamic();
      } else if (el.id === 'case-stage-select') {
        var incId = el.getAttribute('data-inc-id');
        state.incidents.forEach(function (inc) {
          if (inc.id === incId) inc.status = el.value;
        });
        announce('Incident ' + incId + ' status updated to ' + el.value + '.');
        syncShellChrome();
        updateIncidentsDynamic();
      } else if (el.id === 'responder-station') {
        state.noteAuthor = el.value;
      } else if (el.getAttribute('data-action') === 'toggle-playbook') {
        var pbIncId = el.getAttribute('data-inc-id');
        var pbTaskId = el.getAttribute('data-task-id');
        state.incidents.forEach(function (inc) {
          if (inc.id === pbIncId) {
            inc.playbook.forEach(function (t) {
              if (t.id === pbTaskId) t.completed = el.checked;
            });
          }
        });
        updateIncidentsDynamic();
      }
    });

    main.addEventListener('submit', function (ev) {
      if (ev.target && ev.target.id === 'incident-note-form') {
        ev.preventDefault();
        var incId = ev.target.getAttribute('data-inc-id');
        var trimmed = state.noteDraft.trim();
        if (!trimmed) {
          state.noteError = 'Write an investigation note before submitting.';
          updateIncidentsDynamic();
          return;
        }
        state.noteError = '';
        var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        state.incidents.forEach(function (inc) {
          if (inc.id === incId) {
            inc.notes = [
              {
                id: 'NT-' + Date.now(),
                timestampUtc: nowUtc,
                authorStation: state.noteAuthor,
                body: trimmed
              }
            ].concat(inc.notes);
          }
        });
        state.noteDraft = '';
        announce('Added responder note to ' + incId + '.');
        updateIncidentsDynamic();
      }
    });
  }

  function syncRuntimeBranding() {
    var brandEl = document.getElementById('brand-app-name');
    var footerMeta = document.getElementById('footer-env-meta');
    if (brandEl) {
      brandEl.textContent = state.runtimeConfig.appName;
    }
    if (footerMeta) {
      footerMeta.textContent =
        state.runtimeConfig.appName +
        ' SOC Workspace · ENV: ' +
        state.runtimeConfig.environment +
        ' · Retention: ' +
        state.runtimeConfig.retentionWindow;
    }
    updateDocumentTitle();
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
          appName: cfg.appName || '[WARDEN]',
          environment: cfg.environment || 'development',
          defaultTheme: cfg.defaultTheme === 'dark' ? 'dark' : 'light',
          liveTailIntervalMs: Number(cfg.liveTailIntervalMs) || 2500,
          retentionWindow: cfg.retentionWindow || '12h',
          upstreamConfigured: Boolean(cfg.upstreamConfigured)
        };
        if (!state.hasExplicitThemePref) {
          applyTheme(state.runtimeConfig.defaultTheme, false);
        }
        syncRuntimeBranding();
      })
      .catch(function () {
        // Keep standalone defaults when running without server.js.
      });
  }

  function init() {
    state.route = parseRouteFromHash();
    applyTheme(state.theme, false);
    syncRuntimeBranding();
    bindEvents();
    renderCurrentView(true);
    loadRuntimeConfig();
  }

  window.WardenSIEM = {
    init: init,
    getState: function () {
      return state;
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
