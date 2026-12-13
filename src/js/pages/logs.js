// Halaman Catatan aktivitas: tabel event, filter, dan rincian per baris.
'use strict';

function stopLiveTail() {
  if (state.liveTimerId !== null) {
    window.clearInterval(state.liveTimerId);
    state.liveTimerId = null;
  }
  state.liveTailRunning = false;
}

function toggleLiveTail() {
  if (state.liveTailRunning) {
    stopLiveTail();
    announce('Pemantauan langsung dijeda.');
  } else {
    if (state.telemetryState !== 'sample') {
      state.telemetryState = 'sample';
    }
    var intervalMs = state.runtimeConfig.liveTailIntervalMs || 2500;
    var secs = (intervalMs / 1000).toFixed(1).replace(/\.0$/, '');
    state.liveTailRunning = true;
    // Mode langsung membaca data asli dari server, bukan membuat log contoh.
    state.liveTimerId = window.setInterval(pollLiveTelemetryFeed, intervalMs);
    announce('Pemantauan langsung aktif (data diperbarui dari server setiap ' + secs + ' detik).');
  }
  renderCurrentView(false);
}

var LOG_SOURCE_LABEL = {
  'zenprimax-app': 'Aplikasi ZenPrimax',
  vercel: 'Vercel',
  'siem-console': 'Konsol WARDEN',
  docker: 'Container',
  auth: 'Login (auth)',
  edr: 'Perangkat (edr)',
  dns: 'DNS',
  firewall: 'Firewall',
  'k8s-audit': 'Cluster (k8s)'
};

var LOG_EVENT_LABEL = {
  AUTH_SUCCESS: 'Login berhasil',
  AUTH_FAIL: 'Login gagal',
  LOGOUT: 'Logout',
  PASSWORD_RESET_REQUEST: 'Minta reset sandi',
  CREDENTIAL_CHANGE: 'Ganti kredensial',
  SUBSCRIPTION_ACTIVE: 'Langganan aktif',
  SUBSCRIPTION_CHANGE: 'Ubah langganan',
  TRANSACTION: 'Transaksi',
  REFUND_REQUEST: 'Minta refund',
  WARRANTY_CLAIM: 'Klaim garansi',
  ORDER_VIEW: 'Lihat pesanan',
  HTTP_REQUEST: 'Request HTTP',
  FIREWALL_BLOCK: 'Diblokir firewall',
  RESPONSE_ACTION: 'Tindakan respons',
  EXEC: 'Jalankan program',
  DENY: 'Diblokir',
  QUERY: 'Cek DNS',
  ALLOW: 'Diizinkan'
};

var LOG_PAGE_SIZE = 100;

var logParseCache = {};

function logSourceLabel(fac) {
  return LOG_SOURCE_LABEL[fac] || fac || '-';
}

function logEventLabel(act) {
  return LOG_EVENT_LABEL[act] || String(act || '-').replace(/_/g, ' ').toLowerCase();
}

// Ambil field asli event dari rawSyslog (JSON) supaya kolom IP, akun, dan rute akurat.
function parseLogEntry(entry) {
  var cached = logParseCache[entry.id];
  if (cached) return cached;
  var ev = null;
  try {
    var raw = JSON.parse(entry.rawSyslog || '');
    if (raw && typeof raw === 'object') ev = raw;
  } catch (_err) {
    ev = null;
  }
  var p;
  if (ev && ev.eventType) {
    var route = ev.route || '';
    var m = ev.eventType === 'RESPONSE_ACTION' ? /^([a-z_]+):(.+)$/.exec(route) : null;
    if (m) route = (AUDIT_ACTION_LABEL['response.' + m[1]] || m[1]) + ': ' + m[2];
    p = {
      structured: true,
      ip: ev.clientIp || '',
      user: ev.username || '',
      method: ev.method || '',
      route: route,
      status: ev.statusCode === null || ev.statusCode === undefined ? null : Number(ev.statusCode),
      userAgent: ev.userAgent || '',
      deviceId: ev.deviceId || '',
      orderId: ev.orderId || '',
      amount: ev.amount,
      sessionId: ev.sessionId || '',
      wafAction: ev.wafAction || '',
      eventId: ev.id || '',
      receivedUtc: ev.receivedUtc || '',
      extra: ev.extra && typeof ev.extra === 'object' ? ev.extra : {},
      pretty: JSON.stringify(ev, null, 2)
    };
  } else {
    // Log container atau sumber lain tanpa struktur event
    p = {
      structured: false,
      ip: entry.sourceIp && entry.sourceIp !== '-' ? entry.sourceIp : '',
      user: '',
      method: '',
      route: entry.host || '',
      status: null,
      userAgent: '',
      deviceId: '',
      orderId: '',
      amount: null,
      sessionId: '',
      wafAction: '',
      eventId: '',
      receivedUtc: '',
      extra: {},
      pretty: entry.rawSyslog || ''
    };
  }
  p.search = [
    entry.id, entry.summary, entry.facility, entry.action, logEventLabel(entry.action),
    p.ip, p.user, p.route, p.method, p.status, p.orderId, p.deviceId, entry.host
  ].join(' ').toLowerCase();
  logParseCache[entry.id] = p;
  return p;
}

function getFilteredLogs() {
  var q = state.logSearchQuery.trim().toLowerCase();
  return state.logs.filter(function (entry) {
    if (state.logFacility !== 'all' && entry.facility !== state.logFacility) return false;
    if (state.logAction !== 'all' && entry.action !== state.logAction) return false;
    if (state.logSeverity !== 'all' && entry.severity !== state.logSeverity) return false;
    if (!q) return true;
    return parseLogEntry(entry).search.indexOf(q) !== -1;
  });
}

function mountLogsScaffold(main) {
  var headHtml =
    '<div class="page-stack">' +
    '<header class="page-head">' +
    '<div>' +
    '<h1>Catatan aktivitas</h1>' +
    '<p class="page-lead">Setiap kejadian yang masuk dari aplikasi ZenPrimax, Vercel, dan konsol WARDEN. Klik satu baris untuk melihat rincian dan data mentahnya.</p>' +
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
    '<section class="logs-filter" aria-label="Saring catatan aktivitas">' +
    '<div class="field-group logs-filter-search">' +
    '<label class="field-label" for="log-query-input">Cari</label>' +
    '<input id="log-query-input" type="search" class="field-input" placeholder="IP, akun, rute, atau ID pesanan" value="' +
    escapeHtml(state.logSearchQuery) +
    '">' +
    '</div>' +
    '<div class="field-group">' +
    '<label class="field-label" for="log-facility">Sumber</label>' +
    '<select id="log-facility" class="field-select"></select>' +
    '</div>' +
    '<div class="field-group">' +
    '<label class="field-label" for="log-action">Jenis kejadian</label>' +
    '<select id="log-action" class="field-select"></select>' +
    '</div>' +
    '<div class="field-group">' +
    '<label class="field-label" for="log-severity">Bahaya</label>' +
    '<select id="log-severity" class="field-select">' +
    '<option value="all">Semua tingkat</option>' +
    '<option value="critical">Kritis</option>' +
    '<option value="high">Tinggi</option>' +
    '<option value="medium">Sedang</option>' +
    '<option value="low">Rendah</option>' +
    '</select>' +
    '</div>' +
    '<div id="logs-pivots-zone" class="logs-pivots"></div>' +
    '</section>' +
    '<div id="logs-results-zone"></div>' +
    '<section class="panel discovery-panel" aria-label="Container Discovery">' +
    '<div class="discovery-head">' +
    '<h2 class="section-heading">Container di server</h2>' +
    '<span class="sample-marker mono" id="docker-discovery-status">' +
    (state.dockerCollectorActive ? 'Socket aktif, ' + (state.discoveredContainers || []).length + ' container' : 'Mode lokal') +
    '</span>' +
    '</div>' +
    '<div id="docker-discovery-body">' +
    renderDiscoveredContainersHtml() +
    '</div>' +
    '</section>' +
    '</div>';

  var sEl = document.getElementById('log-severity');
  if (sEl) sEl.value = state.logSeverity;
  state.logLimit = LOG_PAGE_SIZE;

  updateLogsDynamic();
}

async function extractTextFromPdf(arrayBuffer) {
  var bytes = new Uint8Array(arrayBuffer);
  var raw = new TextDecoder('latin1').decode(bytes);
  var chunks = [raw];

  if (typeof DecompressionStream === 'function') {
    var streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    var match;
    while ((match = streamRe.exec(raw)) !== null) {
      var body = match[1];
      var buf = new Uint8Array(body.length);
      for (var i = 0; i < body.length; i++) buf[i] = body.charCodeAt(i) & 0xff;
      var algos = ['deflate', 'deflate-raw'];
      for (var a = 0; a < algos.length; a++) {
        try {
          var ds = new DecompressionStream(algos[a]);
          var writer = ds.writable.getWriter();
          writer.write(buf);
          writer.close();
          var decompressed = await new Response(ds.readable).text();
          chunks.push(decompressed);
          break;
        } catch (_e) {
          // Coba algoritma berikutnya
        }
      }
    }
  }

  var lines = [];
  chunks.forEach(function (chunk) {
    var tjRe = /\(([^()]*)\)\s*Tj/g;
    var m;
    while ((m = tjRe.exec(chunk)) !== null) {
      var txt = m[1].replace(/\\([()\\])/g, '$1').trim();
      if (txt) lines.push(txt);
    }
    var arrRe = /\[([^\]]+)\]\s*TJ/g;
    while ((m = arrRe.exec(chunk)) !== null) {
      var parts = [];
      var innerRe = /\(([^()]*)\)/g;
      var im;
      while ((im = innerRe.exec(m[1])) !== null) {
        parts.push(im[1].replace(/\\([()\\])/g, '$1'));
      }
      var joined = parts.join('').trim();
      if (joined) lines.push(joined);
    }
  });

  if (lines.length === 0) {
    chunks.forEach(function (chunk) {
      var asciiRe = /[A-Za-z0-9_./:@?-]{6,}/g;
      var am;
      while ((am = asciiRe.exec(chunk)) !== null) {
        if (!/^(endobj|endstream|stream|flatedecode|mediabox|fontdescriptor)$/i.test(am[0])) {
          lines.push(am[0]);
        }
      }
    });
  }

  return lines.join('\n');
}

function parseVercelPdfText(text, fileName) {
  var logs = [];
  var logRe = /(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s+\d{1,2}\s+(\d{2}:\d{2}:\d{2})(?:\s*\.\d+)?\s+(\d{3})\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s\n]+)/gi;
  var m;
  var idx = 1;
  while ((m = logRe.exec(text)) !== null) {
    var status = Number(m[2]);
    var method = m[3].toUpperCase();
    var target = m[4];
    var lvl = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';
    logs.push({
      id: 'PDF-' + idx++,
      timestamp: new Date().toISOString(),
      service: target.split('/')[0] || fileName,
      level: lvl,
      statusCode: status,
      message: method + ' ' + target,
      isAnomaly: status >= 500
    });
  }
  if (logs.length > 0) return logs;

  var rawLines = text
    .split(/\r?\n/)
    .map(function (l) {
      return l.trim();
    })
    .filter(function (l) {
      return l.length > 2;
    });
  return rawLines.slice(0, 500).map(function (line, i) {
    var isErr = /denied|error|fail|ddos|mitigation|404|500|504/i.test(line);
    var isWarn = !isErr && /warn|challenged|rate limited|\/\.env/i.test(line);
    return {
      id: 'PDF-' + (i + 1),
      timestamp: new Date().toISOString(),
      service: fileName,
      level: isErr ? 'error' : isWarn ? 'warn' : 'info',
      message: line,
      isAnomaly: isErr
    };
  });
}

async function importExternalLogFile(file) {
  var ext = state.externalLogs;
  ext.error = '';
  try {
    var parsedLogs = [];
    if (String(file.name || '').toLowerCase().endsWith('.pdf')) {
      var pdfText = await extractTextFromPdf(await file.arrayBuffer());
      if (!pdfText.trim()) {
        throw new Error('Teks tidak dapat diekstrak dari PDF ini.');
      }
      parsedLogs = parseVercelPdfText(pdfText, file.name);
    } else {
      var text = await file.text();
    var trimmed = text.trim();
    if (!trimmed) {
      throw new Error('File kosong.');
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        var json = JSON.parse(trimmed);
        if (Array.isArray(json)) {
          parsedLogs = json;
        } else if (json && Array.isArray(json.logs)) {
          parsedLogs = json.logs;
        } else if (json && typeof json === 'object') {
          parsedLogs = [json];
        }
      } catch (_jsonErr) {
        // Jika bukan satu JSON utuh, coba parse per baris (NDJSON / JSONL)
        parsedLogs = [];
      }
    }

    if (parsedLogs.length === 0) {
      var lines = trimmed.split(/\r?\n/).filter(function (l) {
        return l.trim().length > 0;
      });
      parsedLogs = lines.map(function (line, idx) {
        try {
          var obj = JSON.parse(line);
          if (obj && typeof obj === 'object') return obj;
        } catch (_e) {
          // Baris teks biasa (.log / .txt)
        }
        return {
          id: 'FILE-' + (idx + 1),
          timestamp: new Date().toISOString(),
          service: file.name,
          level: /error|fail|exception/i.test(line) ? 'error' : /warn/i.test(line) ? 'warn' : 'info',
          message: line
        };
      });
    }
    }

    parsedLogs = parsedLogs.map(normalizeExternalLogItem);
    var summary = { total: parsedLogs.length, info: 0, warn: 0, error: 0, anomalies: 0 };
    parsedLogs.forEach(function (item) {
      var lvl = String(item.level || 'info').toLowerCase();
      if (lvl === 'error') summary.error += 1;
      else if (lvl === 'warn') summary.warn += 1;
      else summary.info += 1;
      if (item.isAnomaly) summary.anomalies += 1;
    });

    ext.sourceUrl = 'File: ' + file.name;
    ext.generatedAt = new Date().toISOString();
    ext.windowMinutes = null;
    ext.summary = summary;
    ext.logs = parsedLogs;
    ext.expandedLogId = null;
    ext.serviceFilter = 'all';
    announce('Berhasil mengimpor ' + parsedLogs.length + ' log dari ' + file.name + '.');
  } catch (err) {
    ext.error = 'Gagal membaca file: ' + (err && err.message ? err.message : 'Format tidak valid');
  }
  refreshExternalLogsPanel();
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
    (state.liveTailRunning ? 'Jeda pantau langsung' : 'Pantau langsung') +
    '</button>' +
    '<button type="button" class="btn" data-action="export-logs"' +
    disabledAttr +
    '>Unduh JSON (' +
    fmtNum(filtered.length) +
    ')</button>';
}

// Isi pilihan select dari data yang benar-benar ada, hanya kalau daftarnya berubah.
function syncLogSelect(id, values, labelFn, allLabel, current) {
  var el = document.getElementById(id);
  if (!el) return;
  var sig = values.join('|');
  if (el.getAttribute('data-sig') !== sig) {
    el.innerHTML =
      '<option value="all">' + allLabel + '</option>' +
      values.map(function (v) {
        return '<option value="' + escapeHtml(v) + '">' + escapeHtml(labelFn(v)) + '</option>';
      }).join('');
    el.setAttribute('data-sig', sig);
  }
  if (el.value !== current) el.value = values.indexOf(current) !== -1 ? current : 'all';
}

function logStatusChip(status) {
  if (status === null || status === undefined || isNaN(status)) return '';
  var cls = status >= 500 ? 's5' : status >= 400 ? 's4' : status >= 300 ? 's3' : 's2';
  return '<span class="http-status ' + cls + '">' + status + '</span>';
}

function renderLogRow(entry) {
  var p = parseLogEntry(entry);
  var expanded = state.expandedLogId === entry.id;
  var detailId = 'logd-' + entry.id;
  var reqCell = p.route
    ? '<span class="log-req">' +
      (p.method ? '<span class="log-method">' + escapeHtml(p.method) + '</span>' : '') +
      '<span class="mono log-route" title="' + escapeHtml(p.route) + '">' + escapeHtml(p.route) + '</span>' +
      logStatusChip(p.status) +
      '</span>'
    : '<span class="log-none">-</span>';

  var row =
    '<tr class="log-row sev-row-' + escapeHtml(entry.severity) + (expanded ? ' is-open' : '') + '">' +
    '<td class="lc-toggle">' +
    '<button type="button" class="log-toggle" data-action="toggle-log-expand" data-log-id="' + escapeHtml(entry.id) +
    '" aria-expanded="' + String(expanded) + '" aria-controls="' + escapeHtml(detailId) +
    '" aria-label="' + (expanded ? 'Tutup' : 'Buka') + ' rincian ' + escapeHtml(logEventLabel(entry.action)) + ' pukul ' +
    escapeHtml(formatWib(entry.timestampUtc, { timeOnly: true, seconds: true })) + '">' +
    '<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><path d="M4 2.5 7.5 6 4 9.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
    '</button></td>' +
    '<td class="lc-time"><span class="log-clock">' + escapeHtml(formatWib(entry.timestampUtc, { timeOnly: true, seconds: true })) + '</span></td>' +
    '<td class="lc-sev">' + renderSeverityBadge(entry.severity) + '</td>' +
    '<td class="lc-event"><span class="log-event">' + escapeHtml(logEventLabel(entry.action)) + '</span>' +
    '<span class="log-src">' + escapeHtml(logSourceLabel(entry.facility)) + '</span></td>' +
    '<td class="lc-ip">' + (p.ip ? '<span class="mono">' + escapeHtml(p.ip) + '</span>' : '<span class="log-none">-</span>') + '</td>' +
    '<td class="lc-user">' + (p.user ? '<span class="mono log-user" title="' + escapeHtml(p.user) + '">' + escapeHtml(p.user) + '</span>' : '<span class="log-none">-</span>') + '</td>' +
    '<td class="lc-req">' + reqCell + '</td>' +
    '</tr>';

  if (!expanded) return row;

  var facts = [
    ['Waktu', formatWib(entry.timestampUtc, { weekday: true, year: true, seconds: true }) + ' WIB'],
    ['Waktu UTC', entry.timestampUtc],
    ['ID catatan', entry.id],
    ['Sumber', logSourceLabel(entry.facility) + ' (' + entry.facility + ')'],
    ['Jenis kejadian', logEventLabel(entry.action) + ' (' + entry.action + ')']
  ];
  if (p.ip) facts.push(['IP klien', p.ip]);
  if (p.user) facts.push(['Akun', p.user]);
  if (p.route) facts.push(['Rute', (p.method ? p.method + ' ' : '') + p.route + (p.status !== null ? ', status ' + p.status : '')]);
  if (p.orderId) facts.push(['Pesanan', p.orderId]);
  if (p.amount !== null && p.amount !== undefined && p.amount !== '') facts.push(['Nominal', 'Rp ' + fmtNum(Number(p.amount))]);
  if (p.deviceId) facts.push(['Perangkat', p.deviceId]);
  if (p.wafAction) facts.push(['Keputusan firewall', p.wafAction]);
  if (p.userAgent) facts.push(['User agent', p.userAgent]);

  var monoKeys = { 'Waktu UTC': 1, 'ID catatan': 1, 'IP klien': 1, Akun: 1, Rute: 1, Pesanan: 1, Perangkat: 1, 'User agent': 1 };

  var pivots = '';
  if (p.ip) {
    pivots += '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' + escapeHtml(p.ip) + '">Semua catatan dari IP ini</button>';
  }
  if (p.user) {
    pivots += '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' + escapeHtml(p.user) + '">Semua catatan akun ini</button>';
  }
  pivots += '<button type="button" class="btn btn-compact" data-action="promote-log-incident" data-log-id="' + escapeHtml(entry.id) + '">Buat kasus dari catatan ini</button>';

  return (
    row +
    '<tr class="log-detail-row" id="' + escapeHtml(detailId) + '"><td colspan="7">' +
    '<div class="log-detail2">' +
    '<p class="log-detail-summary">' + escapeHtml(entry.summary) + '</p>' +
    '<dl class="log-facts">' +
    facts.map(function (f) {
      return '<div><dt>' + f[0] + '</dt><dd' + (monoKeys[f[0]] ? ' class="mono"' : '') + '>' + escapeHtml(f[1]) + '</dd></div>';
    }).join('') +
    '</dl>' +
    '<details class="tech-details">' +
    '<summary class="tech-summary">Data mentah</summary>' +
    '<div class="tech-details-body"><pre class="raw-syslog mono">' + escapeHtml(p.pretty) + '</pre></div>' +
    '</details>' +
    '<div class="detail-pivots">' + pivots + '</div>' +
    '</div>' +
    '</td></tr>'
  );
}

function updateLogsDynamic() {
  if (Object.keys(logParseCache).length > 3000) logParseCache = {};
  var filtered = getFilteredLogs();
  updateLogsHeaderActions(filtered);

  var pivotsZone = document.getElementById('logs-pivots-zone');
  var resultsZone = document.getElementById('logs-results-zone');
  if (!pivotsZone || !resultsZone) return;

  var qInput = document.getElementById('log-query-input');
  if (qInput && document.activeElement !== qInput && qInput.value !== state.logSearchQuery) {
    qInput.value = state.logSearchQuery;
  }

  var facs = {};
  var acts = {};
  state.logs.forEach(function (e) {
    facs[e.facility] = 1;
    acts[e.action] = 1;
  });
  syncLogSelect('log-facility', Object.keys(facs).sort(), logSourceLabel, 'Semua sumber', state.logFacility);
  syncLogSelect('log-action', Object.keys(acts).sort(function (a, b) {
    return logEventLabel(a).localeCompare(logEventLabel(b), 'id');
  }), logEventLabel, 'Semua jenis', state.logAction);
  var sEl = document.getElementById('log-severity');
  if (sEl && sEl.value !== state.logSeverity) sEl.value = state.logSeverity;

  var hasFilters =
    state.logSearchQuery.trim().length > 0 ||
    state.logFacility !== 'all' ||
    state.logAction !== 'all' ||
    state.logSeverity !== 'all';

  var containers = state.discoveredContainers || [];
  var currentQuery = state.logSearchQuery.trim();
  var pivotHtml = '';
  if (containers.length) {
    pivotHtml +=
      '<span class="pivot-caption">Container:</span>' +
      containers.map(function (c) {
        var isActive = currentQuery === c.name;
        return (
          '<button type="button" class="chip-btn' + (isActive ? ' is-active' : '') +
          '" data-action="toggle-container-filter" data-term="' + escapeHtml(c.name) +
          '" aria-pressed="' + String(isActive) + '"><span class="mono">' + escapeHtml(c.name) + '</span></button>'
        );
      }).join('');
  }
  if (hasFilters) {
    pivotHtml +=
      '<span class="logs-filter-count">' + fmtNum(filtered.length) + ' dari ' + fmtNum(state.logs.length) + ' catatan cocok</span>' +
      '<button type="button" class="btn btn-compact btn-text" data-action="reset-log-filters">Hapus filter</button>';
  }
  pivotsZone.innerHTML = pivotHtml;
  pivotsZone.hidden = !pivotHtml;

  if (filtered.length === 0) {
    resultsZone.innerHTML =
      '<section class="state-panel">' +
      '<h2 class="state-title">Tidak ada catatan yang cocok</h2>' +
      '<p class="state-desc">Coba kata kunci lain atau hapus filter untuk melihat semua catatan.</p>' +
      '<button type="button" class="btn btn-primary" data-action="reset-log-filters">Hapus filter</button>' +
      '</section>';
    return;
  }

  var limit = state.logLimit || LOG_PAGE_SIZE;
  var shown = filtered.slice(0, limit);
  var rows = '';
  var lastDay = '';
  shown.forEach(function (entry) {
    var dayKey = wibDateKey(Date.parse(entry.timestampUtc));
    if (dayKey !== lastDay) {
      lastDay = dayKey;
      rows +=
        '<tr class="log-day-row"><th colspan="7" scope="colgroup">' +
        escapeHtml(formatWib(entry.timestampUtc, { weekday: true, year: true, dateOnly: true })) +
        '</th></tr>';
    }
    rows += renderLogRow(entry);
  });

  var newest = state.logs.length ? state.logs[0].timestampUtc : null;
  resultsZone.innerHTML =
    '<section class="panel logs-panel" aria-labelledby="logs-table-title">' +
    '<div class="logs-panel-head">' +
    '<h2 id="logs-table-title" class="section-heading">' +
    (hasFilters ? fmtNum(filtered.length) + ' catatan cocok' : fmtNum(filtered.length) + ' catatan terbaru') +
    '</h2>' +
    '<span class="logs-live' + (state.liveTailRunning ? ' is-live' : '') + '">' +
    (state.liveTailRunning ? '<span class="live-dot" aria-hidden="true"></span>Diperbarui tiap 2,5 detik' : 'Pantau langsung sedang dijeda') +
    (newest ? '. Terakhir masuk ' + escapeHtml(formatAgo(newest)) : '') +
    '</span>' +
    '</div>' +
    '<div class="logs-table-wrap">' +
    '<table class="logs-table">' +
    '<colgroup><col class="c-tg"><col class="c-time"><col class="c-sev"><col class="c-event"><col class="c-ip"><col class="c-user"><col class="c-req"></colgroup>' +
    '<thead><tr>' +
    '<th scope="col"><span class="sr-only">Rincian</span></th>' +
    '<th scope="col">Waktu (WIB)</th>' +
    '<th scope="col">Bahaya</th>' +
    '<th scope="col">Kejadian</th>' +
    '<th scope="col">IP klien</th>' +
    '<th scope="col">Akun</th>' +
    '<th scope="col">Permintaan</th>' +
    '</tr></thead>' +
    '<tbody>' + rows + '</tbody>' +
    '</table>' +
    '</div>' +
    (filtered.length > limit
      ? '<div class="logs-more"><span>Menampilkan ' + fmtNum(limit) + ' dari ' + fmtNum(filtered.length) + ' catatan</span>' +
        '<button type="button" class="btn btn-compact" data-action="logs-show-more">Tampilkan ' + LOG_PAGE_SIZE + ' lagi</button></div>'
      : '') +
    '</section>';
}

function analyzeLiveLog(entry) {
  var text = String((entry.summary || '') + ' ' + (entry.rawSyslog || '')).toLowerCase();
  var action = String(entry.action || '').toUpperCase();

  if (action === 'BRUTE_FORCE_BLOCKED' || action === 'AUTH_FAIL' || /brute.?force|invalid_grant|401\b/.test(text)) {
    return {
      category: 'Brute Force / Percobaan Paksa Login',
      ruleId: 'RUL-109',
      mitreId: 'T1110.001',
      whatHappened: 'Terdeteksi kegagalan autentikasi berulang atau pemblokiran brute force pada ' + entry.host + '.',
      recommendation: 'Periksa IP pengirim (' + entry.sourceIp + '), verifikasi apakah percobaan login sah, atau buat Kasus Insiden jika berulang.'
    };
  }
  if (action === 'AUTH_SUCCESS_VPN' || /vpn|proxy|tor\b/.test(text)) {
    return {
      category: 'Akses via VPN / Proxy Anonim',
      ruleId: 'RUL-125',
      mitreId: 'T1090.003',
      whatHappened: 'Koneksi login terdeteksi berasal dari exit node VPN atau jaringan proxy anonim.',
      recommendation: 'Konfirmasi apakah operator menggunakan VPN korporat yang sah; jika tidak, cabut sesi dan isolasi akun.'
    };
  }
  if (/(union\s+select|'\s*or\s*1=1|\/etc\/passwd|<script>)/.test(text)) {
    return {
      category: 'Indikasi Injeksi Web / Eksploitasi',
      ruleId: 'RUL-110',
      mitreId: 'T1190',
      whatHappened: 'Payload log mengandung pola SQL Injection, Command Injection, atau XSS.',
      recommendation: 'Segera eskalasi ke Kasus Insiden dan blokir IP sumber (' + entry.sourceIp + ') di firewall/WAF.'
    };
  }
  if (/(acme|certificate|tls|ssl)/.test(text) && /(unable|error|failed|cannot)/.test(text)) {
    return {
      category: 'Gangguan Sertifikat TLS / ACME',
      ruleId: 'SYS-TLS',
      mitreId: 'T1498',
      whatHappened: 'Reverse proxy gagal memperbarui atau memvalidasi sertifikat SSL/TLS untuk domain terkait.',
      recommendation: 'Periksa record DNS domain dan pastikan port 80/443 dapat diakses oleh challenge ACME.'
    };
  }
  if (entry.severity === 'critical' || entry.severity === 'high' || /(fatal|panic|error|exception|500\b|502\b|503\b)/.test(text)) {
    return {
      category: 'Anomali / Error Layanan Container',
      ruleId: 'SYS-ERR',
      mitreId: 'T1499',
      whatHappened: 'Container ' + entry.host + ' mencatat pesan error atau kegagalan layanan tingkat tinggi.',
      recommendation: 'Periksa log lengkap container ' + entry.host + ', resource CPU/RAM, atau eskalasi ke Kasus Insiden.'
    };
  }
  return {
    category: 'Aktivitas Operasional Normal',
    ruleId: 'INFO',
    mitreId: '-',
    whatHappened: 'Log operasional rutin dari ' + entry.host + ' tanpa pola serangan yang cocok.',
    recommendation: 'Tidak perlu tindakan darurat; tetap pantau jika frekuensi meningkat.'
  };
}

function promoteLogToIncident(logId) {
  var entry = state.logs.find(function (l) {
    return l.id === logId;
  });
  if (!entry) return;
  var analysis = analyzeLiveLog(entry);
  var newIncId = 'INC-' + (311 + state.incidents.length);
  var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  var created = {
    id: newIncId,
    title: analysis.category + ' (' + entry.host + ')',
    severity: entry.severity || 'medium',
    status: 'open',
    ownerStation: '[SOC-T1]',
    openedUtc: nowUtc,
    affectedAssets: [entry.host],
    linkedAlertIds: [],
    summary: analysis.whatHappened + ' Catatan: ' + entry.summary + ' (' + entry.id + ').',
    playbook: [
      { id: newIncId + '-pb1', label: 'Periksa detail log pada container ' + entry.host, completed: true },
      { id: newIncId + '-pb2', label: 'Tindak lanjuti: ' + analysis.recommendation, completed: false },
      { id: newIncId + '-pb3', label: 'Catat akar masalah dan tutup kasus jika selesai', completed: false }
    ],
    notes: [
      {
        id: newIncId + '-nt1',
        timestampUtc: nowUtc,
        authorStation: '[SOC-T1]',
        body: 'Kasus insiden dibuat langsung dari log ' + entry.id + ' (' + entry.host + ').'
      }
    ]
  };

  state.incidents = [created].concat(state.incidents);
  state.selectedIncidentId = newIncId;
  persistIncident(created);
  announce('Kasus insiden ' + newIncId + ' dibuat dari log ' + entry.id + '.');
  syncShellChrome();
  navigateTo('incidents');
}

function exportFilteredLogsJson() {
  var rows = getFilteredLogs();
  var blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = 'warden-catatan-aktivitas-' + rows.length + '.json';
  a.click();
  URL.revokeObjectURL(url);
  announce('Berhasil mengunduh ' + rows.length + ' catatan aktivitas dalam format JSON.');
}

function renderDiscoveredContainersHtml() {
  var list = Array.isArray(state.discoveredContainers) ? state.discoveredContainers : [];
  if (!state.dockerCollectorActive) {
    return '<p class="page-lead" style="padding:12px 16px;margin:0;">Belum ada container terdeteksi (mode lokal).</p>';
  }
  if (list.length === 0) {
    return '<p class="page-lead" style="padding:12px 16px;margin:0;">Belum ada container terdeteksi di host Docker.</p>';
  }
  var rows = list
    .map(function (c) {
      var shortImage = String(c.image || 'unknown').split('@sha256:')[0];
      var isRunning = String(c.state || '').toLowerCase() === 'running';
      var isStreaming = c.streaming === 'active';
      return (
        '<tr>' +
        '<td class="mono discovery-id">' + escapeHtml(c.id) + '</td>' +
        '<td class="discovery-name" title="' + escapeHtml(c.name) + '"><strong>' + escapeHtml(c.name) + '</strong></td>' +
        '<td class="mono discovery-image" title="' + escapeHtml(c.image) + '">' + escapeHtml(shortImage) + '</td>' +
        '<td class="discovery-nowrap"><span class="discovery-pill ' + (isRunning ? 'is-ok' : 'is-warn') + '">' + escapeHtml(c.state) + '</span></td>' +
        '<td class="discovery-nowrap"><span class="discovery-pill ' + (isStreaming ? 'is-stream' : 'is-muted') + '">' + escapeHtml(c.streaming || 'idle') + '</span></td>' +
        '<td class="discovery-nowrap"><button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
        escapeHtml(c.name) +
        '">Lihat Log</button></td>' +
        '</tr>'
      );
    })
    .join('');
  return (
    '<div class="table-wrap"><table class="data-table discovery-table"><thead><tr>' +
    '<th>ID</th><th>Nama Container</th><th>Image</th><th>Status</th><th>Stream</th><th>Aksi</th>' +
    '</tr></thead><tbody>' +
    rows +
    '</tbody></table></div>'
  );
}

function extLogApiRequest(path, options) {
  return window.fetch(path, Object.assign({ credentials: 'same-origin' }, options || {})).then(async function (res) {
    var data = {};
    try {
      data = await res.json();
    } catch (_err) {
      data = {};
    }
    if (!res.ok) {
      throw new Error((data && data.error) || 'HTTP ' + res.status);
    }
    return data;
  });
}

function mountExternalLogsScaffold(container) {
  container.innerHTML =
    '<div class="page-stack">' +
    '<div class="page-header">' +
    '<div class="page-header-text">' +
    '<h1 class="page-title">Log API Eksternal</h1>' +
    '<p class="page-lead">Baca log dari endpoint API eksternal atau impor file log (.json, .ndjson, .log, .txt).</p>' +
    '</div>' +
    '</div>' +
    '<section class="panel external-logs-panel" id="external-logs-panel" aria-label="Pembaca Log API Eksternal">' +
    renderExternalLogsPanelHtml() +
    '</section>' +
    '</div>';
  bindExternalLogsEvents();
  if (!state.externalLogs.sourcesLoaded) {
    loadExternalLogSources();
  }
}

function stopExternalLogsLive() {
  if (state.externalLogs.liveTimerId !== null) {
    window.clearInterval(state.externalLogs.liveTimerId);
    state.externalLogs.liveTimerId = null;
  }
  state.externalLogs.live = false;
}

function toggleExternalLogsLive() {
  if (state.externalLogs.live) {
    stopExternalLogsLive();
    announce('Auto-refresh log eksternal dimatikan.');
    refreshExternalLogsPanel();
    return;
  }
  var targetUrl = String(state.externalLogs.url || '').trim();
  if (!targetUrl) {
    state.externalLogs.error = 'Masukkan URL API log terlebih dahulu sebelum mengaktifkan Live.';
    refreshExternalLogsPanel();
    return;
  }
  state.externalLogs.live = true;
  fetchExternalLogs();
  state.externalLogs.liveTimerId = window.setInterval(function () {
    if (state.route === 'external-logs' && state.externalLogs.live && !state.externalLogs.loading) {
      fetchExternalLogs();
    }
  }, state.externalLogs.intervalMs || 5000);
  announce('Auto-refresh log eksternal aktif setiap 5 detik.');
  refreshExternalLogsPanel();
}

function normalizeExternalLogItem(item) {
  if (!item || typeof item !== 'object') return item;
  var ts = item.timestamp;
  if (typeof ts === 'number' || (/^\d{10,13}$/.test(String(ts || '')))) {
    var num = Number(ts);
    ts = new Date(num < 1e12 ? num * 1000 : num).toISOString();
  }
  var proxy = item.proxy && typeof item.proxy === 'object' ? item.proxy : null;
  var lvl = String(item.level || 'info').toLowerCase();
  var status = item.statusCode !== undefined && item.statusCode !== null
    ? item.statusCode
    : proxy && proxy.statusCode !== undefined
      ? proxy.statusCode
      : null;
  var msg = item.message || (proxy ? ((proxy.method || '') + ' ' + (proxy.path || '')).trim() : '') || item.path || '-';
  return Object.assign({}, item, {
    timestamp: ts || '',
    service: item.service || item.source || item.host || '-',
    level: lvl,
    statusCode: status,
    clientIp: item.clientIp || item.ip || (proxy && proxy.clientIp) || '-',
    message: msg,
    isAnomaly: Boolean(item.isAnomaly) || Number(status) >= 500 || lvl === 'error'
  });
}

function refreshExternalLogsPanel() {
  var panel = document.getElementById('external-logs-panel');
  if (!panel) return;
  panel.innerHTML = renderExternalLogsPanelHtml();
  bindExternalLogsEvents();
}

async function loadExternalLogSources() {
  state.externalLogs.sourcesLoaded = true;
  try {
    var res = await extLogApiRequest('/api/external-logs/sources');
    if (res && Array.isArray(res.sources)) {
      state.externalLogs.sources = res.sources;
      refreshExternalLogsPanel();
    }
  } catch (_err) {
    // Abaikan jika gagal memuat daftar sumber tersimpan
  }
}

async function extractTextFromPdf(arrayBuffer) {
  var bytes = new Uint8Array(arrayBuffer);
  var raw = new TextDecoder('latin1').decode(bytes);
  var chunks = [raw];

  if (typeof DecompressionStream === 'function') {
    var streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    var match;
    while ((match = streamRe.exec(raw)) !== null) {
      var body = match[1];
      var buf = new Uint8Array(body.length);
      for (var i = 0; i < body.length; i++) buf[i] = body.charCodeAt(i) & 0xff;
      var algos = ['deflate', 'deflate-raw'];
      for (var a = 0; a < algos.length; a++) {
        try {
          var ds = new DecompressionStream(algos[a]);
          var writer = ds.writable.getWriter();
          writer.write(buf);
          writer.close();
          var decompressed = await new Response(ds.readable).text();
          chunks.push(decompressed);
          break;
        } catch (_e) {
          // Coba algoritma berikutnya
        }
      }
    }
  }

  var lines = [];
  chunks.forEach(function (chunk) {
    var tjRe = /\(([^()]*)\)\s*Tj/g;
    var m;
    while ((m = tjRe.exec(chunk)) !== null) {
      var txt = m[1].replace(/\\([()\\])/g, '$1').trim();
      if (txt) lines.push(txt);
    }
    var arrRe = /\[([^\]]+)\]\s*TJ/g;
    while ((m = arrRe.exec(chunk)) !== null) {
      var parts = [];
      var innerRe = /\(([^()]*)\)/g;
      var im;
      while ((im = innerRe.exec(m[1])) !== null) {
        parts.push(im[1].replace(/\\([()\\])/g, '$1'));
      }
      var joined = parts.join('').trim();
      if (joined) lines.push(joined);
    }
  });

  if (lines.length === 0) {
    chunks.forEach(function (chunk) {
      var asciiRe = /[A-Za-z0-9_./:@?-]{6,}/g;
      var am;
      while ((am = asciiRe.exec(chunk)) !== null) {
        if (!/^(endobj|endstream|stream|flatedecode|mediabox|fontdescriptor)$/i.test(am[0])) {
          lines.push(am[0]);
        }
      }
    });
  }

  return lines.join('\n');
}

function parseVercelPdfText(text, fileName) {
  var logs = [];
  var logRe = /(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s+\d{1,2}\s+(\d{2}:\d{2}:\d{2})(?:\s*\.\d+)?\s+(\d{3})\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s\n]+)/gi;
  var m;
  var idx = 1;
  while ((m = logRe.exec(text)) !== null) {
    var status = Number(m[2]);
    var method = m[3].toUpperCase();
    var target = m[4];
    var lvl = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';
    logs.push({
      id: 'PDF-' + idx++,
      timestamp: new Date().toISOString(),
      service: target.split('/')[0] || fileName,
      level: lvl,
      statusCode: status,
      message: method + ' ' + target,
      isAnomaly: status >= 500
    });
  }
  if (logs.length > 0) return logs;

  var rawLines = text
    .split(/\r?\n/)
    .map(function (l) {
      return l.trim();
    })
    .filter(function (l) {
      return l.length > 2;
    });
  return rawLines.slice(0, 500).map(function (line, i) {
    var isErr = /denied|error|fail|ddos|mitigation|404|500|504/i.test(line);
    var isWarn = !isErr && /warn|challenged|rate limited|\/\.env/i.test(line);
    return {
      id: 'PDF-' + (i + 1),
      timestamp: new Date().toISOString(),
      service: fileName,
      level: isErr ? 'error' : isWarn ? 'warn' : 'info',
      message: line,
      isAnomaly: isErr
    };
  });
}

async function importExternalLogFile(file) {
  var ext = state.externalLogs;
  ext.error = '';
  try {
    var parsedLogs = [];
    if (String(file.name || '').toLowerCase().endsWith('.pdf')) {
      var pdfText = await extractTextFromPdf(await file.arrayBuffer());
      if (!pdfText.trim()) {
        throw new Error('Teks tidak dapat diekstrak dari PDF ini.');
      }
      parsedLogs = parseVercelPdfText(pdfText, file.name);
    } else {
      var text = await file.text();
    var trimmed = text.trim();
    if (!trimmed) {
      throw new Error('File kosong.');
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        var json = JSON.parse(trimmed);
        if (Array.isArray(json)) {
          parsedLogs = json;
        } else if (json && Array.isArray(json.logs)) {
          parsedLogs = json.logs;
        } else if (json && typeof json === 'object') {
          parsedLogs = [json];
        }
      } catch (_jsonErr) {
        // Jika bukan satu JSON utuh, coba parse per baris (NDJSON / JSONL)
        parsedLogs = [];
      }
    }

    if (parsedLogs.length === 0) {
      var lines = trimmed.split(/\r?\n/).filter(function (l) {
        return l.trim().length > 0;
      });
      parsedLogs = lines.map(function (line, idx) {
        try {
          var obj = JSON.parse(line);
          if (obj && typeof obj === 'object') return obj;
        } catch (_e) {
          // Baris teks biasa (.log / .txt)
        }
        return {
          id: 'FILE-' + (idx + 1),
          timestamp: new Date().toISOString(),
          service: file.name,
          level: /error|fail|exception/i.test(line) ? 'error' : /warn/i.test(line) ? 'warn' : 'info',
          message: line
        };
      });
    }
    }

    parsedLogs = parsedLogs.map(normalizeExternalLogItem);
    var summary = { total: parsedLogs.length, info: 0, warn: 0, error: 0, anomalies: 0 };
    parsedLogs.forEach(function (item) {
      var lvl = String(item.level || 'info').toLowerCase();
      if (lvl === 'error') summary.error += 1;
      else if (lvl === 'warn') summary.warn += 1;
      else summary.info += 1;
      if (item.isAnomaly) summary.anomalies += 1;
    });

    ext.sourceUrl = 'File: ' + file.name;
    ext.generatedAt = new Date().toISOString();
    ext.windowMinutes = null;
    ext.summary = summary;
    ext.logs = parsedLogs;
    ext.expandedLogId = null;
    ext.serviceFilter = 'all';
    announce('Berhasil mengimpor ' + parsedLogs.length + ' log dari ' + file.name + '.');
  } catch (err) {
    ext.error = 'Gagal membaca file: ' + (err && err.message ? err.message : 'Format tidak valid');
  }
  refreshExternalLogsPanel();
}

async function fetchExternalLogs(overrideUrl) {
  var ext = state.externalLogs;
  var targetUrl = String(overrideUrl !== undefined ? overrideUrl : ext.url || '').trim();
  if (!targetUrl) {
    ext.error = 'Masukkan URL API log terlebih dahulu.';
    refreshExternalLogsPanel();
    return;
  }
  ext.url = targetUrl;
  ext.loading = true;
  ext.error = '';
  refreshExternalLogsPanel();

  try {
    var res = await extLogApiRequest('/api/external-logs/fetch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: targetUrl,
        save: Boolean(ext.saveUrl),
        name: ext.name
      })
    });
    ext.loading = false;
    ext.sourceUrl = res.sourceUrl || targetUrl;
    ext.generatedAt = res.generatedAt || '';
    ext.windowMinutes = res.windowMinutes || null;
    ext.summary = res.summary || null;
    ext.logs = Array.isArray(res.logs) ? res.logs.map(normalizeExternalLogItem) : [];
    if (Array.isArray(res.sources)) {
      ext.sources = res.sources;
    }
    announce('Berhasil membaca ' + ext.logs.length + ' log dari API eksternal.');
  } catch (err) {
    ext.loading = false;
    ext.error = err && err.message ? err.message : 'Gagal mengambil log dari API.';
  }
  refreshExternalLogsPanel();
}

async function deleteExternalLogSource(id) {
  try {
    var res = await extLogApiRequest('/api/external-logs/sources/' + encodeURIComponent(id), {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' }
    });
    if (res && Array.isArray(res.sources)) {
      state.externalLogs.sources = res.sources;
      refreshExternalLogsPanel();
    }
  } catch (err) {
    state.externalLogs.error = err && err.message ? err.message : 'Gagal menghapus URL tersimpan.';
    refreshExternalLogsPanel();
  }
}

async function extractTextFromPdf(arrayBuffer) {
  var bytes = new Uint8Array(arrayBuffer);
  var raw = new TextDecoder('latin1').decode(bytes);
  var chunks = [raw];

  if (typeof DecompressionStream === 'function') {
    var streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    var match;
    while ((match = streamRe.exec(raw)) !== null) {
      var body = match[1];
      var buf = new Uint8Array(body.length);
      for (var i = 0; i < body.length; i++) buf[i] = body.charCodeAt(i) & 0xff;
      var algos = ['deflate', 'deflate-raw'];
      for (var a = 0; a < algos.length; a++) {
        try {
          var ds = new DecompressionStream(algos[a]);
          var writer = ds.writable.getWriter();
          writer.write(buf);
          writer.close();
          var decompressed = await new Response(ds.readable).text();
          chunks.push(decompressed);
          break;
        } catch (_e) {
          // Coba algoritma berikutnya
        }
      }
    }
  }

  var lines = [];
  chunks.forEach(function (chunk) {
    var tjRe = /\(([^()]*)\)\s*Tj/g;
    var m;
    while ((m = tjRe.exec(chunk)) !== null) {
      var txt = m[1].replace(/\\([()\\])/g, '$1').trim();
      if (txt) lines.push(txt);
    }
    var arrRe = /\[([^\]]+)\]\s*TJ/g;
    while ((m = arrRe.exec(chunk)) !== null) {
      var parts = [];
      var innerRe = /\(([^()]*)\)/g;
      var im;
      while ((im = innerRe.exec(m[1])) !== null) {
        parts.push(im[1].replace(/\\([()\\])/g, '$1'));
      }
      var joined = parts.join('').trim();
      if (joined) lines.push(joined);
    }
  });

  if (lines.length === 0) {
    chunks.forEach(function (chunk) {
      var asciiRe = /[A-Za-z0-9_./:@?-]{6,}/g;
      var am;
      while ((am = asciiRe.exec(chunk)) !== null) {
        if (!/^(endobj|endstream|stream|flatedecode|mediabox|fontdescriptor)$/i.test(am[0])) {
          lines.push(am[0]);
        }
      }
    });
  }

  return lines.join('\n');
}

function parseVercelPdfText(text, fileName) {
  var logs = [];
  var logRe = /(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s+\d{1,2}\s+(\d{2}:\d{2}:\d{2})(?:\s*\.\d+)?\s+(\d{3})\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s\n]+)/gi;
  var m;
  var idx = 1;
  while ((m = logRe.exec(text)) !== null) {
    var status = Number(m[2]);
    var method = m[3].toUpperCase();
    var target = m[4];
    var lvl = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';
    logs.push({
      id: 'PDF-' + idx++,
      timestamp: new Date().toISOString(),
      service: target.split('/')[0] || fileName,
      level: lvl,
      statusCode: status,
      message: method + ' ' + target,
      isAnomaly: status >= 500
    });
  }
  if (logs.length > 0) return logs;

  var rawLines = text
    .split(/\r?\n/)
    .map(function (l) {
      return l.trim();
    })
    .filter(function (l) {
      return l.length > 2;
    });
  return rawLines.slice(0, 500).map(function (line, i) {
    var isErr = /denied|error|fail|ddos|mitigation|404|500|504/i.test(line);
    var isWarn = !isErr && /warn|challenged|rate limited|\/\.env/i.test(line);
    return {
      id: 'PDF-' + (i + 1),
      timestamp: new Date().toISOString(),
      service: fileName,
      level: isErr ? 'error' : isWarn ? 'warn' : 'info',
      message: line,
      isAnomaly: isErr
    };
  });
}

async function importExternalLogFile(file) {
  var ext = state.externalLogs;
  ext.error = '';
  try {
    var parsedLogs = [];
    if (String(file.name || '').toLowerCase().endsWith('.pdf')) {
      var pdfText = await extractTextFromPdf(await file.arrayBuffer());
      if (!pdfText.trim()) {
        throw new Error('Teks tidak dapat diekstrak dari PDF ini.');
      }
      parsedLogs = parseVercelPdfText(pdfText, file.name);
    } else {
      var text = await file.text();
    var trimmed = text.trim();
    if (!trimmed) {
      throw new Error('File kosong.');
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        var json = JSON.parse(trimmed);
        if (Array.isArray(json)) {
          parsedLogs = json;
        } else if (json && Array.isArray(json.logs)) {
          parsedLogs = json.logs;
        } else if (json && typeof json === 'object') {
          parsedLogs = [json];
        }
      } catch (_jsonErr) {
        // Jika bukan satu JSON utuh, coba parse per baris (NDJSON / JSONL)
        parsedLogs = [];
      }
    }

    if (parsedLogs.length === 0) {
      var lines = trimmed.split(/\r?\n/).filter(function (l) {
        return l.trim().length > 0;
      });
      parsedLogs = lines.map(function (line, idx) {
        try {
          var obj = JSON.parse(line);
          if (obj && typeof obj === 'object') return obj;
        } catch (_e) {
          // Baris teks biasa (.log / .txt)
        }
        return {
          id: 'FILE-' + (idx + 1),
          timestamp: new Date().toISOString(),
          service: file.name,
          level: /error|fail|exception/i.test(line) ? 'error' : /warn/i.test(line) ? 'warn' : 'info',
          message: line
        };
      });
    }
    }

    parsedLogs = parsedLogs.map(normalizeExternalLogItem);
    var summary = { total: parsedLogs.length, info: 0, warn: 0, error: 0, anomalies: 0 };
    parsedLogs.forEach(function (item) {
      var lvl = String(item.level || 'info').toLowerCase();
      if (lvl === 'error') summary.error += 1;
      else if (lvl === 'warn') summary.warn += 1;
      else summary.info += 1;
      if (item.isAnomaly) summary.anomalies += 1;
    });

    ext.sourceUrl = 'File: ' + file.name;
    ext.generatedAt = new Date().toISOString();
    ext.windowMinutes = null;
    ext.summary = summary;
    ext.logs = parsedLogs;
    ext.expandedLogId = null;
    ext.serviceFilter = 'all';
    announce('Berhasil mengimpor ' + parsedLogs.length + ' log dari ' + file.name + '.');
  } catch (err) {
    ext.error = 'Gagal membaca file: ' + (err && err.message ? err.message : 'Format tidak valid');
  }
  refreshExternalLogsPanel();
}

function renderExternalLogsPanelHtml() {
  var ext = state.externalLogs;
  var sourcesHtml = '';
  if (ext.sources && ext.sources.length > 0) {
    sourcesHtml =
      '<div class="ext-sources-bar">' +
      '<span class="pivot-caption">URL Tersimpan:</span>' +
      ext.sources
        .map(function (src) {
          var active = ext.sourceUrl === src.url ? ' is-active' : '';
          return (
            '<span class="ext-source-chip' + active + '">' +
            '<button type="button" class="ext-source-pick" data-ext-url="' + escapeHtml(src.url) + '" title="' + escapeHtml(src.url) + '">' +
            escapeHtml(src.name || src.url) +
            '</button>' +
            '<button type="button" class="ext-source-del" data-ext-del="' + escapeHtml(src.id) + '" aria-label="Hapus ' + escapeHtml(src.name || src.url) + '">&times;</button>' +
            '</span>'
          );
        })
        .join('') +
      '</div>';
  }

  var summaryHtml = '';
  if (ext.summary) {
    summaryHtml =
      '<div class="ext-summary-bar">' +
      '<span class="discovery-pill is-muted">Total: ' + escapeHtml(String(ext.summary.total ?? ext.logs.length)) + '</span>' +
      '<span class="discovery-pill is-ok">Info: ' + escapeHtml(String(ext.summary.info ?? 0)) + '</span>' +
      '<span class="discovery-pill is-warn">Warn: ' + escapeHtml(String(ext.summary.warn ?? 0)) + '</span>' +
      '<span class="discovery-pill is-error">Error: ' + escapeHtml(String(ext.summary.error ?? 0)) + '</span>' +
      '<span class="discovery-pill is-stream">Anomali: ' + escapeHtml(String(ext.summary.anomalies ?? 0)) + '</span>' +
      (ext.windowMinutes ? '<span class="sample-marker mono">Window: ' + escapeHtml(String(ext.windowMinutes)) + 'm</span>' : '') +
      '</div>';
  }

  var filtered = (ext.logs || []).filter(function (item) {
    if (ext.serviceFilter && ext.serviceFilter !== 'all' && String(item.service || '') !== ext.serviceFilter) {
      return false;
    }
    if (ext.levelFilter === 'anomaly') return Boolean(item.isAnomaly);
    if (ext.levelFilter !== 'all') return String(item.level || '').toLowerCase() === ext.levelFilter;
    return true;
  });

  var tableHtml = '';
  if (ext.logs && ext.logs.length > 0) {
    var rowsHtml = filtered
      .slice(0, 200)
      .map(function (item, idx) {
        var rowId = String(item.id || idx);
        var isExpanded = ext.expandedLogId === rowId;
        var lvl = String(item.level || 'info').toLowerCase();
        var isHigh = Boolean(item.isAnomaly) || lvl === 'error';
        var isMed = !isHigh && lvl === 'warn';
        var pillClass = isHigh ? 'is-error' : isMed ? 'is-warn' : 'is-ok';
        var severityText = isHigh ? 'Tinggi' : isMed ? 'Sedang' : 'Rendah';
        var wibTime = item.timestamp
          ? new Date(item.timestamp).toLocaleTimeString('id-ID', {
              timeZone: 'Asia/Jakarta',
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit'
            })
          : '-';
        var reqText =
          (item.statusCode !== undefined && item.statusCode !== null ? String(item.statusCode) : '-') +
          (item.durationMs !== undefined && item.durationMs !== null ? ' (' + item.durationMs + ' ms)' : '');
        var mainRow =
          '<tr class="ext-log-row' + (isExpanded ? ' is-expanded' : '') + '" data-ext-row="' + escapeHtml(rowId) + '">' +
          '<td><button type="button" class="log-toggle" data-ext-toggle="' + escapeHtml(rowId) + '" aria-expanded="' + (isExpanded ? 'true' : 'false') + '" aria-label="Rincian log">' +
          '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"></polyline></svg>' +
          '</button></td>' +
          '<td class="mono discovery-nowrap">' + escapeHtml(wibTime) + '</td>' +
          '<td><span class="discovery-pill ' + pillClass + '">' + severityText + '</span></td>' +
          '<td><div>' + escapeHtml(item.message || '-') + '</div><div class="sample-marker mono">' + escapeHtml(item.service || '-') + '</div></td>' +
          '<td class="mono">' + escapeHtml(item.clientIp || item.ip || '-') + '</td>' +
          '<td class="mono">' + escapeHtml(item.username || item.user || '-') + '</td>' +
          '<td class="mono discovery-nowrap">' + escapeHtml(reqText) + '</td>' +
          '</tr>';
        if (!isExpanded) return mainRow;

        var analysisText = item.isAnomaly
          ? 'Anomali terdeteksi (' + (item.anomalyType || 'Unknown') + ') pada service ' + (item.service || '-') + ': ' + (item.message || '-')
          : 'Aktivitas ' + lvl.toUpperCase() + ' pada service ' + (item.service || '-') + ': ' + (item.message || '-') + ' (status ' + (item.statusCode ?? '-') + ', ' + (item.durationMs ?? '-') + ' ms).';

        var detailRow =
          '<tr class="ext-log-detail-row"><td colspan="7">' +
          '<div class="ext-log-detail">' +
          '<p class="ext-analysis-summary">' + escapeHtml(analysisText) + '</p>' +
          '<div class="ext-detail-grid">' +
          '<div><span class="ext-detail-label">ID Log</span><span class="mono">' + escapeHtml(item.id || '-') + '</span></div>' +
          '<div><span class="ext-detail-label">Service</span><span class="mono">' + escapeHtml(item.service || '-') + '</span></div>' +
          '<div><span class="ext-detail-label">Timestamp UTC</span><span class="mono">' + escapeHtml(item.timestamp || '-') + '</span></div>' +
          '<div><span class="ext-detail-label">Status Code</span><span class="mono">' + escapeHtml(item.statusCode !== undefined && item.statusCode !== null ? String(item.statusCode) : '-') + '</span></div>' +
          '<div><span class="ext-detail-label">Durasi</span><span class="mono">' + escapeHtml(item.durationMs !== undefined && item.durationMs !== null ? item.durationMs + ' ms' : '-') + '</span></div>' +
          '<div><span class="ext-detail-label">Anomali</span><span>' + (item.isAnomaly ? 'Ya (' + escapeHtml(item.anomalyType || 'Unknown') + ')' : 'Tidak') + '</span></div>' +
          '</div>' +
          '<details class="ext-raw-details"><summary>Data mentah</summary><pre class="mono ext-raw-pre">' +
          escapeHtml(JSON.stringify(item, null, 2)) +
          '</pre></details>' +
          '<div class="ext-detail-actions">' +
          (item.service ? '<button type="button" class="btn btn-compact" data-ext-filter-service="' + escapeHtml(item.service) + '">Semua catatan service ini</button>' : '') +
          '<button type="button" class="btn btn-compact" data-ext-create-case="' + escapeHtml(rowId) + '">Buat kasus dari catatan ini</button>' +
          '</div>' +
          '</div>' +
          '</td></tr>';
        return mainRow + detailRow;
      })
      .join('');

    tableHtml =
      '<div class="ext-filter-row">' +
      '<label class="pivot-caption" for="ext-level-filter">Filter:</label>' +
      '<select id="ext-level-filter" class="select-input">' +
      '<option value="all"' + (ext.levelFilter === 'all' ? ' selected' : '') + '>Semua (' + ext.logs.length + ')</option>' +
      '<option value="info"' + (ext.levelFilter === 'info' ? ' selected' : '') + '>Info</option>' +
      '<option value="warn"' + (ext.levelFilter === 'warn' ? ' selected' : '') + '>Warn</option>' +
      '<option value="error"' + (ext.levelFilter === 'error' ? ' selected' : '') + '>Error</option>' +
      '<option value="anomaly"' + (ext.levelFilter === 'anomaly' ? ' selected' : '') + '>Anomali saja</option>' +
      '</select>' +
      (ext.serviceFilter && ext.serviceFilter !== 'all'
        ? '<button type="button" class="btn btn-compact" id="ext-clear-service-filter">Service: ' + escapeHtml(ext.serviceFilter) + ' &times;</button>'
        : '') +
      '</div>' +
      '<div class="table-wrap ext-logs-table-wrap"><table class="data-table discovery-table"><thead><tr>' +
      '<th>Rincian</th><th>Waktu (WIB)</th><th>Bahaya</th><th>Kejadian</th><th>IP klien</th><th>Akun</th><th>Permintaan</th>' +
      '</tr></thead><tbody>' +
      (rowsHtml || '<tr><td colspan="7" class="sample-marker">Tidak ada log untuk filter ini.</td></tr>') +
      '</tbody></table></div>';
  } else if (!ext.loading && !ext.error) {
    tableHtml = '<p class="empty-note">Masukkan URL API log (misalnya https://example.com/api/logs) lalu klik Ambil Log.</p>';
  }

  return (
    '<div class="discovery-head">' +
    '<h2 class="section-heading">Pembaca Log API Eksternal</h2>' +
    '<span class="sample-marker mono">' +
    (ext.sourceUrl ? 'Sumber: ' + escapeHtml(ext.sourceUrl) : 'Belum ada sumber dimuat') +
    '</span>' +
    '</div>' +
    '<div class="ext-logs-body">' +
    '<form id="ext-logs-form" class="ext-logs-form">' +
    '<div class="ext-logs-inputs">' +
    '<input type="url" id="ext-logs-url" class="text-input" placeholder="Contoh: https://api.domain.com/logs" value="' + escapeHtml(ext.url) + '" required>' +
    '<input type="text" id="ext-logs-name" class="text-input ext-name-input" placeholder="Nama label (contoh: Produksi)" value="' + escapeHtml(ext.name) + '"' + (ext.saveUrl ? '' : ' disabled') + '>' +
    '<button type="submit" class="btn btn-primary" id="ext-logs-fetch-btn"' + (ext.loading ? ' disabled' : '') + '>' +
    (ext.loading ? 'Mengambil...' : 'Ambil Log') +
    '</button>' +
    '<button type="button" class="btn ' + (ext.live ? 'btn-primary' : 'btn-compact') + '" id="ext-logs-live-btn">' +
    (ext.live ? 'Live: Aktif (5d)' : 'Live: Mati') +
    '</button>' +
    '<label class="btn btn-compact ext-import-label" for="ext-logs-file">Impor File</label>' +
    '<input type="file" id="ext-logs-file" accept=".json,.ndjson,.jsonl,.log,.txt,.pdf" hidden>' +
    '</div>' +
    '<label class="ext-save-toggle">' +
    '<input type="checkbox" id="ext-logs-save"' + (ext.saveUrl ? ' checked' : '') + '> ' +
    '<span>Simpan URL ini ke daftar sumber</span>' +
    '</label>' +
    '</form>' +
    sourcesHtml +
    (ext.error ? '<p class="ext-logs-error" role="alert">' + escapeHtml(ext.error) + '</p>' : '') +
    summaryHtml +
    tableHtml +
    '<details class="ext-raw-details"><summary>Integrasi Vercel Pro (Log Drains)</summary>' +
    '<div class="ext-log-detail">' +
    '<p class="ext-analysis-summary">Endpoint ingest Vercel sudah aktif di <code class="mono">/api/ingest/vercel</code> (format JSON / NDJSON).</p>' +
    '<div class="ext-detail-grid">' +
    '<div><span class="ext-detail-label">Endpoint URL</span><span class="mono">' + escapeHtml(window.location.origin + '/api/ingest/vercel') + '</span></div>' +
    '<div><span class="ext-detail-label">Header Verifikasi</span><span class="mono">x-vercel-signature (VERCEL_DRAIN_SECRET)</span></div>' +
    '</div>' +
    '</div>' +
    '</details>' +
    '</div>'
  );
}

function bindExternalLogsEvents() {
  var form = document.getElementById('ext-logs-form');
  var urlInput = document.getElementById('ext-logs-url');
  var nameInput = document.getElementById('ext-logs-name');
  var saveCheck = document.getElementById('ext-logs-save');
  var levelFilter = document.getElementById('ext-level-filter');
  var fileInput = document.getElementById('ext-logs-file');
  var liveBtn = document.getElementById('ext-logs-live-btn');

  if (urlInput) {
    urlInput.addEventListener('input', function () {
      state.externalLogs.url = urlInput.value;
    });
  }
  if (nameInput) {
    nameInput.addEventListener('input', function () {
      state.externalLogs.name = nameInput.value;
    });
  }
  if (saveCheck) {
    saveCheck.addEventListener('change', function () {
      state.externalLogs.saveUrl = saveCheck.checked;
      if (nameInput) nameInput.disabled = !saveCheck.checked;
    });
  }
  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      fetchExternalLogs();
    });
  }
  if (levelFilter) {
    levelFilter.addEventListener('change', function () {
      state.externalLogs.levelFilter = levelFilter.value;
      refreshExternalLogsPanel();
    });
  }
  if (fileInput) {
    fileInput.addEventListener('change', function () {
      var file = fileInput.files && fileInput.files[0];
      if (!file) return;
      stopExternalLogsLive();
      importExternalLogFile(file);
    });
  }
  if (liveBtn) {
    liveBtn.addEventListener('click', toggleExternalLogsLive);
  }

  var panel = document.getElementById('external-logs-panel');
  if (panel) {
    panel.querySelectorAll('[data-ext-url]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var chosen = btn.getAttribute('data-ext-url') || '';
        state.externalLogs.url = chosen;
        fetchExternalLogs(chosen);
      });
    });
    panel.querySelectorAll('[data-ext-del]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var id = btn.getAttribute('data-ext-del') || '';
        if (id) deleteExternalLogSource(id);
      });
    });
    panel.querySelectorAll('[data-ext-toggle]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var rowId = btn.getAttribute('data-ext-toggle') || '';
        state.externalLogs.expandedLogId = state.externalLogs.expandedLogId === rowId ? null : rowId;
        refreshExternalLogsPanel();
      });
    });
    panel.querySelectorAll('[data-ext-filter-service]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.externalLogs.serviceFilter = btn.getAttribute('data-ext-filter-service') || 'all';
        refreshExternalLogsPanel();
      });
    });
    var clearSvcBtn = document.getElementById('ext-clear-service-filter');
    if (clearSvcBtn) {
      clearSvcBtn.addEventListener('click', function () {
        state.externalLogs.serviceFilter = 'all';
        refreshExternalLogsPanel();
      });
    }
    panel.querySelectorAll('[data-ext-create-case]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var rowId = btn.getAttribute('data-ext-create-case') || '';
        var item = (state.externalLogs.logs || []).find(function (l, idx) {
          return String(l.id || idx) === rowId;
        });
        if (!item) return;
        var newIncId = 'INC-EXT-' + (311 + (state.incidents ? state.incidents.length : 0));
        var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        var lvl = String(item.level || 'info').toLowerCase();
        var sev = item.isAnomaly || lvl === 'error' ? 'high' : lvl === 'warn' ? 'medium' : 'low';
        var svc = item.service || 'external-api';
        var created = {
          id: newIncId,
          title: (item.isAnomaly ? '[Anomali] ' : '[Log API] ') + svc + ': ' + (item.message || 'Event'),
          severity: sev,
          status: 'open',
          ownerStation: '[SOC-T1]',
          openedUtc: nowUtc,
          affectedAssets: [svc],
          linkedAlertIds: [],
          summary: (item.message || '-') + ' pada service ' + svc + ' (sumber: ' + (state.externalLogs.sourceUrl || 'API Eksternal') + ').',
          playbook: [
            { id: newIncId + '-pb1', label: 'Periksa detail log pada service ' + svc, completed: true },
            { id: newIncId + '-pb2', label: 'Verifikasi status code ' + (item.statusCode ?? '-') + ' dan durasi ' + (item.durationMs ?? '-') + ' ms', completed: false },
            { id: newIncId + '-pb3', label: 'Catat akar masalah dan tutup kasus jika selesai', completed: false }
          ],
          notes: [
            {
              id: newIncId + '-nt1',
              timestampUtc: nowUtc,
              authorStation: '[SOC-T1]',
              body: 'Kasus insiden dibuat dari log API eksternal ' + (item.id || '-') + ' (' + svc + ').'
            }
          ]
        };
        if (Array.isArray(state.incidents)) {
          state.incidents.unshift(created);
        }
        if (typeof persistIncident === 'function') {
          persistIncident(created);
        }
        state.selectedIncidentId = newIncId;
        announce('Kasus ' + newIncId + ' dibuat dari log API eksternal.');
        window.location.hash = '#/incidents';
      });
    });
  }
}

async function extractTextFromPdf(arrayBuffer) {
  var bytes = new Uint8Array(arrayBuffer);
  var raw = new TextDecoder('latin1').decode(bytes);
  var chunks = [raw];

  if (typeof DecompressionStream === 'function') {
    var streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    var match;
    while ((match = streamRe.exec(raw)) !== null) {
      var body = match[1];
      var buf = new Uint8Array(body.length);
      for (var i = 0; i < body.length; i++) buf[i] = body.charCodeAt(i) & 0xff;
      var algos = ['deflate', 'deflate-raw'];
      for (var a = 0; a < algos.length; a++) {
        try {
          var ds = new DecompressionStream(algos[a]);
          var writer = ds.writable.getWriter();
          writer.write(buf);
          writer.close();
          var decompressed = await new Response(ds.readable).text();
          chunks.push(decompressed);
          break;
        } catch (_e) {
          // Coba algoritma berikutnya
        }
      }
    }
  }

  var lines = [];
  chunks.forEach(function (chunk) {
    var tjRe = /\(([^()]*)\)\s*Tj/g;
    var m;
    while ((m = tjRe.exec(chunk)) !== null) {
      var txt = m[1].replace(/\\([()\\])/g, '$1').trim();
      if (txt) lines.push(txt);
    }
    var arrRe = /\[([^\]]+)\]\s*TJ/g;
    while ((m = arrRe.exec(chunk)) !== null) {
      var parts = [];
      var innerRe = /\(([^()]*)\)/g;
      var im;
      while ((im = innerRe.exec(m[1])) !== null) {
        parts.push(im[1].replace(/\\([()\\])/g, '$1'));
      }
      var joined = parts.join('').trim();
      if (joined) lines.push(joined);
    }
  });

  if (lines.length === 0) {
    chunks.forEach(function (chunk) {
      var asciiRe = /[A-Za-z0-9_./:@?-]{6,}/g;
      var am;
      while ((am = asciiRe.exec(chunk)) !== null) {
        if (!/^(endobj|endstream|stream|flatedecode|mediabox|fontdescriptor)$/i.test(am[0])) {
          lines.push(am[0]);
        }
      }
    });
  }

  return lines.join('\n');
}

function parseVercelPdfText(text, fileName) {
  var logs = [];
  var logRe = /(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\s+\d{1,2}\s+(\d{2}:\d{2}:\d{2})(?:\s*\.\d+)?\s+(\d{3})\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s\n]+)/gi;
  var m;
  var idx = 1;
  while ((m = logRe.exec(text)) !== null) {
    var status = Number(m[2]);
    var method = m[3].toUpperCase();
    var target = m[4];
    var lvl = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';
    logs.push({
      id: 'PDF-' + idx++,
      timestamp: new Date().toISOString(),
      service: target.split('/')[0] || fileName,
      level: lvl,
      statusCode: status,
      message: method + ' ' + target,
      isAnomaly: status >= 500
    });
  }
  if (logs.length > 0) return logs;

  var rawLines = text
    .split(/\r?\n/)
    .map(function (l) {
      return l.trim();
    })
    .filter(function (l) {
      return l.length > 2;
    });
  return rawLines.slice(0, 500).map(function (line, i) {
    var isErr = /denied|error|fail|ddos|mitigation|404|500|504/i.test(line);
    var isWarn = !isErr && /warn|challenged|rate limited|\/\.env/i.test(line);
    return {
      id: 'PDF-' + (i + 1),
      timestamp: new Date().toISOString(),
      service: fileName,
      level: isErr ? 'error' : isWarn ? 'warn' : 'info',
      message: line,
      isAnomaly: isErr
    };
  });
}

async function importExternalLogFile(file) {
  var ext = state.externalLogs;
  ext.error = '';
  try {
    var parsedLogs = [];
    if (String(file.name || '').toLowerCase().endsWith('.pdf')) {
      var pdfText = await extractTextFromPdf(await file.arrayBuffer());
      if (!pdfText.trim()) {
        throw new Error('Teks tidak dapat diekstrak dari PDF ini.');
      }
      parsedLogs = parseVercelPdfText(pdfText, file.name);
    } else {
      var text = await file.text();
    var trimmed = text.trim();
    if (!trimmed) {
      throw new Error('File kosong.');
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        var json = JSON.parse(trimmed);
        if (Array.isArray(json)) {
          parsedLogs = json;
        } else if (json && Array.isArray(json.logs)) {
          parsedLogs = json.logs;
        } else if (json && typeof json === 'object') {
          parsedLogs = [json];
        }
      } catch (_jsonErr) {
        // Jika bukan satu JSON utuh, coba parse per baris (NDJSON / JSONL)
        parsedLogs = [];
      }
    }

    if (parsedLogs.length === 0) {
      var lines = trimmed.split(/\r?\n/).filter(function (l) {
        return l.trim().length > 0;
      });
      parsedLogs = lines.map(function (line, idx) {
        try {
          var obj = JSON.parse(line);
          if (obj && typeof obj === 'object') return obj;
        } catch (_e) {
          // Baris teks biasa (.log / .txt)
        }
        return {
          id: 'FILE-' + (idx + 1),
          timestamp: new Date().toISOString(),
          service: file.name,
          level: /error|fail|exception/i.test(line) ? 'error' : /warn/i.test(line) ? 'warn' : 'info',
          message: line
        };
      });
    }
    }

    parsedLogs = parsedLogs.map(normalizeExternalLogItem);
    var summary = { total: parsedLogs.length, info: 0, warn: 0, error: 0, anomalies: 0 };
    parsedLogs.forEach(function (item) {
      var lvl = String(item.level || 'info').toLowerCase();
      if (lvl === 'error') summary.error += 1;
      else if (lvl === 'warn') summary.warn += 1;
      else summary.info += 1;
      if (item.isAnomaly) summary.anomalies += 1;
    });

    ext.sourceUrl = 'File: ' + file.name;
    ext.generatedAt = new Date().toISOString();
    ext.windowMinutes = null;
    ext.summary = summary;
    ext.logs = parsedLogs;
    ext.expandedLogId = null;
    ext.serviceFilter = 'all';
    announce('Berhasil mengimpor ' + parsedLogs.length + ' log dari ' + file.name + '.');
  } catch (err) {
    ext.error = 'Gagal membaca file: ' + (err && err.message ? err.message : 'Format tidak valid');
  }
  refreshExternalLogsPanel();
}
