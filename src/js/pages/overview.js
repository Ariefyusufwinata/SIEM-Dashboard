// Kartu angka utama (KPI) dan panel peringatan terbaru di halaman Peringatan.
// Semua angka diambil dari data asli: /api/activity (per jam, 48 jam terakhir) dan daftar peringatan.
'use strict';

// Kurva halus tanpa lonjakan palsu (interpolasi kubik monoton Fritsch-Carlson).
// points: [[x, y], ...] berurutan menurut x. Hasilnya atribut d untuk <path>.
function monotonePath(points) {
  var n = points.length;
  if (n === 0) return '';
  if (n === 1) return 'M' + points[0][0] + ' ' + points[0][1];
  var dx = [];
  var slope = [];
  for (var i = 0; i < n - 1; i += 1) {
    dx.push(points[i + 1][0] - points[i][0]);
    slope.push((points[i + 1][1] - points[i][1]) / dx[i]);
  }
  var tan = [slope[0]];
  for (var k = 1; k < n - 1; k += 1) {
    if (slope[k - 1] * slope[k] <= 0) {
      tan.push(0);
    } else {
      var w1 = 2 * dx[k] + dx[k - 1];
      var w2 = dx[k] + 2 * dx[k - 1];
      tan.push((w1 + w2) / (w1 / slope[k - 1] + w2 / slope[k]));
    }
  }
  tan.push(slope[n - 2]);
  var f = function (v) { return Math.round(v * 1000) / 1000; };
  var d = 'M' + f(points[0][0]) + ' ' + f(points[0][1]);
  for (var j = 0; j < n - 1; j += 1) {
    var h = dx[j] / 3;
    d +=
      'C' + f(points[j][0] + h) + ' ' + f(points[j][1] + tan[j] * h) +
      ' ' + f(points[j + 1][0] - h) + ' ' + f(points[j + 1][1] - tan[j + 1] * h) +
      ' ' + f(points[j + 1][0]) + ' ' + f(points[j + 1][1]);
  }
  return d;
}

function fetchKpiActivity(force) {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:') return;
  var now = Date.now();
  if (!force && (state.kpiLoading || now - state.kpiLastFetch < 30000)) return;
  state.kpiLoading = true;
  state.kpiLastFetch = now;
  window
    .fetch('/api/activity?range=24h', { credentials: 'same-origin' })
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(function (data) {
      state.kpiLoading = false;
      if (!data || !Array.isArray(data.buckets)) return;
      state.kpiActivity = data;
      var zone = document.getElementById('triage-kpi-zone');
      if (zone && state.route === 'triage') renderKpiCards(zone);
    })
    .catch(function () {
      state.kpiLoading = false;
    });
}

// Jumlah 24 jam terakhir, 24 jam sebelumnya, dan deret per jam untuk sparkline.
function kpiWindow(buckets, key) {
  var last = buckets.slice(-24);
  var prev = buckets.slice(-48, -24);
  var value = function (b) { return key === 'alerts' ? b.alertTotal : b[key] || 0; };
  var sum = function (list) { return list.reduce(function (acc, b) { return acc + value(b); }, 0); };
  return {
    now: sum(last),
    prev: prev.length === 24 ? sum(prev) : null,
    series: last.map(value)
  };
}

function sparklineSvg(series, tone, label) {
  var w = 120;
  var h = 36;
  var max = Math.max.apply(null, series.concat([1]));
  var step = series.length > 1 ? w / (series.length - 1) : w;
  var pts = series.map(function (v, i) {
    return [i * step, h - 3 - (v / max) * (h - 6)];
  });
  var line = monotonePath(pts);
  var area = line + 'L' + w + ' ' + h + 'L0 ' + h + 'Z';
  var gid = 'spark-grad-' + tone + '-' + label.replace(/[^a-z]/gi, '').toLowerCase();
  return (
    '<svg class="kpi-spark spark-' + tone + '" viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" role="img" aria-label="' +
    escapeHtml(label) + '" focusable="false">' +
    '<defs><linearGradient id="' + gid + '" x1="0" y1="0" x2="0" y2="1">' +
    '<stop offset="0" class="spark-stop-top"/><stop offset="1" class="spark-stop-bottom"/></linearGradient></defs>' +
    '<path d="' + area + '" fill="url(#' + gid + ')"/>' +
    '<path d="' + line + '" class="spark-line" vector-effect="non-scaling-stroke"/>' +
    '</svg>'
  );
}

function kpiDelta(win, upIsBad) {
  if (win.prev === null) return '<p class="kpi-delta">Riwayat pembanding belum cukup</p>';
  if (win.prev === 0) {
    return '<p class="kpi-delta">' + (win.now === 0 ? 'Sama dengan 24 jam sebelumnya' : 'Tidak ada pada 24 jam sebelumnya') + '</p>';
  }
  var pct = Math.round(((win.now - win.prev) / win.prev) * 100);
  if (pct === 0) return '<p class="kpi-delta">Sama dengan 24 jam sebelumnya</p>';
  var up = pct > 0;
  var tone = upIsBad === null ? '' : up === upIsBad ? ' is-bad' : ' is-good';
  return (
    '<p class="kpi-delta' + tone + '">' +
    '<span class="kpi-trend" aria-hidden="true">' + (up ? '▲' : '▼') + '</span>' +
    (up ? 'Naik ' : 'Turun ') + Math.abs(pct) + '% dari 24 jam sebelumnya</p>'
  );
}

function renderKpiCards(zone) {
  if (!state.kpiActivity && !state.kpiLoading) fetchKpiActivity(true);
  var data = state.kpiActivity;
  var crit = state.alerts.filter(function (a) {
    return a.disposition === 'unacknowledged' && a.severity === 'critical';
  }).length;

  var card = function (opts) {
    return (
      '<article class="kpi-card' + (opts.alarm ? ' is-alarm' : '') + '">' +
      '<div class="kpi-top">' +
      '<h2 class="kpi-label">' + opts.label + '</h2>' +
      '</div>' +
      '<div class="kpi-main">' +
      '<p class="kpi-value">' + opts.value + '</p>' +
      (opts.spark || '') +
      '</div>' +
      (opts.foot || '') +
      '</article>'
    );
  };

  if (!data) {
    zone.innerHTML =
      '<div class="kpi-grid" aria-busy="true">' +
      ['Peringatan baru 24 jam', 'Request 24 jam', 'Login gagal 24 jam', 'Klaim refund & garansi 24 jam']
        .map(function (l) {
          return card({ label: l, value: '<span class="kpi-loading">Memuat</span>' });
        })
        .join('') +
      '</div>';
    return;
  }

  var b = data.buckets;
  var wAlerts = kpiWindow(b, 'alerts');
  var wReq = kpiWindow(b, 'requests');
  var wFail = kpiWindow(b, 'authFail');
  var wClaims = kpiWindow(b, 'claims');

  zone.innerHTML =
    '<div class="kpi-grid">' +
    card({
      label: 'Peringatan baru 24 jam',
      value: fmtNum(wAlerts.now),
      alarm: crit > 0,
      spark: sparklineSvg(wAlerts.series, 'critical', 'Peringatan baru per jam, 24 jam terakhir'),
      foot: kpiDelta(wAlerts, true)
    }) +
    card({
      label: 'Request 24 jam',
      value: fmtNum(wReq.now),
      spark: sparklineSvg(wReq.series, 'accent', 'Request per jam, 24 jam terakhir'),
      foot: kpiDelta(wReq, null)
    }) +
    card({
      label: 'Login gagal 24 jam',
      value: fmtNum(wFail.now),
      spark: sparklineSvg(wFail.series, 'critical', 'Login gagal per jam, 24 jam terakhir'),
      foot: kpiDelta(wFail, true)
    }) +
    card({
      label: 'Klaim refund & garansi 24 jam',
      value: fmtNum(wClaims.now),
      spark: sparklineSvg(wClaims.series, 'accent', 'Klaim refund dan garansi per jam, 24 jam terakhir'),
      foot: kpiDelta(wClaims, true)
    }) +
    '</div>';
}

var DISPOSITION_DOT = {
  unacknowledged: 'dot-open',
  investigating: 'dot-progress',
  escalated: 'dot-case',
  suppressed: 'dot-muted'
};

function renderRecentAlerts(zone) {
  var list = state.alerts
    .slice()
    .sort(function (a, b) { return String(b.lastSeenUtc).localeCompare(String(a.lastSeenUtc)); })
    .slice(0, 6);

  var body;
  if (list.length === 0) {
    body =
      '<p class="recent-empty">Belum ada peringatan. Jalankan skenario di halaman Simulasi ZenPrimax Lab, lalu peringatan baru muncul di sini.</p>';
  } else {
    body =
      '<ul class="recent-list">' +
      list
        .map(function (a) {
          var guide = getPlainAlertGuide(a);
          var dot = a.hostIsolated ? 'dot-done' : DISPOSITION_DOT[a.disposition] || 'dot-muted';
          var status = getQueueRowStatusText(a);
          return (
            '<li>' +
            '<button type="button" class="recent-item" data-action="open-recent-alert" data-alert-id="' + escapeHtml(a.id) + '">' +
            '<span class="status-dot ' + dot + '" aria-hidden="true"></span>' +
            '<span class="recent-text">' +
            '<span class="recent-title">' + escapeHtml(guide.headline) + '</span>' +
            '<span class="recent-meta">' + escapeHtml(status) + ', ' + escapeHtml(a.ruleId || '-') + ', ' +
            escapeHtml(formatAgo(a.lastSeenUtc)) + '</span>' +
            '</span>' +
            renderSeverityBadge(a.severity) +
            '</button>' +
            '</li>'
          );
        })
        .join('') +
      '</ul>';
  }

  zone.innerHTML =
    '<section class="recent-panel" aria-labelledby="recent-title">' +
    '<div class="recent-head">' +
    '<h2 id="recent-title" class="recent-heading">Peringatan terbaru</h2>' +
    '<button type="button" class="btn btn-text btn-compact" data-action="scroll-queue">Lihat antrean</button>' +
    '</div>' +
    body +
    '</section>';
}
