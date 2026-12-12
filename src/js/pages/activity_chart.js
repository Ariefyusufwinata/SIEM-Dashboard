// Grafik aktivitas di halaman Peringatan (per jam, per menit, atau per tanggal).
'use strict';

// Data dari /api/activity: request, login gagal/berhasil, klaim, dan peringatan per jam atau per menit.
function fetchActivity(force) {
  if (typeof window.fetch !== 'function' || window.location.protocol === 'file:') return;
  var now = Date.now();
  var every = state.activityRange === '60m' ? 5000 : state.activityRange === 'day' ? 60000 : 30000;
  if (!force && (state.activityLoading || now - state.activityLastFetch < every)) return;
  state.activityLoading = true;
  state.activityLastFetch = now;
  var qs =
    'range=' + encodeURIComponent(state.activityRange) +
    (state.activityRange === 'day' ? '&date=' + encodeURIComponent(state.activityDate) : '');
  window
    .fetch('/api/activity?' + qs, { credentials: 'same-origin' })
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(function (data) {
      state.activityLoading = false;
      if (!data) return;
      state.activity = data;
      var zone = document.getElementById('triage-chart-zone');
      if (zone && state.route === 'triage') renderActivityChart(zone);
    })
    .catch(function () {
      state.activityLoading = false;
    });
}

function activityBucketLabel(b, bucketMs) {
  if (bucketMs < 3600000) {
    return formatWib(b.startUtc, { weekday: true, year: true }) + ' WIB';
  }
  var end = new Date(Date.parse(b.startUtc) + bucketMs - 1000).toISOString();
  return formatWib(b.startUtc, { weekday: true, year: true }) + ' sampai ' + formatWib(end, { timeOnly: true }) + ' WIB';
}

function defaultActivityIndex() {
  var data = state.activity;
  if (!data) return -1;
  var idx = -1;
  if (state.selectedHour) {
    data.buckets.forEach(function (b, i) {
      if (b.startUtc === state.selectedHour) idx = i;
    });
  }
  if (idx === -1) {
    for (var k = data.buckets.length - 1; k >= 0; k -= 1) {
      if (!data.buckets[k].isFuture) {
        idx = k;
        break;
      }
    }
  }
  return idx;
}

function activityReadoutHtml(data, idx) {
  var b = data.buckets[idx];
  if (!b) return '';
  var alertParts = [];
  ['critical', 'high', 'medium', 'low'].forEach(function (sev) {
    if (b.alerts[sev]) alertParts.push(b.alerts[sev] + ' ' + SEV_LABEL[sev]);
  });
  var isCurrent = data.range !== 'day' && idx === data.buckets.length - 1;
  return (
    '<p class="act-readout-when">' +
    escapeHtml(activityBucketLabel(b, data.bucketMs)) +
    (isCurrent ? ' <span class="faint">(sedang berjalan)</span>' : '') +
    '</p>' +
    '<dl class="act-readout-stats">' +
    '<div><dt>Request</dt><dd>' + fmtNum(b.requests) + (b.blocked ? ' <span class="faint">(' + fmtNum(b.blocked) + ' diblokir)</span>' : '') + '</dd></div>' +
    '<div><dt>IP unik</dt><dd>' + fmtNum(b.ips) + '</dd></div>' +
    '<div><dt>Login gagal</dt><dd' + (b.authFail ? ' class="is-warn"' : '') + '>' + fmtNum(b.authFail) + '</dd></div>' +
    '<div><dt>Login berhasil</dt><dd>' + fmtNum(b.authSuccess) + '</dd></div>' +
    '<div><dt>Klaim refund/garansi</dt><dd>' + fmtNum(b.claims) + '</dd></div>' +
    '<div><dt>Peringatan</dt><dd' + (b.alertTotal ? ' class="is-alert"' : '') + '>' + (alertParts.length ? escapeHtml(alertParts.join(', ')) : '0') + '</dd></div>' +
    '</dl>'
  );
}

function niceCeil(v) {
  var p = Math.pow(10, Math.floor(Math.log10(Math.max(1, v))));
  var f = v / p;
  return Math.max(2, (f <= 1 ? 1 : f <= 2 ? 2 : f <= 4 ? 4 : f <= 6 ? 6 : f <= 8 ? 8 : 10) * p);
}

// Skala sumbu Y mengikuti bagian grafik yang sedang terlihat, supaya garis tidak gepeng
// hanya karena ada lonjakan besar di hari lain. Caranya cukup mengubah viewBox SVG.
function applyActivityScale() {
  var data = state.activity;
  var svg = document.getElementById('act-svg');
  var grid = document.getElementById('act-grid');
  var yax = document.getElementById('act-yaxis');
  var r = activityVisibleRange();
  if (!data || !svg || !grid || !yax || !r) return;
  var G = state.activityGlobalMax || 1;
  var vmax = 1;
  for (var i = r.first; i <= r.last; i += 1) {
    var b = data.buckets[i];
    if (b.isFuture) continue;
    vmax = Math.max(vmax, b.requests, b.authFail);
  }
  var V = Math.min(niceCeil(vmax), G);
  if (V === state.activityNiceMax && svg.getAttribute('data-v') === String(V)) return;
  var h = (V / G) * 100;
  svg.setAttribute('viewBox', '0 ' + (100 - h).toFixed(4) + ' ' + data.buckets.length + ' ' + h.toFixed(4));
  svg.setAttribute('data-v', String(V));
  grid.innerHTML = [1, 0.5, 0]
    .map(function (f) {
      var y = (100 - (V * f / G) * 100).toFixed(4);
      return '<line x1="0" x2="' + data.buckets.length + '" y1="' + y + '" y2="' + y +
        '" class="' + (f === 0 ? 'act-baseline' : 'act-gridline') + '" vector-effect="non-scaling-stroke"/>';
    })
    .join('');
  yax.innerHTML = [1, 0.5, 0]
    .map(function (f) {
      return '<span style="top:' + (100 - f * 100) + '%">' + fmtNum(V * f) + '</span>';
    })
    .join('');
  state.activityNiceMax = V;
  var focus = state.activityFocus !== null && data.buckets[state.activityFocus] ? state.activityFocus : defaultActivityIndex();
  placeActivityFocus(focus);
}

function activityUnit(data) {
  return data && data.bucketMs < 3600000 ? 'menit' : 'jam';
}

function activityWindowCount(data) {
  if (!data) return 24;
  return Math.min(data.buckets.length, data.windowCount || data.buckets.length);
}

// Ringkasan untuk bagian grafik yang sedang terlihat di layar
function activityVisibleRange() {
  var data = state.activity;
  var sc = document.getElementById('act-scroll');
  if (!data) return null;
  var n = data.buckets.length;
  var win = activityWindowCount(data);
  var first = n - win;
  if (sc && sc.scrollWidth > sc.clientWidth + 1) {
    var bw = sc.scrollWidth / n;
    first = Math.round(sc.scrollLeft / bw);
    win = Math.round(sc.clientWidth / bw);
  } else if (sc) {
    first = 0;
    win = n;
  }
  first = Math.max(0, Math.min(n - 1, first));
  var last = Math.max(first, Math.min(n - 1, first + win - 1));
  return { first: first, last: last };
}

function activitySummaryText() {
  var data = state.activity;
  var r = activityVisibleRange();
  if (!data || !r) return '';
  var unit = activityUnit(data);
  var req = 0, fail = 0, al = 0, peak = -1;
  var last = r.last;
  while (last > r.first && data.buckets[last].isFuture) last -= 1;
  for (var i = r.first; i <= last; i += 1) {
    var b = data.buckets[i];
    req += b.requests;
    fail += b.authFail;
    al += b.alertTotal;
    if (peak === -1 || b.requests > data.buckets[peak].requests) peak = i;
  }
  var endIso = new Date(Date.parse(data.buckets[last].endUtc) - 1000).toISOString();
  var text =
    formatWib(data.buckets[r.first].startUtc) + ' sampai ' + formatWib(endIso) + ' WIB. ' +
    fmtNum(req) + ' request, ' + fmtNum(fail) + ' login gagal, ' + fmtNum(al) + ' peringatan.';
  if (peak >= 0 && data.buckets[peak].requests > 0) {
    text +=
      ' Puncak ' + formatWib(data.buckets[peak].startUtc, unit === 'menit' ? { timeOnly: true } : undefined) +
      ' WIB dengan ' + fmtNum(data.buckets[peak].requests) + ' request.';
  }
  return text;
}

function updateActivityScrollUi() {
  var sc = document.getElementById('act-scroll');
  var sum = document.getElementById('act-summary-text');
  if (sum) sum.textContent = activitySummaryText();
  applyActivityScale();
  if (!sc) return;
  var rg = document.getElementById('act-range');
  if (rg) {
    var maxS = Math.max(1, sc.scrollWidth - sc.clientWidth);
    if (document.activeElement !== rg) rg.value = String(Math.round((sc.scrollLeft / maxS) * 1000));
    var trackW = rg.clientWidth || 1;
    rg.style.setProperty('--thumb-w', Math.max(36, Math.round((sc.clientWidth / sc.scrollWidth) * trackW)) + 'px');
    if (sum) rg.setAttribute('aria-valuetext', sum.textContent.split('. ')[0]);
  }
  var atStart = sc.scrollLeft <= 2;
  var atEnd = sc.scrollLeft + sc.clientWidth >= sc.scrollWidth - 2;
  var prev = document.getElementById('act-prev');
  var next = document.getElementById('act-next');
  var now = document.getElementById('act-now');
  if (prev) prev.disabled = atStart;
  if (next) next.disabled = atEnd;
  if (now) now.disabled = atEnd;
}

function onActivityScroll() {
  var sc = document.getElementById('act-scroll');
  var data = state.activity;
  if (!sc || !data) return;
  var n = data.buckets.length;
  var bw = sc.scrollWidth / n;
  state.actStickRight = sc.scrollLeft + sc.clientWidth >= sc.scrollWidth - 4;
  state.actAnchorMs = Date.parse(data.buckets[0].startUtc) + (sc.scrollLeft / bw) * data.bucketMs;
  if (state.actScrollRaf) return;
  state.actScrollRaf = window.requestAnimationFrame(function () {
    state.actScrollRaf = 0;
    updateActivityScrollUi();
  });
}

function scrollActivityBy(direction) {
  var sc = document.getElementById('act-scroll');
  if (!sc) return;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var target = direction === 'now' ? sc.scrollWidth : sc.scrollLeft + direction * sc.clientWidth * 0.5;
  if (typeof sc.scrollTo === 'function') sc.scrollTo({ left: target, behavior: reduce ? 'auto' : 'smooth' });
  else sc.scrollLeft = target;
}

function renderActivityChart(zone) {
  if (!state.activity && !state.activityLoading) fetchActivity(true);
  var data = state.activity;
  var todayKey = wibDateKey(Date.now());
  var unit = activityUnit(data);

  var controlsHtml =
    '<div class="act-controls">' +
    '<div class="seg" role="group" aria-label="Satuan waktu grafik">' +
    '<button type="button" class="seg-btn" data-action="set-activity-range" data-range="24h" aria-pressed="' +
    String(state.activityRange === '24h') +
    '">Per jam</button>' +
    '<button type="button" class="seg-btn" data-action="set-activity-range" data-range="60m" aria-pressed="' +
    String(state.activityRange === '60m') +
    '"><span class="live-dot" aria-hidden="true"></span>Per menit, langsung</button>' +
    '</div>' +
    '<label class="act-date"><span>Tanggal</span><input type="date" id="activity-date" max="' +
    todayKey +
    '" value="' +
    escapeHtml(state.activityRange === 'day' ? state.activityDate : '') +
    '"></label>' +
    '</div>';

  if (!data) {
    zone.innerHTML =
      '<section class="activity2" aria-label="Aktivitas"><div class="act-head"><div><h2 class="act-title">Aktivitas</h2>' +
      '<p class="act-summary">Memuat data aktivitas...</p></div>' +
      controlsHtml +
      '</div></section>';
    return;
  }

  var title =
    data.range === '60m'
      ? 'Aktivitas per menit'
      : data.range === 'day'
        ? 'Aktivitas pada ' + formatWib(data.startUtc, { weekday: true, year: true, dateOnly: true })
        : 'Aktivitas per jam';
  var historyNote =
    data.range === '60m'
      ? 'Riwayat 6 jam terakhir. Geser grafik ke kiri untuk melihat menit sebelumnya.'
      : data.range === '24h'
        ? 'Riwayat 7 hari terakhir. Geser grafik ke kiri untuk melihat jam sebelumnya.'
        : '';

  var buckets = data.buckets;
  var n = buckets.length;
  var win = activityWindowCount(data);
  var maxVal = 1;
  buckets.forEach(function (b) {
    maxVal = Math.max(maxVal, b.requests, b.authFail);
  });
  var t = data.totals;

  // Koordinat SVG memakai maksimum seluruh riwayat. Skala yang terlihat diatur applyActivityScale().
  var niceMax = niceCeil(maxVal);
  var lastIdx = n - 1;
  while (lastIdx > 0 && buckets[lastIdx].isFuture) lastIdx -= 1;
  var yOf = function (v) { return 100 - (v / niceMax) * 100; };
  var pathFor = function (key) {
    var pts = [];
    for (var i = 0; i <= lastIdx; i += 1) pts.push([i + 0.5, yOf(buckets[i][key])]);
    return monotonePath(pts);
  };
  var closeArea = function (d) { return d + 'L' + (lastIdx + 0.5).toFixed(2) + ' 100L0.5 100Z'; };
  var reqPath = pathFor('requests');
  var areaPath = closeArea(reqPath);
  var failPath = pathFor('authFail');
  var failArea = closeArea(failPath);

  var focusIdx = state.activityFocus !== null && buckets[state.activityFocus] ? state.activityFocus : defaultActivityIndex();
  var selIdx = -1;
  buckets.forEach(function (b, i) {
    if (state.selectedHour === b.startUtc) selIdx = i;
  });

  var marksHtml = buckets
    .map(function (b) {
      var worst = b.alerts.critical ? 'critical' : b.alerts.high ? 'high' : b.alerts.medium ? 'medium' : b.alerts.low ? 'low' : '';
      return '<span>' + (worst ? '<span class="mark ' + worst + '" aria-hidden="true"></span>' : '') + '</span>';
    })
    .join('');

  var hitsHtml = buckets
    .map(function (b, i) {
      var selected = i === selIdx;
      var label =
        activityBucketLabel(b, data.bucketMs) +
        ': ' + fmtNum(b.requests) + ' request, ' + fmtNum(b.authFail) + ' login gagal, ' + b.alertTotal + ' peringatan';
      return (
        '<button type="button" class="act-bar' + (selected ? ' is-selected' : '') +
        '" data-action="toggle-hour" data-hour="' + escapeHtml(b.startUtc) +
        '" data-hour-end="' + escapeHtml(b.endUtc) +
        '" data-idx="' + i +
        '" aria-pressed="' + String(selected) +
        '" aria-label="' + escapeHtml(label) + '"' +
        (b.isFuture ? ' disabled' : '') +
        '></button>'
      );
    })
    .join('');

  // Garis tipis di setiap pergantian hari (00.00 WIB) supaya mudah tahu posisi tanggal saat digeser
  var dayLines = '';
  if (unit === 'jam') {
    buckets.forEach(function (b, i) {
      if (i > 0 && formatWib(b.startUtc, { timeOnly: true }) === '00.00') {
        dayLines += '<line x1="' + i + '" x2="' + i + '" y1="0" y2="100" class="act-dayline" vector-effect="non-scaling-stroke"/>';
      }
    });
  }

  var step = unit === 'menit' ? 10 : 3;
  var axisHtml = buckets
    .map(function (b, i) {
      var isLast = i === n - 1;
      if (isLast && data.range !== 'day') return '<span class="axis-now">Sekarang</span>';
      if (i % step !== 0) return '<span></span>';
      var time = formatWib(b.startUtc, { timeOnly: true });
      var prev = i - step >= 0 ? buckets[i - step] : null;
      var showDate =
        (unit === 'jam' && (!prev || wibDateKey(Date.parse(b.startUtc)) !== wibDateKey(Date.parse(prev.startUtc)))) ||
        (unit === 'menit' && (!prev || time === '00.00'));
      var minor = i % (step * 2) !== 0 || i > n - 1 - step * 2;
      return '<span' + (minor ? ' class="ax-minor"' : '') + '>' + escapeHtml(time) +
        (showDate ? '<em>' + escapeHtml(formatWib(b.startUtc, { dateOnly: true })) + '</em>' : '') + '</span>';
    })
    .join('');

  var isEmpty = t.requests === 0 && t.authFail === 0 && t.alerts === 0;
  var scrollable = n > win;
  var navIcon = function (dir) {
    return '<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" focusable="false"><path d="' +
      (dir < 0 ? 'M7.5 2.5 4 6l3.5 3.5' : 'M4.5 2.5 8 6 4.5 9.5') +
      '" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  };

  zone.innerHTML =
    '<section class="activity2" aria-labelledby="act-title">' +
    '<div class="act-head">' +
    '<div class="act-head-text">' +
    '<h2 id="act-title" class="act-title">' + escapeHtml(title) + '</h2>' +
    '<p class="act-summary"><span id="act-summary-text"></span>' +
    (data.range === '60m'
      ? ' <span class="act-live">Diperbarui ' + escapeHtml(formatWib(data.generatedAt, { timeOnly: true, seconds: true })) + '</span>'
      : '') +
    '</p>' +
    '</div>' +
    controlsHtml +
    '</div>' +
    '<div class="act-toolbar">' +
    '<div class="act-legend" aria-hidden="true">' +
    '<span><i class="lg-line lg-line-req"></i>Request per ' + unit + '</span>' +
    '<span><i class="lg-line lg-line-fail"></i>Login gagal per ' + unit + '</span>' +
    '<span><span class="mark high"></span>Ada peringatan (bentuk menunjukkan tingkat tertinggi)</span>' +
    '</div>' +
    (scrollable
      ? '<div class="act-nav" role="group" aria-label="Geser grafik">' +
        '<button type="button" class="btn btn-compact" id="act-prev" data-action="act-scroll" data-dir="-1" aria-label="Geser ke waktu lebih awal">' + navIcon(-1) + '<span class="act-nav-text">Lebih awal</span></button>' +
        '<button type="button" class="btn btn-compact" id="act-next" data-action="act-scroll" data-dir="1" aria-label="Geser ke waktu lebih baru"><span class="act-nav-text">Lebih baru</span>' + navIcon(1) + '</button>' +
        '<button type="button" class="btn btn-compact" id="act-now" data-action="act-scroll" data-dir="now">Sekarang</button>' +
        '</div>'
      : '') +
    '</div>' +
    (historyNote && scrollable ? '<p class="act-hint">' + escapeHtml(historyNote) + '</p>' : '') +
    (data.range !== 'day' && !data.windowCount
      ? '<p class="act-hint act-hint-warn" role="status">Riwayat untuk digeser belum tersedia karena server SIEM masih menjalankan versi lama. Hentikan SIEM lalu jalankan lagi <code>bun run start</code>.</p>'
      : '') +
    '<div class="act-plot">' +
    '<div class="act-yaxis" id="act-yaxis" aria-hidden="true"></div>' +
    '<div class="act-scroll' + (scrollable ? ' is-scrollable' : '') + '" id="act-scroll" tabindex="0" aria-label="Grafik aktivitas, bisa digeser ke kiri dan kanan">' +
    '<div class="act-track" style="--act-n:' + n + ';width:' + (scrollable ? (n / win * 100).toFixed(4) + '%' : '100%') + '">' +
    '<div class="act-marks" aria-hidden="true">' + marksHtml + '</div>' +
    '<div class="act-chart">' +
    (selIdx >= 0 ? '<span class="act-band" style="left:' + (selIdx / n * 100).toFixed(4) + '%;width:' + (100 / n).toFixed(4) + '%"></span>' : '') +
    '<svg class="act-svg" id="act-svg" viewBox="0 0 ' + n + ' 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">' +
    '<defs>' +
    '<linearGradient id="act-grad-req" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="grad-req-top"/><stop offset="1" class="grad-req-bottom"/></linearGradient>' +
    '<linearGradient id="act-grad-fail" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="grad-fail-top"/><stop offset="1" class="grad-fail-bottom"/></linearGradient>' +
    '</defs>' +
    '<g id="act-grid"></g>' + dayLines +
    '<path d="' + areaPath + '" class="act-area" fill="url(#act-grad-req)"/>' +
    '<path d="' + failArea + '" class="act-area-fail" fill="url(#act-grad-fail)"/>' +
    '<path d="' + reqPath + '" class="act-line-req" vector-effect="non-scaling-stroke"/>' +
    '<path d="' + failPath + '" class="act-line-fail" vector-effect="non-scaling-stroke"/>' +
    '</svg>' +
    '<span class="act-guide" id="act-guide"></span>' +
    '<span class="act-dot act-dot-req" id="act-dot-req"></span>' +
    '<span class="act-dot act-dot-fail" id="act-dot-fail"></span>' +
    '<div class="act-tooltip" id="act-tooltip" hidden aria-hidden="true"></div>' +
    '<div class="act-bars" role="group" aria-label="Aktivitas per ' + unit + '. Pilih titik waktu untuk menyaring peringatan pada waktu itu.">' +
    hitsHtml +
    '</div>' +
    '</div>' +
    '<div class="act-axis" aria-hidden="true">' + axisHtml + '</div>' +
    '</div>' +
    '</div>' +
    (scrollable
      ? '<div class="act-range">' +
        '<span class="act-range-end">' + escapeHtml(formatWib(buckets[0].startUtc, unit === 'menit' ? { timeOnly: true } : { dateOnly: true })) + '</span>' +
        '<input type="range" id="act-range" class="act-range-input" min="0" max="1000" step="1" value="1000" aria-label="Geser waktu grafik">' +
        '<span class="act-range-end">Sekarang</span>' +
        '</div>'
      : '') +
    (isEmpty
      ? '<p class="act-empty">Belum ada request atau login yang tercatat pada periode ini. Jalankan simulasi dari aplikasi lab, atau pilih tanggal lain.</p>'
      : '') +
    '</div>' +
    '<div id="act-readout" class="act-readout" aria-live="polite">' + activityReadoutHtml(data, focusIdx) + '</div>' +
    '</section>';
  state.activityGlobalMax = niceMax;
  state.activityNiceMax = null;

  // Kembalikan posisi geser: tetap di ujung kanan (sekarang) atau di waktu yang sedang dilihat
  var sc = document.getElementById('act-scroll');
  if (sc && scrollable) {
    if (state.actStickRight !== false || !state.actAnchorMs) {
      sc.scrollLeft = sc.scrollWidth;
    } else {
      var bw = sc.scrollWidth / n;
      sc.scrollLeft = ((state.actAnchorMs - Date.parse(buckets[0].startUtc)) / data.bucketMs) * bw;
    }
    sc.addEventListener('scroll', onActivityScroll, { passive: true });
    var rg = document.getElementById('act-range');
    if (rg) {
      rg.addEventListener('input', function () {
        var max = sc.scrollWidth - sc.clientWidth;
        sc.scrollLeft = (Number(rg.value) / 1000) * max;
      });
    }
  }
  placeActivityFocus(focusIdx);
  updateActivityScrollUi();
}

// Garis bantu vertikal dan titik pada kedua garis untuk waktu yang sedang dibaca
function placeActivityFocus(idx) {
  var data = state.activity;
  var guide = document.getElementById('act-guide');
  var dReq = document.getElementById('act-dot-req');
  var dFail = document.getElementById('act-dot-fail');
  if (!data || !guide || !dReq || !dFail) return;
  var b = data.buckets[idx];
  if (!b || b.isFuture) {
    guide.hidden = true;
    dReq.hidden = true;
    dFail.hidden = true;
    return;
  }
  var max = state.activityNiceMax || 1;
  var left = ((idx + 0.5) / data.buckets.length) * 100 + '%';
  guide.hidden = false;
  dReq.hidden = false;
  dFail.hidden = false;
  guide.style.left = left;
  dReq.style.left = left;
  dFail.style.left = left;
  dReq.style.top = (100 - (b.requests / max) * 100) + '%';
  dFail.style.top = (100 - (b.authFail / max) * 100) + '%';

  // Tooltip hanya muncul saat kursor atau fokus keyboard berada di grafik.
  var tip = document.getElementById('act-tooltip');
  if (!tip) return;
  if (!state.activityHover) {
    tip.hidden = true;
    return;
  }
  var unit = activityUnit(data);
  var when = unit === 'menit'
    ? formatWib(b.startUtc, { timeOnly: true }) + ' WIB'
    : formatWib(b.startUtc) + ' WIB';
  tip.innerHTML =
    '<p class="tip-when">' + escapeHtml(when) + '</p>' +
    '<p class="tip-row"><span class="tip-key tip-req"></span>Request<strong>' + fmtNum(b.requests) + '</strong></p>' +
    '<p class="tip-row"><span class="tip-key tip-fail"></span>Login gagal<strong>' + fmtNum(b.authFail) + '</strong></p>' +
    (b.alertTotal ? '<p class="tip-row"><span class="tip-key tip-alert"></span>Peringatan<strong>' + fmtNum(b.alertTotal) + '</strong></p>' : '');
  tip.hidden = false;
  var frac = (idx + 0.5) / data.buckets.length;
  tip.classList.toggle('tip-left', frac > 0.6);
  tip.style.left = left;
}

function updateActivityReadout(idx) {
  var el = document.getElementById('act-readout');
  if (!el || !state.activity) return;
  el.innerHTML = activityReadoutHtml(state.activity, idx);
  placeActivityFocus(idx);
}
