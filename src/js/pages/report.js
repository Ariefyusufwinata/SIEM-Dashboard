// Halaman Laporan: ringkasan per periode yang bisa dicetak atau disimpan sebagai PDF.
'use strict';

var REPORT_PRESETS = [
  { id: '24h', label: '24 jam terakhir', ms: 24 * 3600000 },
  { id: '7d', label: '7 hari terakhir', ms: 7 * 86400000 },
  { id: '30d', label: '30 hari terakhir', ms: 30 * 86400000 },
  { id: 'custom', label: 'Pilih tanggal', ms: 0 }
];

var AUDIT_ACTION_LABEL = {
  'response.block_ip': 'Blokir IP',
  'response.unblock_ip': 'Buka blokir IP',
  'response.lock_account': 'Kunci akun',
  'response.unlock_account': 'Buka kunci akun',
  'response.hold_refunds': 'Tahan refund',
  'response.release_refunds': 'Lepas tahanan refund',
  'alert.update': 'Ubah status peringatan',
  'auth.logout': 'Keluar dari konsol',
  'telemetry.clear': 'Hapus data telemetri',
  'telemetry.clear.denied': 'Upaya hapus data ditolak'
};

var EVENT_TYPE_LABEL = {
  HTTP_REQUEST: 'Request HTTP',
  FIREWALL_BLOCK: 'Diblokir firewall',
  AUTH_FAIL: 'Login gagal',
  AUTH_SUCCESS: 'Login berhasil',
  REFUND_REQUEST: 'Permintaan refund',
  WARRANTY_CLAIM: 'Klaim garansi',
  CREDENTIAL_CHANGE: 'Ganti kredensial',
  RESPONSE_ACTION: 'Tindakan respons',
  ORDER_ACCESS_DENIED: 'Akses pesanan ditolak',
  ORDER_VIEW: 'Lihat pesanan',
  SUBSCRIPTION_ACTIVE: 'Langganan aktif',
  TRANSACTION: 'Transaksi'
};

function reportRange() {
  if (state.reportPreset === 'custom') {
    if (!state.reportFrom || !state.reportTo) return null;
    // Tanggal dibaca sebagai hari kalender WIB: mulai 00.00 WIB, selesai 23.59 WIB
    var f = Date.parse(state.reportFrom + 'T00:00:00+07:00');
    var t = Date.parse(state.reportTo + 'T00:00:00+07:00') + 86400000;
    if (!isFinite(f) || !isFinite(t) || t <= f) return null;
    return { from: f, to: t };
  }
  var preset = REPORT_PRESETS.filter(function (p) { return p.id === state.reportPreset; })[0] || REPORT_PRESETS[0];
  var now = Date.now();
  return { from: now - preset.ms, to: now };
}

function generateReport() {
  var range = reportRange();
  if (!range) {
    state.reportError = 'Isi tanggal mulai dan tanggal selesai. Tanggal selesai tidak boleh lebih awal.';
    updateReportDynamic();
    return;
  }
  if (range.to - range.from > 31 * 86400000) {
    state.reportError = 'Periode laporan paling panjang 31 hari.';
    updateReportDynamic();
    return;
  }
  state.reportLoading = true;
  state.reportError = '';
  updateReportDynamic();
  var qs = 'from=' + encodeURIComponent(new Date(range.from).toISOString()) +
    '&to=' + encodeURIComponent(new Date(range.to).toISOString());
  window
    .fetch('/api/report?' + qs, { credentials: 'same-origin' })
    .then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok) throw new Error(body && body.error ? body.error : 'Server menolak permintaan laporan.');
        return body;
      });
    })
    .then(function (body) {
      state.report = body;
      state.reportLoading = false;
      updateReportDynamic();
    })
    .catch(function (err) {
      state.reportLoading = false;
      state.reportError = (err && err.message) || 'Laporan gagal dibuat. Periksa koneksi ke server.';
      updateReportDynamic();
    });
}

function mountReportScaffold(main) {
  var today = wibDateKey(Date.now());
  var weekAgo = wibDateKey(Date.now() - 6 * 86400000);
  if (!state.reportFrom) state.reportFrom = weekAgo;
  if (!state.reportTo) state.reportTo = today;

  main.innerHTML =
    '<div class="page-stack report-page">' +
    '<header class="page-head no-print">' +
    '<div>' +
    '<h1>Laporan</h1>' +
    '<p class="page-lead">Rangkuman peringatan, lalu lintas, dan tindakan yang sudah diambil untuk satu periode. Laporan bisa disimpan sebagai PDF untuk arsip atau diserahkan ke atasan.</p>' +
    '</div>' +
    '</header>' +
    '<section class="report-controls no-print" aria-label="Atur periode laporan">' +
    '<fieldset class="report-presets"><legend>Periode</legend>' +
    REPORT_PRESETS.map(function (p) {
      return (
        '<label class="report-preset"><input type="radio" name="report-preset" value="' + p.id + '"' +
        (state.reportPreset === p.id ? ' checked' : '') + '><span>' + p.label + '</span></label>'
      );
    }).join('') +
    '</fieldset>' +
    '<div class="report-dates" id="report-dates"' + (state.reportPreset === 'custom' ? '' : ' hidden') + '>' +
    '<label class="act-date">Dari <input type="date" id="report-from" max="' + today + '" value="' + escapeHtml(state.reportFrom) + '"></label>' +
    '<label class="act-date">Sampai <input type="date" id="report-to" max="' + today + '" value="' + escapeHtml(state.reportTo) + '"></label>' +
    '</div>' +
    '<div class="report-buttons">' +
    '<button type="button" class="btn btn-primary" data-action="report-generate">Buat laporan</button>' +
    '<button type="button" class="btn" data-action="report-print" id="report-print-btn" disabled>Unduh PDF</button>' +
    '</div>' +
    '<p class="report-hint">Unduh PDF membuka jendela cetak. Pilih <strong>Simpan sebagai PDF</strong> pada bagian tujuan printer.</p>' +
    '</section>' +
    '<div id="report-zone" aria-live="polite"></div>' +
    '</div>';

  if (!state.report && !state.reportLoading) generateReport();
  else updateReportDynamic();
}

function reportSeriesSvg(series) {
  var pts = (series && series.points) || [];
  if (!pts.length) return '<p class="report-empty">Tidak ada lalu lintas tercatat pada periode ini.</p>';
  var W = 680, H = 150, padL = 36, padB = 22, padT = 8;
  var max = 1;
  pts.forEach(function (p) { max = Math.max(max, p.requests || 0, p.authFail || 0); });
  var step = (W - padL) / pts.length;
  var bw = Math.max(1, step * 0.7);
  var y = function (v) { return padT + (H - padT - padB) * (1 - v / max); };
  var daily = series.bucketMs >= 86400000;
  var bars = pts.map(function (p, i) {
    var x = padL + i * step + (step - bw) / 2;
    var hReq = (H - padT - padB) * ((p.requests || 0) / max);
    var hFail = (H - padT - padB) * ((p.authFail || 0) / max);
    var mark = p.alerts ? '<circle cx="' + (x + bw / 2).toFixed(1) + '" cy="' + (y(p.requests || 0) - 5).toFixed(1) + '" r="2.6" class="rs-alert"/>' : '';
    return (
      '<rect x="' + x.toFixed(1) + '" y="' + y(p.requests || 0).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0, hReq).toFixed(1) + '" class="rs-req"/>' +
      '<rect x="' + x.toFixed(1) + '" y="' + y(p.authFail || 0).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0, hFail).toFixed(1) + '" class="rs-fail"/>' +
      mark
    );
  }).join('');
  var labelEvery = Math.max(1, Math.ceil(pts.length / 8));
  var labels = pts.map(function (p, i) {
    if (i % labelEvery !== 0) return '';
    var x = padL + i * step + step / 2;
    var txt = daily ? formatWib(p.startUtc, { dateOnly: true }) : formatWib(p.startUtc, { timeOnly: true });
    if (!daily && (i === 0 || formatWib(p.startUtc, { timeOnly: true }) === '00.00')) {
      txt = formatWib(p.startUtc, { dateOnly: true }) + ' ' + formatWib(p.startUtc, { timeOnly: true });
    }
    var anchor = i === 0 ? 'start' : i + labelEvery >= pts.length ? 'end' : 'middle';
    if (anchor === 'start') x = padL + i * step;
    if (anchor === 'end') x = padL + (i + 1) * step;
    return '<text x="' + x.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="' + anchor + '" class="rs-label">' + escapeHtml(txt) + '</text>';
  }).join('');
  var grid =
    '<line x1="' + padL + '" x2="' + W + '" y1="' + y(max).toFixed(1) + '" y2="' + y(max).toFixed(1) + '" class="rs-grid"/>' +
    '<line x1="' + padL + '" x2="' + W + '" y1="' + y(0).toFixed(1) + '" y2="' + y(0).toFixed(1) + '" class="rs-axis"/>' +
    '<text x="' + (padL - 6) + '" y="' + (y(max) + 4).toFixed(1) + '" text-anchor="end" class="rs-label">' + fmtNum(max) + '</text>' +
    '<text x="' + (padL - 6) + '" y="' + (y(0) + 4).toFixed(1) + '" text-anchor="end" class="rs-label">0</text>';
  return (
    '<svg class="report-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Grafik request dan login gagal per ' + (daily ? 'hari' : 'jam') + '">' +
    grid + bars + labels +
    '</svg>' +
    '<p class="report-legend"><span class="lg lg-req"></span>Request per ' + (daily ? 'hari' : 'jam') +
    '<span class="lg lg-fail"></span>Login gagal<span class="lg lg-alert"></span>Ada peringatan</p>'
  );
}

function reportNarrative(r) {
  var s = r.summary;
  var sev = s.bySeverity || {};
  var parts = [];
  parts.push(
    'Selama periode ini aplikasi ZenPrimax menerima ' + fmtNum(s.requests) + ' request dari ' +
    fmtNum(s.distinctIps) + ' alamat IP berbeda, dengan ' + fmtNum(s.blocked) + ' request diblokir firewall.'
  );
  parts.push(
    'Tercatat ' + fmtNum(s.authFail) + ' login gagal dan ' + fmtNum(s.authSuccess) + ' login berhasil, serta ' +
    fmtNum(s.claims) + ' klaim refund atau garansi.'
  );
  if (s.alerts) {
    var sevBits = ['critical', 'high', 'medium', 'low']
      .filter(function (k) { return sev[k]; })
      .map(function (k) { return fmtNum(sev[k]) + ' ' + SEV_LABEL[k]; });
    parts.push('WARDEN membuat ' + fmtNum(s.alerts) + ' peringatan (' + sevBits.join(', ') + ').');
    var open = (s.byDisposition && s.byDisposition.unacknowledged) || 0;
    parts.push(!open ? 'Semua peringatan sudah dicek.' : open === s.alerts ? 'Saat laporan dibuat, belum ada satu pun yang dicek.' : fmtNum(open) + ' di antaranya belum dicek saat laporan dibuat.');
  } else {
    parts.push('Tidak ada peringatan yang muncul.');
  }
  if (s.responseActions) parts.push('Tim mengambil ' + fmtNum(s.responseActions) + ' tindakan respons ke aplikasi.');
  return parts.join(' ');
}

function reportTable(headers, rows, emptyText, cls) {
  if (!rows.length) return '<p class="report-empty">' + emptyText + '</p>';
  return (
    '<table class="report-table' + (cls ? ' ' + cls : '') + '"><thead><tr>' +
    headers.map(function (h) {
      return '<th' + (h.num ? ' class="num"' : '') + ' scope="col">' + h.label + '</th>';
    }).join('') +
    '</tr></thead><tbody>' + rows.join('') + '</tbody></table>'
  );
}

function renderReportDoc(r) {
  var s = r.summary;
  var periodText =
    formatWib(r.period.fromUtc, { year: true }) + ' sampai ' + formatWib(r.period.toUtc, { year: true }) + ' WIB';

  var figures = [
    ['Request ke aplikasi', s.requests],
    ['Diblokir firewall', s.blocked],
    ['IP unik', s.distinctIps],
    ['Login gagal', s.authFail],
    ['Login berhasil', s.authSuccess],
    ['Klaim refund/garansi', s.claims],
    ['Peringatan', s.alerts],
    ['Tindakan respons', s.responseActions]
  ];

  var ruleRows = r.rules.map(function (x) {
    return '<tr><td>' + renderSeverityBadge(x.worst) + '</td><td><span class="mono">' + escapeHtml(x.ruleId) + '</span> ' +
      escapeHtml(x.name) + '</td><td class="num">' + fmtNum(x.alerts) + '</td><td class="num">' + fmtNum(x.events) + '</td></tr>';
  });

  var alertRows = r.alerts.map(function (a) {
    return '<tr><td>' + renderSeverityBadge(a.severity) + '</td><td>' + escapeHtml(a.title) +
      '<div class="report-sub"><span class="mono">' + escapeHtml(a.id) + '</span>, aturan ' + escapeHtml(a.ruleId) +
      (a.sourceIp ? ', sumber <span class="mono">' + escapeHtml(a.sourceIp) + '</span>' : '') + '</div></td>' +
      '<td class="num">' + fmtNum(a.eventCount) + '</td><td>' + escapeHtml(formatDisposition(a.disposition)) + '</td>' +
      '<td class="nowrap">' + escapeHtml(formatWib(a.lastSeenUtc)) + '</td></tr>';
  });

  var ipRows = r.topIps.slice(0, 10).map(function (x) {
    return '<tr><td class="mono">' + escapeHtml(x.ip) + '</td><td class="num">' + fmtNum(x.requests) + '</td><td class="num">' +
      fmtNum(x.authFail) + '</td><td class="num">' + fmtNum(x.blocked) + '</td><td class="num">' + fmtNum(x.alerts) + '</td></tr>';
  });

  var accRows = r.topAccounts.slice(0, 10).map(function (x) {
    return '<tr><td class="mono">' + escapeHtml(x.username) + '</td><td class="num">' + fmtNum(x.authFail) + '</td><td class="num">' +
      fmtNum(x.authSuccess) + '</td><td class="num">' + fmtNum(x.claims) + '</td><td class="num">' + fmtNum(x.ips) + '</td></tr>';
  });

  var actRows = r.actions.map(function (x) {
    var res = x.delivered === null ? '-' : x.delivered ? 'Terkirim ke aplikasi' : 'Gagal terkirim';
    return '<tr><td class="nowrap">' + escapeHtml(formatWib(x.tsUtc, { seconds: true })) + '</td><td>' +
      escapeHtml(AUDIT_ACTION_LABEL[x.action] || x.action) + '</td><td class="mono">' + escapeHtml(x.target || '-') +
      '</td><td>' + escapeHtml(x.actor) + '</td><td>' + res + '</td></tr>';
  });

  var incRows = r.incidents.map(function (x) {
    return '<tr><td class="mono">' + escapeHtml(x.id) + '</td><td>' + escapeHtml(x.title) + '</td><td>' +
      renderSeverityBadge(x.severity) + '</td><td>' + escapeHtml(formatIncidentStatus(x.status)) + '</td><td class="nowrap">' +
      escapeHtml(formatWib(x.openedUtc)) + '</td></tr>';
  });

  var srcRows = r.eventsBySource.map(function (x) {
    return '<tr><td class="mono">' + escapeHtml(x.source) + '</td><td>' + escapeHtml(EVENT_TYPE_LABEL[x.eventType] || x.eventType) +
      '</td><td class="num">' + fmtNum(x.n) + '</td></tr>';
  });

  var integ = r.integrity || {};
  var evOk = integ.events && integ.events.intact;
  var auOk = integ.audit && integ.audit.intact;
  var integText = evOk && auOk
    ? 'Rantai hash utuh. ' + fmtNum(integ.events.checked) + ' event dan ' + fmtNum(integ.audit.checked) +
      ' catatan audit diperiksa ulang dan tidak ada yang diubah sejak dicatat.'
    : 'Rantai hash TIDAK utuh. Ada data event atau catatan audit yang berubah setelah dicatat. Laporan ini perlu diperiksa sebelum dipakai sebagai bukti.';

  return (
    '<article class="report-doc">' +
    '<header class="report-doc-head">' +
    '<div class="report-brand"><span class="report-brand-name">WARDEN</span><span>Pemantauan keamanan ZenPrimax.id</span></div>' +
    '<h2 class="report-title">' + escapeHtml(r.title) + '</h2>' +
    '<dl class="report-meta">' +
    '<dt>Periode</dt><dd>' + escapeHtml(periodText) + '</dd>' +
    '<dt>Dibuat</dt><dd>' + escapeHtml(formatWib(r.generatedAt, { year: true, seconds: true })) + ' WIB oleh ' + escapeHtml(r.generatedBy) + '</dd>' +
    '</dl>' +
    '</header>' +

    '<section class="report-sec"><h3>Ringkasan</h3>' +
    '<p class="report-narr">' + escapeHtml(reportNarrative(r)) + '</p>' +
    '<dl class="report-figs">' +
    figures.map(function (f) { return '<div><dt>' + f[0] + '</dt><dd>' + fmtNum(f[1]) + '</dd></div>'; }).join('') +
    '</dl></section>' +

    '<section class="report-sec"><h3>Lalu lintas selama periode</h3>' + reportSeriesSvg(r.series) + '</section>' +

    '<section class="report-sec"><h3>Peringatan per aturan deteksi</h3>' +
    reportTable([{ label: 'Bahaya' }, { label: 'Aturan' }, { label: 'Peringatan', num: true }, { label: 'Kejadian', num: true }],
      ruleRows, 'Tidak ada aturan yang terpicu.') + '</section>' +

    '<section class="report-sec"><h3>Daftar peringatan</h3>' +
    reportTable([{ label: 'Bahaya' }, { label: 'Peringatan' }, { label: 'Kejadian', num: true }, { label: 'Status' }, { label: 'Terakhir (WIB)' }],
      alertRows, 'Tidak ada peringatan pada periode ini.', 'report-alerts') +
    (r.alertsTruncated ? '<p class="report-note">Hanya 200 peringatan terbaru yang ditampilkan.</p>' : '') +
    '</section>' +

    '<div class="report-two">' +
    '<section class="report-sec"><h3>IP paling aktif</h3>' +
    reportTable([{ label: 'IP' }, { label: 'Request', num: true }, { label: 'Login gagal', num: true }, { label: 'Diblokir', num: true }, { label: 'Peringatan', num: true }],
      ipRows, 'Tidak ada data IP.') + '</section>' +
    '<section class="report-sec"><h3>Akun dengan login gagal terbanyak</h3>' +
    reportTable([{ label: 'Akun' }, { label: 'Gagal', num: true }, { label: 'Berhasil', num: true }, { label: 'Klaim', num: true }, { label: 'IP', num: true }],
      accRows, 'Tidak ada data akun.') + '</section>' +
    '</div>' +

    '<section class="report-sec"><h3>Tindakan yang diambil</h3>' +
    reportTable([{ label: 'Waktu (WIB)' }, { label: 'Tindakan' }, { label: 'Sasaran' }, { label: 'Oleh' }, { label: 'Hasil' }],
      actRows, 'Belum ada tindakan yang tercatat pada periode ini.') + '</section>' +

    '<section class="report-sec"><h3>Kasus yang dibuka</h3>' +
    reportTable([{ label: 'ID' }, { label: 'Judul' }, { label: 'Bahaya' }, { label: 'Status' }, { label: 'Dibuka (WIB)' }],
      incRows, 'Tidak ada kasus baru pada periode ini.') + '</section>' +

    '<section class="report-sec"><h3>Sumber data</h3>' +
    reportTable([{ label: 'Sumber' }, { label: 'Jenis kejadian' }, { label: 'Jumlah', num: true }], srcRows, 'Tidak ada event.') +
    '</section>' +

    '<section class="report-sec report-integrity ' + (evOk && auOk ? 'is-ok' : 'is-bad') + '"><h3>Keaslian data</h3>' +
    '<p>' + escapeHtml(integText) + '</p>' +
    '<p class="report-fp">Sidik jari laporan (SHA-256)<br><span class="mono">' + escapeHtml(r.fingerprint) + '</span></p>' +
    '<p class="report-note">Sidik jari ini juga tersimpan di catatan audit WARDEN. Cocokkan nilainya untuk memastikan salinan PDF tidak diubah.</p>' +
    '</section>' +
    '</article>'
  );
}

function updateReportDynamic() {
  var zone = document.getElementById('report-zone');
  if (!zone) return;
  var dates = document.getElementById('report-dates');
  if (dates) dates.hidden = state.reportPreset !== 'custom';
  var printBtn = document.getElementById('report-print-btn');
  if (printBtn) printBtn.disabled = !state.report || state.reportLoading;
  var genBtn = main_q('[data-action="report-generate"]');
  if (genBtn) {
    genBtn.disabled = !!state.reportLoading;
    genBtn.textContent = state.reportLoading ? 'Menyusun laporan...' : 'Buat laporan';
  }
  var html = '';
  if (state.reportError) {
    html += '<p class="report-error" role="alert">' + escapeHtml(state.reportError) + '</p>';
  }
  if (state.report) html += renderReportDoc(state.report);
  else if (!state.reportError) html += '<p class="report-empty">Laporan sedang disusun.</p>';
  zone.innerHTML = html;
}
