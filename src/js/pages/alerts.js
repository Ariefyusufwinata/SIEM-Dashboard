// Halaman Peringatan: ringkasan status, antrean peringatan, dan panel detail.
'use strict';

var ALERT_PLAIN_GUIDE = {
  'ALT-9408': {
    headline: 'Program mencurigakan mencoba membaca data kata sandi Windows',
    whatHappened: 'Aplikasi tidak dikenal (diag_sync.exe) mencoba mengakses memori sistem tempat Windows menyimpan kata sandi pengguna.',
    impact: 'Jika berhasil, penyerang bisa mencuri akun dan masuk ke komputer atau server lain di kantor.',
    advice: 'Segera putuskan koneksi jaringan perangkat ini agar tidak menyebar, lalu minta tim IT memeriksa file diag_sync.exe.'
  },
  'ALT-9407': {
    headline: 'Serangan tebak kata sandi massal ke halaman login',
    whatHappened: 'Satu alamat luar (203.0.113.88) mencoba masuk ratusan kali (412 percobaan) ke berbagai akun secara bersamaan.',
    impact: 'Jika ada karyawan yang memakai kata sandi lemah atau sama di banyak tempat, akunnya bisa dibobol.',
    advice: 'Blokir alamat IP pengirim dan pastikan akun yang disasar sudah mengaktifkan verifikasi dua langkah (2FA).'
  },
  'ALT-9405': {
    headline: 'Skrip tersembunyi mencoba mengunduh file dari luar',
    whatHappened: 'Penjadwal tugas Windows menjalankan perintah PowerShell yang disamarkan untuk menghubungi server luar.',
    impact: 'Pola ini sering dipakai untuk mengunduh program berbahaya (malware) secara diam-diam.',
    advice: 'Periksa kasus terkait (INC-310) dan putuskan jaringan komputer ini sampai pembersihan selesai.'
  },
  'ALT-9402': {
    headline: 'Pengiriman data mencurigakan lewat jalur DNS',
    whatHappened: 'Server database mengirim ratusan permintaan DNS dengan nama acak dan panjang ke alamat luar.',
    impact: 'Teknik ini sering dipakai untuk menyelundupkan data keluar atau menerima perintah jarak jauh tanpa ketahuan firewall biasa.',
    advice: 'Periksa proses agentd di server db-ledger-02.internal dan pantau lalu lintas keluarnya.'
  },
  'ALT-9398': {
    headline: 'Hak akses admin penuh diberikan di luar prosedur resmi',
    whatHappened: 'Akun sistem staging mendapat hak akses tertinggi (cluster-admin) secara manual, bukan lewat jalur deployment resmi.',
    impact: 'Siapa pun yang memegang akun ini bisa mengontrol atau menghapus seluruh layanan di cluster.',
    advice: 'Segera cek kasus INC-309 untuk mencabut hak akses sementara dan pastikan siapa yang membuatnya.'
  },
  'ALT-9394': {
    headline: 'Akses folder admin antar segmen jaringan',
    whatHappened: 'Satu komputer mencoba membuka folder administratif (ADMIN$) di server file lintas segmen jaringan.',
    impact: 'Bisa menandakan upaya pergerakan penyerang dari satu komputer ke server lain, meski bisa juga aktivitas admin IT.',
    advice: 'Konfirmasi ke tim IT apakah ada pemeliharaan di filesrv-ops-01.internal pada jam tersebut.'
  },
  'ALT-9389': {
    headline: 'Pengiriman arsip data besar ke luar jaringan (> 250 MB)',
    whatHappened: 'Server ci-artifact-03.internal mengirim file berukuran besar ke server luar di luar jadwal rutin.',
    impact: 'Berpotensi kebocoran data jika bukan proses backup resmi.',
    advice: 'Peringatan ini sudah ditandai aman (sinkronisasi mirror CI terverifikasi). Tidak perlu tindakan lanjut kecuali ada anomali baru.'
  },
  'ALT-9381': {
    headline: 'Percobaan login SSH gagal berulang kali dari jaringan internal',
    whatHappened: 'Perangkat 192.0.2.201 gagal menegosiasikan kunci login SSH sebanyak 17 kali ke server bastion.',
    impact: 'Risiko rendah, biasanya terjadi karena konfigurasi kunci SSH lama yang sudah tidak didukung server.',
    advice: 'Perbarui jenis kunci SSH pada perangkat pengirim agar tidak terus gagal.'
  }
};

function toStepsList(textOrSteps) {
  if (Array.isArray(textOrSteps)) return textOrSteps;
  return String(textOrSteps || '')
    .split(/\.\s+/)
    .map(function (s) { return s.trim().replace(/\.$/, ''); })
    .filter(Boolean)
    .map(function (s) { return s + '.'; });
}

function getPlainAlertGuide(alert) {
  if (ALERT_PLAIN_GUIDE[alert.id]) {
    var g = ALERT_PLAIN_GUIDE[alert.id];
    return {
      headline: g.headline,
      whatHappened: g.whatHappened,
      impact: g.impact,
      advice: g.advice,
      steps: toStepsList(g.advice)
    };
  }
  if (RULE_PLAIN_GUIDE[alert.ruleId]) {
    var rg = RULE_PLAIN_GUIDE[alert.ruleId];
    return {
      headline: alert.title,
      whatHappened: rg.whatHappened,
      impact: rg.impact,
      advice: rg.steps.join(' '),
      steps: rg.steps
    };
  }
  var fallbackAdvice = 'Periksa aset terdampak dan tandai status peringatan setelah dicek.';
  return {
    headline: alert.title,
    whatHappened: 'Sistem mendeteksi ' + alert.eventCount + ' aktivitas pada ' + alert.affectedHost + ' dari alamat ' + alert.sourceIp + '.',
    impact: 'Kategori ancaman: ' + formatTacticLabel(alert.mitreTactic) + '.',
    advice: fallbackAdvice,
    steps: [fallbackAdvice]
  };
}

function getAlertEntity(alert) {
  try {
    var p = JSON.parse(alert.rawPayload || '{}');
    return p.entity || {};
  } catch (_err) {
    return {};
  }
}

function isRoutableIp(ip) {
  return Boolean(ip) && ip !== '0.0.0.0' && ip !== 'unknown' && ip !== '127.0.0.1';
}

// Tombol respons nyata: dikirim ke /api/response-actions lalu diteruskan ke webhook aplikasi target.
function renderResponseButtons(alert) {
  var entity = getAlertEntity(alert);
  var html = '';
  var ip = entity.ip || (Array.isArray(entity.ips) && entity.ips[0]) || alert.sourceIp;
  var disabled = state.actionPending ? ' disabled' : '';
  if (isRoutableIp(ip)) {
    html +=
      '<button type="button" class="btn btn-danger" data-action="response-action" data-response="block_ip" data-target="' +
      escapeHtml(ip) + '" data-alert-id="' + escapeHtml(alert.id) + '"' + disabled + '>Blokir IP ' + escapeHtml(ip) + '</button>';
  }
  if (entity.user) {
    html +=
      '<button type="button" class="btn btn-danger" data-action="response-action" data-response="lock_account" data-target="' +
      escapeHtml(entity.user) + '" data-alert-id="' + escapeHtml(alert.id) + '"' + disabled + '>Kunci akun</button>';
    if (alert.ruleId === 'Z04' || alert.ruleId === 'Z05') {
      html +=
        '<button type="button" class="btn btn-danger" data-action="response-action" data-response="hold_refunds" data-target="' +
        escapeHtml(entity.user) + '" data-alert-id="' + escapeHtml(alert.id) + '"' + disabled + '>Tahan refund</button>';
    }
  }
  return html;
}

function openResponseConfirmDialog(alertId, action, target, triggerEl) {
  var dialog = document.getElementById('confirm-action-dialog');
  var titleEl = document.getElementById('confirm-action-title');
  var bodyEl = document.getElementById('confirm-action-body');
  var cancelBtn = document.getElementById('confirm-action-cancel');
  var submitBtn = document.getElementById('confirm-action-submit');
  if (!dialog || typeof dialog.showModal !== 'function' || !titleEl || !bodyEl || !cancelBtn || !submitBtn) {
    runResponseAction(alertId, action, target);
    return;
  }

  var actorSuffix = state.currentUser ? ' atas nama ' + state.currentUser : '';
  var title = 'Jalankan tindakan ini?';
  var body = 'Tindakan tercatat di audit log' + actorSuffix + '.';
  var fallbackLabel = 'Lanjutkan';

  if (action === 'block_ip') {
    title = 'Blokir IP ' + target + '?';
    body = 'Semua request dari IP ini ke ZenPrimax akan ditolak sampai data lab di-reset. Tindakan tercatat di audit log' + actorSuffix + '.';
    fallbackLabel = 'Blokir IP ' + target;
  } else if (action === 'lock_account') {
    title = 'Kunci akun ' + target + '?';
    body = 'Akun ' + target + ' tidak bisa login ke ZenPrimax sampai dibuka kembali. Tindakan tercatat di audit log' + actorSuffix + '.';
    fallbackLabel = 'Kunci akun';
  } else if (action === 'hold_refunds') {
    title = 'Tahan refund ' + target + '?';
    body = 'Pencairan refund untuk akun ' + target + ' akan ditahan sementara sampai ditinjau. Tindakan tercatat di audit log' + actorSuffix + '.';
    fallbackLabel = 'Tahan refund';
  }

  titleEl.textContent = title;
  bodyEl.textContent = body;
  submitBtn.textContent = (triggerEl && triggerEl.textContent.trim()) || fallbackLabel;

  state.pendingConfirmAction = {
    alertId: alertId,
    action: action,
    target: target,
    triggerEl: triggerEl || null
  };

  dialog.showModal();
  cancelBtn.focus();
}

function getFilteredAlerts() {
  var q = state.triageSearch.trim().toLowerCase();
  return state.alerts.filter(function (a) {
    if (state.triageSeverity !== 'all' && a.severity !== state.triageSeverity) {
      return false;
    }
    if (state.triageDisposition !== 'all' && a.disposition !== state.triageDisposition) {
      return false;
    }
    if (state.selectedHour !== null) {
      if (String(state.selectedHour).indexOf('T') !== -1) {
        var seen = String(a.lastSeenUtc || '');
        if (seen < state.selectedHour || (state.selectedHourEnd && seen >= state.selectedHourEnd)) return false;
      } else if (a.hourBucket !== state.selectedHour) {
        return false;
      }
    }
    if (!q) {
      return true;
    }
    return (
      a.id.toLowerCase().indexOf(q) !== -1 ||
      String(a.ruleId || '').toLowerCase().indexOf(q) !== -1 ||
      a.title.toLowerCase().indexOf(q) !== -1 ||
      a.affectedHost.toLowerCase().indexOf(q) !== -1 ||
      a.sourceIp.toLowerCase().indexOf(q) !== -1 ||
      a.mitreTechniqueId.toLowerCase().indexOf(q) !== -1 ||
      a.mitreTactic.toLowerCase().indexOf(q) !== -1
    );
  });
}

function formatAlertTimeRangeWib(alert) {
  var start = formatTimeWib(alert.firstSeenUtc);
  var end = formatTimeWib(alert.lastSeenUtc);
  if (!start || start === '-' || start === end) {
    return (end || start) + ' WIB';
  }
  return start + ' sampai ' + end + ' WIB';
}

function getDispositionStateClass(alert) {
  if (alert.hostIsolated) return 'state done';
  if (alert.disposition === 'investigating') return 'state active';
  if (alert.disposition === 'escalated') return 'state escalated';
  if (alert.disposition === 'suppressed') return 'state faint';
  return 'state';
}

function getQueueRowStatusText(alert) {
  if (alert.hostIsolated) return 'Sudah ditindak';
  return formatDisposition(alert.disposition);
}

function renderStatusBlock(unacked, actedCount) {
  if (!state.connectionOk) {
    return (
      '<div class="status-block is-offline">' +
      '<p class="status-title"><strong>Data tidak diperbarui.</strong> Koneksi ke server SIEM terputus' +
      (state.lastSyncAt ? ' sejak ' + escapeHtml(formatWib(new Date(state.lastSyncAt).toISOString(), { timeOnly: true })) + ' WIB' : '') +
      '. Pastikan <code>bun run start</code> masih berjalan.</p>' +
      '</div>'
    );
  }
  var factParts = [];
  ['critical', 'high', 'medium', 'low'].forEach(function (sev) {
    var n = unacked.filter(function (a) { return a.severity === sev; }).length;
    if (n > 0) {
      factParts.push('<li><span class="mark ' + sev + '" aria-hidden="true"></span>' + n + ' ' + SEV_LABEL[sev] + '</li>');
    }
  });
  if (actedCount > 0) {
    factParts.push('<li class="fact-ok">' + actedCount + ' sudah ditindak</li>');
  }
  var factsHtml = factParts.length ? '<ul class="status-facts" aria-label="Rincian">' + factParts.join('') + '</ul>' : '';

  if (unacked.length === 0) {
    var latest = state.alerts[0];
    return (
      '<div class="status-block is-calm">' +
      '<div class="status-head"><p class="status-title"><strong>Tidak ada peringatan yang perlu dicek.</strong></p>' + factsHtml + '</div>' +
      '<p class="status-calm-note">' +
      (latest
        ? 'Peringatan terakhir tercatat ' + escapeHtml(formatAgo(latest.lastSeenUtc)) + ' (' + escapeHtml(formatWib(latest.lastSeenUtc)) + ' WIB).'
        : 'Belum ada peringatan sejak SIEM dijalankan. Jalankan skenario di halaman Simulasi ZenPrimax Lab untuk mengujinya.') +
      '</p>' +
      '</div>'
    );
  }

  var top = unacked[0];
  var guide = getPlainAlertGuide(top);
  var sev = SEV_LABEL[top.severity] ? top.severity : 'low';
  return (
    '<div class="status-block">' +
    '<div class="status-head">' +
    '<p class="status-title"><strong>' + unacked.length + ' peringatan belum dicek</strong></p>' +
    factsHtml +
    '</div>' +
    '<article class="urgent-card ' + sev + '" aria-labelledby="urgent-title">' +
    '<div class="urgent-body">' +
    '<p class="urgent-label">Paling mendesak</p>' +
    '<h2 id="urgent-title" class="urgent-title">' + escapeHtml(guide.headline) + '</h2>' +
    '<dl class="urgent-meta">' +
    '<div><dt>Bahaya</dt><dd>' + renderSeverityBadge(top.severity) + '</dd></div>' +
    '<div><dt>Aturan</dt><dd>' + escapeHtml(top.ruleId || '-') + '</dd></div>' +
    '<div><dt>Sumber</dt><dd class="data">' + escapeHtml(top.sourceIp || '-') + '</dd></div>' +
    '<div><dt>Kejadian</dt><dd>' + escapeHtml(fmtNum(top.eventCount)) + '</dd></div>' +
    '<div><dt>Terakhir</dt><dd title="' + escapeHtml(formatWhenTooltip(top.lastSeenUtc)) + '">' +
    escapeHtml(formatAgo(top.lastSeenUtc)) +
    ' <span class="faint">(' + escapeHtml(formatWib(top.lastSeenUtc)) + ' WIB)</span></dd></div>' +
    '</dl>' +
    '</div>' +
    '<button type="button" class="btn" data-action="focus-urgent" data-alert-id="' + escapeHtml(top.id) + '">Buka peringatan</button>' +
    '</article>' +
    '</div>'
  );
}

function mountTriageScaffold(main) {
  var updatedLabel = 'Pukul ' + formatTimeWib(state.lastSyncAt ? new Date(state.lastSyncAt).toISOString() : new Date().toISOString()) + ' WIB';
  var headHtml =
    '<div class="page-stack">' +
    '<header class="page-head-triage">' +
    '<h1>Peringatan</h1>' +
    '<span id="triage-updated-time" class="updated">' + escapeHtml(updatedLabel) + '</span>' +
    '</header>';

  if (state.telemetryState !== 'sample') {
    main.innerHTML = headHtml + renderTelemetryStateOverride('triage') + '</div>';
    return;
  }

  main.innerHTML =
    headHtml +
    '<div id="triage-posture-zone">' +
    '<div id="triage-status-slot"></div>' +
    '<div id="triage-kpi-zone"></div>' +
    '<div class="triage-overview">' +
    '<div id="triage-chart-zone"></div>' +
    '<div id="triage-recent-zone"></div>' +
    '</div>' +
    '<div class="filters" role="group" aria-label="Saring peringatan">' +
    '<div id="triage-severity" class="sev-chips" role="group" aria-label="Saring tingkat bahaya"></div>' +
    '<span class="gap"></span>' +
    '<select id="triage-disposition" class="chip" aria-label="Status">' +
    '<option value="all">Semua status</option>' +
    '<option value="unacknowledged">Belum dicek</option>' +
    '<option value="investigating">Sedang diperiksa</option>' +
    '<option value="escalated">Jadi kasus</option>' +
    '<option value="suppressed">Bukan ancaman</option>' +
    '</select>' +
    '<input id="triage-search" class="search" type="search" placeholder="Cari akun, IP, atau aturan" aria-label="Cari peringatan" value="' +
    escapeHtml(state.triageSearch) +
    '">' +
    '</div>' +
    '</div>' +
    '<div id="triage-clear-zone"></div>' +
    '<div id="triage-workbench-zone"></div>' +
    '</div>';

  updateTriageDynamic();
}

function updateTriageDynamic() {
  var postureZone = document.getElementById('triage-posture-zone');
  var statusSlot = document.getElementById('triage-status-slot');
  var sevChips = document.getElementById('triage-severity');
  var chartZone = document.getElementById('triage-chart-zone');
  var clearZone = document.getElementById('triage-clear-zone');
  var wbZone = document.getElementById('triage-workbench-zone');
  if (!postureZone || !chartZone || !wbZone) {
    return;
  }

  var updatedEl = document.getElementById('triage-updated-time');
  if (updatedEl) {
    updatedEl.textContent =
      'Pukul ' +
      formatTimeWib(state.lastSyncAt ? new Date(state.lastSyncAt).toISOString() : new Date().toISOString()) +
      ' WIB';
  }

  var searchInput = document.getElementById('triage-search');
  if (searchInput && document.activeElement !== searchInput && searchInput.value !== state.triageSearch) {
    searchInput.value = state.triageSearch;
  }
  var dispSelect = document.getElementById('triage-disposition');
  if (dispSelect && dispSelect.value !== state.triageDisposition) {
    dispSelect.value = state.triageDisposition;
  }

  var unacked = state.alerts
    .filter(function (a) { return a.disposition === 'unacknowledged'; })
    .sort(function (a, b) {
      var rDiff = getSeverityRank(b.severity) - getSeverityRank(a.severity);
      if (rDiff !== 0) return rDiff;
      return String(b.lastSeenUtc || '').localeCompare(String(a.lastSeenUtc || ''));
    });
  var actedCount = getIsolatedHostCount();
  var actedClause = actedCount > 0 ? ' ' + actedCount + ' sudah ditindak hari ini.' : '';

  var statusHtml = renderStatusBlock(unacked, actedCount);
  if (statusSlot) {
    statusSlot.innerHTML = statusHtml;
  }

  var sevCounts = {
    all: state.alerts.length,
    critical: state.alerts.filter(function (a) { return a.severity === 'critical'; }).length,
    high: state.alerts.filter(function (a) { return a.severity === 'high'; }).length,
    medium: state.alerts.filter(function (a) { return a.severity === 'medium'; }).length,
    low: state.alerts.filter(function (a) { return a.severity === 'low'; }).length
  };
  var chipDefs = [
    { key: 'all', label: 'Semua', mark: '' },
    { key: 'critical', label: 'Kritis', mark: 'critical' },
    { key: 'high', label: 'Tinggi', mark: 'high' },
    { key: 'medium', label: 'Sedang', mark: 'medium' },
    { key: 'low', label: 'Rendah', mark: 'low' }
  ];
  if (sevChips) {
    sevChips.innerHTML = chipDefs
      .map(function (c) {
        var count = sevCounts[c.key];
        var active = state.triageSeverity === c.key;
        var disabledAttr = c.key !== 'all' && count === 0 ? ' disabled' : '';
        var markHtml = c.mark ? '<span class="mark ' + c.mark + '" aria-hidden="true"></span>' : '';
        return (
          '<button type="button" class="chip" data-action="set-triage-severity" data-sev="' +
          c.key +
          '" aria-pressed="' +
          String(active) +
          '"' +
          disabledAttr +
          '>' +
          markHtml +
          '<span>' +
          c.label +
          '</span> <span class="n">' +
          count +
          '</span></button>'
        );
      })
      .join('');
  }

  renderActivityChart(chartZone);
  var kpiZone = document.getElementById('triage-kpi-zone');
  if (kpiZone) renderKpiCards(kpiZone);
  var recentZone = document.getElementById('triage-recent-zone');
  if (recentZone) renderRecentAlerts(recentZone);

  var hasFilters =
    state.triageSearch.trim().length > 0 ||
    state.triageSeverity !== 'all' ||
    state.triageDisposition !== 'all' ||
    state.selectedHour !== null;

  if (clearZone) {
    clearZone.innerHTML = hasFilters
      ? '<div class="filter-active-bar">' +
        '<span class="faint">Penyaring aktif' +
        (state.selectedHour
          ? ' (' +
            escapeHtml(
              String(state.selectedHour).indexOf('T') !== -1
                ? formatWib(state.selectedHour) + ' sampai ' + formatWib(state.selectedHourEnd, { timeOnly: true }) + ' WIB'
                : 'pukul ' + utcHourToWib(state.selectedHour) + ' WIB'
            ) +
            ')'
          : '') +
        '</span>' +
        '<button type="button" class="btn btn-compact btn-text" data-action="reset-triage-filters">Hapus filter</button>' +
        '</div>'
      : '';
  }

  var filtered = getFilteredAlerts();
  if (filtered.length === 0) {
    wbZone.innerHTML =
      state.alerts.length === 0
        ? '<section class="state-panel"><p class="state-desc">Belum ada peringatan. Jalankan skenario di halaman Simulasi ZenPrimax Lab untuk mengujinya.</p></section>'
        : '<section class="state-panel"><p class="state-desc">Tidak ada peringatan yang cocok dengan penyaring ini.</p><button type="button" class="btn" data-action="reset-triage-filters">Hapus filter</button></section>';
    return;
  }

  var activeAlert =
    filtered.find(function (a) {
      return a.id === state.selectedAlertId;
    }) || filtered[0];

  var plainGuide = getPlainAlertGuide(activeAlert);

  var rowsHtml = filtered
    .map(function (alert) {
      var isSel = activeAlert.id === alert.id;
      var rowGuide = getPlainAlertGuide(alert);
      var subLine = (alert.ruleId ? alert.ruleId + ', ' : '') + formatTacticLabel(alert.mitreTactic);
      var sevClass = alert.severity === 'critical' || alert.severity === 'high' || alert.severity === 'medium' || alert.severity === 'low' ? alert.severity : 'low';
      return (
        '<tr class="triage-row ' +
        sevClass +
        '" tabindex="0" data-action="select-alert" data-alert-id="' +
        escapeHtml(alert.id) +
        '" aria-selected="' +
        String(isSel) +
        '">' +
        '<td data-label="Bahaya">' +
        renderSeverityBadge(alert.severity) +
        '</td>' +
        '<td class="col-title" data-label="Peringatan">' +
        '<div class="row-title">' +
        escapeHtml(rowGuide.headline) +
        '</div>' +
        '<div class="row-sub">' +
        escapeHtml(subLine) +
        '</div>' +
        '<div class="row-meta">' +
        '<span class="row-src"><span class="faint">Sumber</span> <span class="data">' +
        escapeHtml(alert.sourceIp) +
        '</span></span>' +
        '<span class="' +
        getDispositionStateClass(alert) +
        '">' +
        escapeHtml(getQueueRowStatusText(alert)) +
        '</span>' +
        '</div>' +
        '</td>' +
        '<td class="num" data-label="Kejadian">' +
        escapeHtml(fmtNum(alert.eventCount)) +
        '</td>' +
        '<td class="col-when" data-label="Terakhir" title="' +
        escapeHtml(formatWhenTooltip(alert.lastSeenUtc)) +
        '">' +
        '<span class="when-ago">' +
        escapeHtml(formatAgo(alert.lastSeenUtc)) +
        '</span>' +
        '<span class="when-at">' +
        escapeHtml(formatWib(alert.lastSeenUtc)) +
        '</span>' +
        '</td>' +
        '</tr>'
      );
    })
    .join('');

  var responseButtonsHtml = renderResponseButtons(activeAlert);
  var respondBoxHtml = responseButtonsHtml
    ? '<div class="respond">' +
      '<p>Tindakan ini langsung diterapkan di aplikasi ZenPrimax dan tercatat di audit log.</p>' +
      '<div class="row">' +
      responseButtonsHtml +
      '</div>' +
      '</div>'
    : '';

  var primaryBtnHtml = '';
  var makeCaseSecondaryBtn = '';
  if (activeAlert.disposition === 'unacknowledged') {
    primaryBtnHtml =
      '<button type="button" class="btn primary" data-action="set-disposition" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '" data-disposition="investigating">Mulai periksa</button>';
    makeCaseSecondaryBtn =
      '<button type="button" class="btn" data-action="promote-incident" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.linkedIncidentId ? 'Lihat kasus ' + escapeHtml(activeAlert.linkedIncidentId) : 'Buat kasus') +
      '</button>';
  } else if (activeAlert.disposition === 'investigating' && !activeAlert.linkedIncidentId) {
    primaryBtnHtml =
      '<button type="button" class="btn primary" data-action="promote-incident" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">Jadikan kasus</button>';
  } else {
    makeCaseSecondaryBtn =
      '<button type="button" class="btn" data-action="promote-incident" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.linkedIncidentId ? 'Lihat kasus ' + escapeHtml(activeAlert.linkedIncidentId) : 'Buat kasus') +
      '</button>';
  }

  var suppressBtnHtml =
    activeAlert.disposition !== 'suppressed'
      ? '<button type="button" class="btn btn-text" data-action="set-disposition" data-alert-id="' +
        escapeHtml(activeAlert.id) +
        '" data-disposition="suppressed">Tandai bukan ancaman</button>'
      : '<button type="button" class="btn btn-text" data-action="set-disposition" data-alert-id="' +
        escapeHtml(activeAlert.id) +
        '" data-disposition="unacknowledged">Tandai belum dicek</button>';

  var stepsHtml = (plainGuide.steps || [plainGuide.advice])
    .map(function (step) {
      return '<li>' + escapeHtml(step) + '</li>';
    })
    .join('');

  var inspectorCls = 'detail' + (state.mobileInspectorOpen ? ' inspector-open-mobile' : '');

  wbZone.innerHTML =
    '<div class="work">' +
    '<section class="queue" aria-label="Antrean peringatan">' +
    '<table class="queue-table-v2">' +
    '<colgroup><col class="c-sev"><col><col class="c-num"><col class="c-when"></colgroup>' +
    '<thead><tr><th scope="col">Bahaya</th><th scope="col">Peringatan</th><th scope="col" class="num">Kejadian</th><th scope="col">Terakhir</th></tr></thead>' +
    '<tbody>' +
    rowsHtml +
    '</tbody>' +
    '</table>' +
    '</section>' +
    '<aside class="' +
    inspectorCls +
    '" aria-label="Rincian peringatan terpilih">' +
    '<header>' +
    '<div class="detail-head-row">' +
    '<div class="tags">' +
    renderSeverityBadge(activeAlert.severity) +
    '<span>' +
    escapeHtml(formatDisposition(activeAlert.disposition)) +
    '</span>' +
    (activeAlert.hostIsolated ? '<span class="acted">Sudah ditindak</span>' : '') +
    (activeAlert.linkedIncidentId
      ? '<a href="#incidents" class="data">Kasus ' + escapeHtml(activeAlert.linkedIncidentId) + '</a>'
      : '') +
    '</div>' +
    '<button type="button" class="btn btn-compact mobile-close-btn" data-action="close-inspector" aria-label="Tutup panel detail">Tutup</button>' +
    '</div>' +
    '<h2>' +
    escapeHtml(plainGuide.headline) +
    '</h2>' +
    '</header>' +
    '<dl class="facts">' +
    '<dt>Aturan</dt><dd>' +
    escapeHtml((activeAlert.ruleId ? activeAlert.ruleId + ' ' : '') + formatTacticLabel(activeAlert.mitreTactic)) +
    '</dd>' +
    '<dt>Sumber utama</dt><dd class="data">' +
    escapeHtml(activeAlert.sourceIp) +
    (activeAlert.affectedHost && activeAlert.affectedHost !== activeAlert.sourceIp
      ? ' (' + escapeHtml(activeAlert.affectedHost) + ')'
      : '') +
    '</dd>' +
    '<dt>Kejadian</dt><dd>' +
    escapeHtml(String(activeAlert.eventCount)) +
    ' kejadian</dd>' +
    '<dt>Waktu</dt><dd title="' +
    escapeHtml(formatWhenTooltip(activeAlert.lastSeenUtc)) +
    '">' +
    escapeHtml(formatAlertTimeRangeWib(activeAlert)) +
    '</dd>' +
    '<dt>ID</dt><dd class="data">' +
    escapeHtml(activeAlert.id) +
    '</dd>' +
    '</dl>' +
    '<div class="prose">' +
    '<h3>Yang terjadi</h3>' +
    '<p>' +
    escapeHtml(plainGuide.whatHappened) +
    '</p>' +
    '<h3>Langkah yang disarankan</h3>' +
    '<ol>' +
    stepsHtml +
    '</ol>' +
    '</div>' +
    '<div class="actions">' +
    primaryBtnHtml +
    respondBoxHtml +
    '<div class="more">' +
    makeCaseSecondaryBtn +
    '<button type="button" class="btn" data-action="open-attack-tree-alert" data-alert-id="' +
    escapeHtml(activeAlert.id) +
    '">Lihat alur serangan</button>' +
    suppressBtnHtml +
    '</div>' +
    '</div>' +
    '<details class="evidence">' +
    '<summary>Bukti mentah</summary>' +
    '<div class="evidence-actions">' +
    '<button type="button" class="btn btn-compact" data-action="pivot-logs" data-query="' +
    escapeHtml(activeAlert.sourceIp !== '0.0.0.0' ? activeAlert.sourceIp : activeAlert.affectedHost) +
    '">Cek di catatan aktivitas</button>' +
    '</div>' +
    '<pre>' +
    escapeHtml(formatPrettyJson(activeAlert.rawPayload)) +
    '</pre>' +
    '</details>' +
    '</aside>' +
    '</div>';
}

function promoteAlertToIncident(alertId) {
  var alert = state.alerts.find(function (a) {
    return a.id === alertId;
  });
  if (!alert) return;
  if (alert.linkedIncidentId) {
    state.selectedIncidentId = alert.linkedIncidentId;
    announce('Peringatan ' + alert.id + ' sudah terhubung ke kasus ' + alert.linkedIncidentId + '.');
    navigateTo('incidents');
    return;
  }
  var newIncId = 'INC-' + (311 + state.incidents.length);
  var nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  var guide = getPlainAlertGuide(alert);
  var created = {
    id: newIncId,
    title: guide.headline + ' (' + alert.affectedHost + ')',
    severity: alert.severity,
    status: 'open',
    ownerStation: '[SOC-T1]',
    openedUtc: nowUtc,
    affectedAssets: [alert.affectedHost],
    linkedAlertIds: [alert.id],
    summary:
      guide.whatHappened +
      ' Sumber: ' +
      alert.sourceIp +
      ' (' +
      alert.id +
      ').',
    playbook: [
      { id: newIncId + '-pb1', label: 'Periksa detail peringatan pada ' + alert.affectedHost, completed: true },
      {
        id: newIncId + '-pb2',
        label: 'Putuskan jaringan perangkat atau blokir alamat ' + alert.sourceIp,
        completed: alert.hostIsolated
      },
      { id: newIncId + '-pb3', label: 'Catat penyebab utama dan tutup kasus jika sudah aman', completed: false }
    ],
    notes: [
      {
        id: newIncId + '-nt1',
        timestampUtc: nowUtc,
        authorStation: '[SOC-T1]',
        body: 'Kasus dibuat dari peringatan ' + alert.id + '.'
      }
    ]
  };

  state.incidents = [created].concat(state.incidents);
  alert.disposition = 'escalated';
  alert.linkedIncidentId = newIncId;
  persistIncident(created);
  persistAlertPatch(alert.id, { disposition: 'escalated', linkedIncidentId: newIncId });
  alert.linkedIncidentId = newIncId;
  announce('Peringatan ' + alert.id + ' dijadikan kasus insiden ' + newIncId + '.');
  renderCurrentView(false);
}
