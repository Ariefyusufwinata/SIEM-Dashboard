// Halaman Aturan deteksi dan form pembuatan aturan baru.
'use strict';

var RULE_PLAIN_GUIDE = {
  Z01: {
    whatHappened: 'Satu akun pelanggan dipakai masuk dari beberapa alamat IP dan perangkat berbeda dalam waktu berdekatan.',
    impact: 'Satu langganan berbayar dipakai banyak orang sekaligus, sehingga perusahaan kehilangan pendapatan dan akun berisiko dijual ulang.',
    steps: [
      'Cek daftar IP dan perangkat di bukti mentah.',
      'Jika jelas dibagikan, kunci akun lalu hubungi pemiliknya untuk reset kata sandi.'
    ]
  },
  Z02: {
    whatHappened: 'Banyak akun berbeda dicoba dari puluhan IP, masing-masing hanya sekali atau dua kali. Pola ini khas bot yang memakai daftar kata sandi bocoran dari situs lain.',
    impact: 'Akun pelanggan yang memakai ulang kata sandi dari situs lain bisa dibobol.',
    steps: [
      'Blokir IP dengan percobaan terbanyak.',
      'Cek apakah ada login berhasil dari IP yang sama.',
      'Aktifkan CAPTCHA atau batas percobaan di halaman login.'
    ]
  },
  Z03: {
    whatHappened: 'Terjadi banyak percobaan login gagal berulang kali ke satu akun atau dari satu sumber IP dalam waktu singkat.',
    impact: 'Ada usaha menebak kata sandi satu akun secara berulang.',
    steps: [
      'Blokir IP sumber dan kunci sementara akun sasaran.',
      'Pastikan pemilik akun memakai kata sandi yang kuat.'
    ]
  },
  Z04: {
    whatHappened: 'Akun berhasil masuk setelah serangkaian percobaan gagal, lalu langsung mengubah kata sandi atau kredensial.',
    impact: 'Akun kemungkinan sudah dikuasai orang lain dan pemilik asli bisa terkunci dari akunnya sendiri.',
    steps: [
      'Kunci akun sesegera mungkin.',
      'Tahan refund atau transaksi akun ini.',
      'Verifikasi identitas pemilik sebelum memulihkan akses.'
    ]
  },
  Z05: {
    whatHappened: 'Satu akun mengajukan beberapa permintaan refund dalam rentang waktu singkat dengan pola tidak wajar.',
    impact: 'Pola klaim tidak wajar berpotensi merugikan perusahaan secara finansial.',
    steps: [
      'Tahan pencairan refund akun terkait.',
      'Minta tim layanan pelanggan memverifikasi bukti pembelian.'
    ]
  },
  Z06: {
    whatHappened: 'Traffic HTTP memuat pola payload eksploitasi atau pemindaian celah pada rute aplikasi Next.js.',
    impact: 'Ada usaha mencari atau mengeksploitasi celah pada aplikasi ZenPrimax.',
    steps: [
      'Blokir IP sumber.',
      'Periksa apakah ada respons status 200 untuk permintaan yang mencurigakan.',
      'Pastikan versi Next.js dan React sudah ditambal.'
    ]
  },
  Z07: {
    whatHappened: 'Volume permintaan ke server melonjak jauh di atas batas normal dalam waktu singkat.',
    impact: 'Lonjakan traffic dapat membuat aplikasi lambat atau tidak bisa diakses.',
    steps: [
      'Lihat klasifikasi traffic di bukti mentah.',
      'Jika terkonsentrasi pada beberapa IP, blokir IP teratas dan aktifkan pembatasan traffic.'
    ]
  },
  Z08: {
    whatHappened: 'Satu akun mencoba mengakses nomor pesanan milik pengguna lain secara berurutan.',
    impact: 'Seseorang mencoba melihat data pesanan milik pelanggan lain (IDOR).',
    steps: [
      'Kunci akun pelaku.',
      'Periksa apakah ada respons 200 yang bocor dan cek validasi kepemilikan di API.'
    ]
  },
  'DB-AUTH': {
    whatHappened: 'Database PostgreSQL mencatat banyak kegagalan autentikasi berturut-turut.',
    impact: 'Jika port database terbuka ke jaringan luar, penyerang bisa mencoba menebak kredensial database.',
    steps: [
      'Pastikan port database tidak dipublikasikan ke internet.',
      'Ganti kata sandi database dan cek log koneksi untuk melihat IP pengirim.'
    ]
  }
};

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
    '<div class="title-row"><h1>Aturan deteksi</h1></div>' +
    '<p class="page-lead">Atur kondisi apa saja yang memicu peringatan keamanan secara otomatis, nyalakan atau matikan aturan, atau buat aturan baru.</p>' +
    '</div>' +
    '<button type="button" id="open-rule-modal-btn" class="btn btn-primary" data-action="open-rule-modal">Buat Aturan Baru</button>' +
    '</header>';

  if (state.telemetryState !== 'sample') {
    main.innerHTML = headHtml + renderTelemetryStateOverride('rules') + '</div>';
    return;
  }

  main.innerHTML =
    headHtml +
    '<div id="rules-tactics-zone"></div>' +
    '<section class="panel rules-filter-bar" aria-label="Cari aturan deteksi">' +
    '<div class="field-group">' +
    '<label class="field-label" for="rule-search-input">Cari berdasarkan nama aturan, ID, atau sumber catatan</label>' +
    '<input id="rule-search-input" type="search" class="field-input" placeholder="Contoh: RUL-104, LSASS, kubernetes" value="' +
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
        escapeHtml(formatTacticLabel(tactic)) +
        '</span>' +
        '<span class="tactic-stat mono">' +
        st.enabled +
        '/' +
        st.total +
        ' aktif</span>' +
        '</button>'
      );
    })
    .join('');

  tacticsZone.innerHTML =
    '<section class="panel" aria-labelledby="tactic-heading">' +
    '<div class="panel-header">' +
    '<h2 id="tactic-heading" class="section-heading">Kategori ancaman</h2>' +
    (state.ruleTactic !== 'all'
      ? '<button type="button" class="btn btn-compact" data-action="clear-tactic">Tampilkan Semua</button>'
      : '') +
    '</div>' +
    '<div class="tactic-strip" role="group" aria-label="Filter kategori ancaman">' +
    tilesHtml +
    '</div>' +
    '</section>';

  var filtered = getFilteredRules();
  if (filtered.length === 0) {
    resultsZone.innerHTML =
      '<section class="state-panel">' +
      '<h2 class="state-title">Tidak ada aturan yang cocok</h2>' +
      '<p class="state-desc">Hapus filter kategori atau kata kunci pencarian untuk melihat semua aturan deteksi.</p>' +
      '<button type="button" class="btn btn-primary" data-action="reset-rule-filters">Tampilkan Semua Aturan</button>' +
      '</section>';
    return;
  }

  resultsZone.innerHTML =
    '<section class="rules-list" aria-label="Daftar aturan deteksi">' +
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
          '<span class="status-tag">' +
          escapeHtml(formatTacticLabel(rule.mitreTactic)) +
          '</span>' +
          '<span class="status-tag mono">' +
          escapeHtml(rule.logSource) +
          '</span>' +
          '</div>' +
          '<h3 class="rule-title">' +
          escapeHtml(rule.name) +
          '</h3>' +
          '<p class="rule-fp-note">Catatan pengecualian: ' +
          escapeHtml(rule.falsePositiveNote) +
          '</p>' +
          '</div>' +
          '<div class="rule-controls">' +
          '<div class="rule-metrics mono"><span>Pemicu: &gt;= ' +
          rule.thresholdCount +
          ' kejadian dalam ' +
          rule.windowMinutes +
          ' menit</span><span>Tercatat 24 jam: ' +
          rule.hits24h +
          ' kali</span></div>' +
          '<div class="rule-buttons">' +
          '<button type="button" role="switch" class="switch-btn" data-action="toggle-rule" data-rule-id="' +
          escapeHtml(rule.id) +
          '" aria-checked="' +
          String(rule.enabled) +
          '" aria-label="' +
          escapeHtml('Aktifkan atau matikan aturan ' + rule.id + ' ' + rule.name) +
          '"><span class="switch-track" aria-hidden="true"><span class="switch-knob"></span></span>' +
          (rule.enabled ? 'Aktif' : 'Nonaktif') +
          '</button>' +
          '<button type="button" class="btn btn-compact" data-action="toggle-rule-yaml" data-rule-id="' +
          escapeHtml(rule.id) +
          '" aria-expanded="' +
          String(expanded) +
          '">' +
          (expanded ? 'Tutup Kode Teknis' : 'Lihat Kode Teknis (YAML)') +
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
      errBox.textContent = 'Isi nama aturan deteksi terlebih dahulu sebelum menyimpan.';
      errBox.hidden = false;
    }
    return;
  }
  if (!/^T\d{4}(\.\d{3})?$/i.test(tech)) {
    if (errBox) {
      errBox.textContent = 'Masukkan kode teknik MITRE yang valid, misalnya T1059 atau T1059.001.';
      errBox.hidden = false;
    }
    return;
  }
  if (!src) {
    if (errBox) {
      errBox.textContent = 'Isi sumber catatan log (contoh: linux / auditd).';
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
    falsePositiveNote: 'Custom rule added in current session.',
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
  announce('Aturan deteksi ' + newRule.id + ' berhasil dibuat dan diaktifkan.');
  renderCurrentView(true);
}
