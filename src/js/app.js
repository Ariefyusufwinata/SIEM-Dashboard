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
    attackTreeModalOpen: false,
    lastModalTrigger: null,
    liveTailRunning: false,
    liveTimerId: null,
    syntheticCounter: 88211,

    alerts: [],
    hourlyBuckets: seed.hourlyBuckets,
    logs: [],
    rules: seed.rules,
    incidents: [],
    attackTrees: (window.WARDEN_ATTACK_TREE_RULES && window.WARDEN_ATTACK_TREE_RULES.treeTemplates) || [],

    triageSearch: '',
    triageSeverity: 'all',
    triageDisposition: 'all',
    selectedHour: null,
    selectedAlertId: null,
    mobileInspectorOpen: false,

    logSearchQuery: '',
    logFacility: 'all',
    logAction: 'all',
    logSeverity: 'all',
    expandedLogId: 'LOG-88210',

    ruleTactic: 'all',
    ruleSearch: '',
    expandedRuleId: null,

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

  function getPlainAlertGuide(alert) {
    if (ALERT_PLAIN_GUIDE[alert.id]) {
      return ALERT_PLAIN_GUIDE[alert.id];
    }
    return {
      headline: alert.title,
      whatHappened: 'Sistem mendeteksi ' + alert.eventCount + ' aktivitas pada ' + alert.affectedHost + ' dari alamat ' + alert.sourceIp + '.',
      impact: 'Kategori ancaman: ' + formatTacticLabel(alert.mitreTactic) + '.',
      advice: 'Periksa perangkat terkait dan tandai statusnya setelah dicek.'
    };
  }

  function formatTacticLabel(tactic) {
    var map = {
      'Initial Access': 'Akses Awal',
      'Execution': 'Menjalankan Program',
      'Privilege Escalation': 'Naik Hak Akses',
      'Credential Access': 'Pencurian Akun',
      'Lateral Movement': 'Menyebar ke Perangkat Lain',
      'Command and Control': 'Kendali Jarak Jauh',
      'Exfiltration': 'Pencurian Data Keluar'
    };
    return map[tactic] || tactic;
  }

  function formatFacilityLabel(fac) {
    var map = {
      auth: 'Login (auth)',
      edr: 'Perangkat (edr)',
      dns: 'DNS (dns)',
      firewall: 'Firewall',
      'k8s-audit': 'Cluster (k8s)'
    };
    return map[fac] || fac;
  }

  function formatActionLabel(act) {
    var map = {
      AUTH_FAIL: 'Gagal Login',
      EXEC: 'Jalankan Program',
      DENY: 'Diblokir',
      QUERY: 'Cek DNS',
      ALLOW: 'Diizinkan'
    };
    return map[act] || act;
  }

  function renderSeverityBadge(severity) {
    var labels = {
      critical: 'Kritis',
      high: 'Tinggi',
      medium: 'Sedang',
      low: 'Rendah'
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
      unacknowledged: 'Belum Dicek',
      investigating: 'Sedang Dicek',
      escalated: 'Jadi Kasus',
      suppressed: 'Diabaikan (Aman)'
    };
    return map[disp] || disp;
  }

  function formatIncidentStatus(status) {
    var map = {
      open: 'Terbuka',
      containment: 'Penahanan',
      eradicated: 'Pembersihan',
      closed: 'Selesai'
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
        labelEl.textContent = 'Mode Terang';
        btn.setAttribute('aria-label', 'Ganti ke tema terang');
      } else {
        iconEl.innerHTML = MOON_SVG;
        labelEl.textContent = 'Mode Gelap';
        btn.setAttribute('aria-label', 'Ganti ke tema gelap');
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
        link.setAttribute('aria-label', 'Peringatan (' + urgent + ' penting belum dicek)');
      } else if (r === 'incidents') {
        link.setAttribute('aria-label', 'Kasus Insiden (' + openInc + ' aktif)');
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
        state.sidebarCollapsed ? 'Perluas menu samping' : 'Perkecil menu samping'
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
      announce('Pemantauan langsung dijeda.');
    } else {
      if (state.telemetryState !== 'sample') {
        state.telemetryState = 'sample';
      }
      var intervalMs = state.runtimeConfig.liveTailIntervalMs || 2500;
      var secs = (intervalMs / 1000).toFixed(1).replace(/\.0$/, '');
      state.liveTailRunning = true;
      state.liveTimerId = window.setInterval(appendSyntheticLog, intervalMs);
      announce('Pemantauan langsung aktif (1 catatan baru setiap ' + secs + ' detik).');
    }
    renderCurrentView(false);
  }

  function setTelemetryState(next) {
    state.telemetryState = next;
    if (next !== 'sample' && state.liveTailRunning) {
      stopLiveTail();
    }
    var labels = {
      sample: 'Menampilkan data contoh [SAMPLE TELEMETRY].',
      loading: 'Menampilkan simulasi saat sistem sedang memuat data.',
      empty: 'Menampilkan simulasi saat belum ada data masuk.',
      error: 'Menampilkan simulasi saat koneksi ke pengumpul data terputus.'
    };
    announce(labels[next] || 'Mode data diperbarui.');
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
      triage: 'Peringatan Keamanan // WARDEN SIEM',
      logs: 'Catatan Aktivitas // WARDEN SIEM',
      rules: 'Aturan Deteksi // WARDEN SIEM',
      incidents: 'Kasus Insiden // WARDEN SIEM'
    };
    document.title = titles[state.route] || 'WARDEN SIEM';
  }

  function renderTelemetryStateOverride(kind) {
    if (state.telemetryState === 'loading') {
      var loadCopy = {
        triage: 'Sedang mengambil daftar peringatan terbaru dari server pemantau. Tombol aksi akan aktif setelah data selesai dimuat.',
        logs: 'Sedang mengambil rekaman aktivitas terbaru dari penyimpanan log.',
        rules: 'Sedang memuat daftar aturan deteksi keamanan yang aktif.',
        incidents: 'Sedang memuat daftar kasus insiden dan langkah penanganannya.'
      };
      return (
        '<section class="state-panel" role="status" aria-live="polite">' +
        '<h2 class="state-title">Sedang memuat data keamanan</h2>' +
        '<p class="state-desc">' +
        loadCopy[kind] +
        '</p>' +
        '<button type="button" class="btn" data-action="restore-sample">Muat Data Contoh Sekarang</button>' +
        '</section>'
      );
    }
    if (state.telemetryState === 'error') {
      var errCopy = {
        triage: 'Koneksi aman ke server pengumpul peringatan gagal tersambung. Periksa koneksi jaringan atau muat data contoh untuk lanjut.',
        logs: 'Saluran data catatan aktivitas terputus sementara. Muat ulang data contoh untuk melanjutkan pencarian.',
        rules: 'Gagal membaca daftar aturan deteksi dari server. Muat data contoh untuk melihat aturan lokal.',
        incidents: 'Server catatan kasus sedang tidak merespons. Muat data contoh untuk melihat alur penanganan.'
      };
      return (
        '<section class="state-panel state-panel-error" role="alert">' +
        '<h2 class="state-title">Koneksi ke pengumpul data terputus</h2>' +
        '<p class="state-desc">' +
        errCopy[kind] +
        '</p>' +
        '<button type="button" class="btn btn-primary" data-action="restore-sample">Sambungkan Ulang dengan Data Contoh</button>' +
        '</section>'
      );
    }
    if (state.telemetryState === 'empty') {
      var extraBtn =
        kind === 'rules'
          ? '<button type="button" class="btn" data-action="open-rule-modal">Buat Aturan Pertama</button>'
          : '<a href="#rules" class="btn">Lihat Aturan Deteksi</a>';
      return (
        '<section class="state-panel">' +
        '<h2 class="state-title">Belum ada data di halaman ini</h2>' +
        '<p class="state-desc">Belum ada aktivitas atau peringatan yang tercatat pada rentang waktu ini. Muat data contoh untuk mencoba fitur pemantauan.</p>' +
        '<div class="state-actions">' +
        '<button type="button" class="btn btn-primary" data-action="restore-sample">Muat Data Contoh</button>' +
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
      '<div class="title-row"><h1>Pusat Peringatan Keamanan</h1><span class="sample-marker">LIVE TELEMETRY</span></div>' +
      '<p class="page-lead">Lihat aktivitas mencurigakan dalam bahasa sederhana, cek dampaknya, dan ambil tindakan cepat jika diperlukan.</p>' +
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
      '<section class="panel filter-bar" aria-label="Filter peringatan keamanan">' +
      '<div class="filter-grid">' +
      '<div class="field-group filter-search">' +
      '<label class="field-label" for="triage-search">Cari perangkat, IP, atau jenis peringatan</label>' +
      '<input id="triage-search" type="search" class="field-input" placeholder="Contoh: win-fin-ws14, 203.0.113.88, kata sandi" value="' +
      escapeHtml(state.triageSearch) +
      '">' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="triage-severity">Tingkat Bahaya</label>' +
      '<select id="triage-severity" class="field-select">' +
      '<option value="all">Semua tingkat</option>' +
      '<option value="critical">Kritis</option>' +
      '<option value="high">Tinggi</option>' +
      '<option value="medium">Sedang</option>' +
      '<option value="low">Rendah</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="triage-disposition">Status Penanganan</label>' +
      '<select id="triage-disposition" class="field-select">' +
      '<option value="all">Semua status</option>' +
      '<option value="unacknowledged">Belum Dicek</option>' +
      '<option value="investigating">Sedang Dicek</option>' +
      '<option value="escalated">Jadi Kasus</option>' +
      '<option value="suppressed">Diabaikan (Aman)</option>' +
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

    function renderSeverityPieChart(crit, high, med, low) {
      var sum = crit + high + med + low;
      var radius = 36;
      var circumference = 2 * Math.PI * radius;
      var slices = [
        { label: 'Kritis', count: crit, color: '#dc2626' },
        { label: 'Tinggi', count: high, color: '#ea580c' },
        { label: 'Sedang', count: med, color: '#d97706' },
        { label: 'Rendah', count: low, color: '#2563eb' }
      ];

      var arcsHtml = '<circle cx="48" cy="48" r="' + radius + '" fill="none" stroke="#e5e7eb" stroke-width="14" />';
      if (sum > 0) {
        var offsetAcc = 0;
        slices.forEach(function (s) {
          if (s.count <= 0) return;
          var segLen = (s.count / sum) * circumference;
          arcsHtml +=
            '<circle cx="48" cy="48" r="' + radius + '" fill="none" stroke="' + s.color + '" stroke-width="14" ' +
            'stroke-dasharray="' + segLen.toFixed(2) + ' ' + circumference.toFixed(2) + '" ' +
            'stroke-dashoffset="' + (-offsetAcc).toFixed(2) + '" ' +
            'transform="rotate(-90 48 48)" />';
          offsetAcc += segLen;
        });
      }

      var legendHtml = slices
        .map(function (s) {
          var pct = sum > 0 ? Math.round((s.count / sum) * 100) : 0;
          return (
            '<div class="pie-legend-row">' +
            '<span class="pie-dot" style="background:' + s.color + '"></span>' +
            '<span class="pie-legend-label">' + s.label + '</span>' +
            '<strong class="mono">' + s.count + '</strong>' +
            '<span class="pie-legend-pct mono">(' + pct + '%)</span>' +
            '</div>'
          );
        })
        .join('');

      return (
        '<div class="sev-pie-wrap" aria-label="Pie chart harian sebaran peringatan">' +
        '<svg class="sev-pie-svg" width="96" height="96" viewBox="0 0 96 96" role="img" aria-label="Pie chart peringatan harian">' +
        arcsHtml +
        '<text x="48" y="46" text-anchor="middle" class="pie-center-num">' + sum + '</text>' +
        '<text x="48" y="59" text-anchor="middle" class="pie-center-sub">Total</text>' +
        '</svg>' +
        '<div class="sev-pie-legend">' + legendHtml + '</div>' +
        '</div>'
      );
    }

    postureZone.innerHTML =
      '<section class="posture-strip" aria-label="Ringkasan kondisi keamanan">' +
      '<div class="posture-primary panel">' +
      '<div><span class="panel-index">01</span><span class="posture-label">Peringatan Penting yang Belum Dicek</span></div>' +
      '<div class="posture-focal-body">' +
      '<div class="posture-focal-figure">' +
      '<span class="focal-number mono">' +
      getUrgentUnackedCount() +
      '</span>' +
      '<span class="focal-unit">peringatan kritis &amp; tinggi menunggu dicek</span>' +
      '</div>' +
      '<button type="button" class="btn btn-primary btn-compact" data-action="focus-urgent">Tampilkan yang Belum Dicek</button>' +
      '</div>' +
      renderSeverityPieChart(critTotal, highTotal, medTotal, lowTotal) +
      '</div>' +
      '<div class="posture-secondary panel">' +
      '<div class="metric-cell"><span class="metric-label">Perangkat Diisolasi</span><strong class="metric-value mono">' +
      getIsolatedHostCount() +
      '</strong><span class="metric-sub">Koneksi jaringan diputus sementara</span></div>' +
      '<div class="metric-cell"><span class="metric-label">Aturan Deteksi Aktif</span><strong class="metric-value mono">' +
      getActiveRulesCount() +
      ' / ' +
      state.rules.length +
      '</strong><span class="metric-sub">Pemantau otomatis menyala</span></div>' +
      '<div class="metric-cell"><span class="metric-label">Kasus Insiden Aktif</span><strong class="metric-value mono">' +
      getOpenIncidentsCount() +
      '</strong><a href="#incidents" class="metric-link">Buka Daftar Kasus</a></div>' +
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
      ? 'Menampilkan jam: ' + state.selectedHour + ' UTC'
      : 'Puncak lonjakan: ' + (peakBucket ? peakBucket.hourUtc : '19:00') + ' UTC (' + peakSum + ' peringatan)';

    chartZone.innerHTML =
      '<section class="panel" aria-labelledby="spike-chart-heading">' +
      '<div class="panel-header">' +
      '<div>' +
      '<h2 id="spike-chart-heading" class="section-heading"><span class="panel-index">02</span>Apakah ada lonjakan peringatan dalam 12 jam terakhir?</h2>' +
      '<p class="section-sub">Jumlah peringatan per jam (09:00 sampai 20:00 UTC) dibandingkan batas normal 24 peringatan/jam. Klik batang grafik untuk menyaring daftar di bawah.</p>' +
      '</div>' +
      '<div class="chart-header-meta">' +
      '<span class="sample-marker">' + escapeHtml(windowReadout) + '</span>' +
      '<div class="chart-legend" aria-label="Kategori sumber peringatan">' +
      '<span class="legend-item"><span class="swatch swatch-auth" aria-hidden="true"></span>Login &amp; Akun</span>' +
      '<span class="legend-item"><span class="swatch swatch-edr" aria-hidden="true"></span>Perangkat</span>' +
      '<span class="legend-item"><span class="swatch swatch-net" aria-hidden="true"></span>Jaringan</span>' +
      '<span class="legend-item"><span class="swatch-line" aria-hidden="true"></span>Batas Normal (24/jam)</span>' +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="chart-body">' +
      '<div class="bars-stage">' +
      '<div class="baseline-rule" style="bottom:' +
      baselinePct +
      '%" aria-hidden="true"><span class="baseline-tag mono">Batas normal 24/jam</span></div>' +
      '<div class="bars-grid" role="group" aria-label="Grafik jumlah peringatan per jam">' +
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
      ? '<button type="button" class="btn btn-compact" data-action="reset-triage-filters">Hapus Filter' +
      (state.selectedHour ? ' <span class="mono">(' + escapeHtml(state.selectedHour) + ')</span>' : '') +
      '</button>'
      : '';

    var filtered = getFilteredAlerts();
    if (filtered.length === 0) {
      wbZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">Tidak ada peringatan yang cocok dengan filter</h2>' +
        '<p class="state-desc">Coba hapus atau ubah kata kunci, tingkat bahaya, atau jam yang dipilih untuk melihat semua peringatan kembali.</p>' +
        '<button type="button" class="btn btn-primary" data-action="reset-triage-filters">Tampilkan Semua Peringatan</button>' +
        '</section>';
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
        return (
          '<tr class="triage-row' +
          (isSel ? ' triage-row-selected' : '') +
          '">' +
          '<td data-label="Bahaya">' +
          renderSeverityBadge(alert.severity) +
          '</td>' +
          '<td data-label="Kejadian">' +
          '<button type="button" class="row-select-btn" data-action="select-alert" data-alert-id="' +
          escapeHtml(alert.id) +
          '"' +
          (isSel ? ' aria-current="true"' : '') +
          '>' +
          '<span class="alert-id-line mono">' +
          escapeHtml(alert.id) +
          ' · ' +
          escapeHtml(formatTacticLabel(alert.mitreTactic)) +
          '</span>' +
          '<span class="alert-title-text">' +
          escapeHtml(rowGuide.headline) +
          '</span>' +
          '</button>' +
          '</td>' +
          '<td data-label="Perangkat">' +
          '<div class="host-cell">' +
          '<span class="mono host-name">' +
          escapeHtml(alert.affectedHost) +
          '</span>' +
          (alert.hostIsolated ? '<span class="status-tag status-ok">Diisolasi</span>' : '') +
          '<span class="mono ip-sub">dari ' +
          escapeHtml(alert.sourceIp) +
          '</span>' +
          '</div>' +
          '</td>' +
          '<td data-label="Jumlah"><span class="mono">' +
          alert.eventCount +
          ' kali</span><span class="ip-sub mono">' +
          escapeHtml(alert.hourBucket) +
          ' UTC</span></td>' +
          '<td data-label="Status"><span class="status-tag">' +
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
        '" data-disposition="investigating">Mulai Periksa</button>'
        : '<button type="button" class="btn" data-action="set-disposition" data-alert-id="' +
        escapeHtml(activeAlert.id) +
        '" data-disposition="unacknowledged">Tandai Belum Dicek</button>';

    var inspectorCls =
      'panel inspector-panel' + (state.mobileInspectorOpen ? ' inspector-open-mobile' : '');

    wbZone.innerHTML =
      '<div class="workbench-split">' +
      '<section class="panel queue-panel" aria-labelledby="queue-heading">' +
      '<div class="panel-header">' +
      '<h2 id="queue-heading" class="section-heading"><span class="panel-index">03</span>Daftar Peringatan (' +
      filtered.length +
      ')</h2>' +
      '<span class="queue-hint">Klik salah satu baris untuk melihat penjelasan lengkap</span>' +
      '</div>' +
      '<div class="queue-table-wrap">' +
      '<table class="queue-table">' +
      '<thead><tr><th scope="col">Bahaya</th><th scope="col">Apa yang Terjadi</th><th scope="col">Perangkat &amp; Asal</th><th scope="col">Jumlah</th><th scope="col">Status</th></tr></thead>' +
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
      '<h2 id="inspector-heading" class="section-heading"><span class="panel-index">04</span>Penjelasan Peringatan: <span class="mono">' +
      escapeHtml(activeAlert.id) +
      '</span></h2>' +
      '<button type="button" class="btn btn-compact mobile-close-btn" data-action="close-inspector" aria-label="Tutup panel detail">Tutup</button>' +
      '</div>' +
      '<div class="inspector-body">' +
      '<div class="inspector-badges">' +
      renderSeverityBadge(activeAlert.severity) +
      '<span class="status-tag">' +
      escapeHtml(formatDisposition(activeAlert.disposition)) +
      '</span>' +
      (activeAlert.hostIsolated ? '<span class="status-tag status-ok">Jaringan Diputus</span>' : '') +
      (activeAlert.linkedIncidentId
        ? '<a href="#incidents" class="status-tag inspector-inc-link mono">Kasus ' +
        escapeHtml(activeAlert.linkedIncidentId) +
        '</a>'
        : '') +
      '</div>' +
      '<h3 class="inspector-alert-title">' +
      escapeHtml(plainGuide.headline) +
      '</h3>' +
      '<div class="plain-summary-box">' +
      '<div class="plain-summary-item"><span class="plain-summary-label">Apa yang terjadi?</span><p class="plain-summary-text">' +
      escapeHtml(plainGuide.whatHappened) +
      '</p></div>' +
      '<div class="plain-summary-item"><span class="plain-summary-label">Mengapa ini penting?</span><p class="plain-summary-text">' +
      escapeHtml(plainGuide.impact) +
      '</p></div>' +
      '<div class="plain-summary-item"><span class="plain-summary-label">Saran tindakan</span><p class="plain-summary-text">' +
      escapeHtml(plainGuide.advice) +
      '</p></div>' +
      '</div>' +
      '<dl class="evidence-grid">' +
      '<div class="ev-item"><dt>Perangkat Terdampak</dt><dd class="mono">' +
      escapeHtml(activeAlert.affectedHost) +
      '</dd></div>' +
      '<div class="ev-item"><dt>Alamat Pengirim</dt><dd class="mono">' +
      escapeHtml(activeAlert.sourceIp) +
      '</dd></div>' +
      '<div class="ev-item"><dt>Jumlah Kejadian</dt><dd class="mono">' +
      activeAlert.eventCount +
      ' kali (' +
      escapeHtml(activeAlert.hourBucket) +
      ' UTC)</dd></div>' +
      '<div class="ev-item"><dt>Kategori Ancaman</dt><dd>' +
      escapeHtml(formatTacticLabel(activeAlert.mitreTactic)) +
      '</dd></div>' +
      '</dl>' +
      '<details class="tech-details">' +
      '<summary class="tech-summary">Lihat Detail Teknis (untuk Tim IT)</summary>' +
      '<div class="tech-details-body">' +
      '<p class="tech-title-raw mono">' +
      escapeHtml(activeAlert.title) +
      '</p>' +
      '<dl class="evidence-grid">' +
      '<div class="ev-item"><dt>Teknik MITRE</dt><dd class="mono">' +
      escapeHtml(activeAlert.mitreTechniqueId) +
      ' · ' +
      escapeHtml(activeAlert.mitreTechniqueName) +
      '</dd></div>' +
      '<div class="ev-item"><dt>Jalur Jaringan</dt><dd class="mono">' +
      escapeHtml(activeAlert.sourceIp) +
      ' -&gt; ' +
      escapeHtml(activeAlert.destinationIp) +
      ':' +
      activeAlert.destinationPort +
      ' (' +
      escapeHtml(activeAlert.protocol) +
      ')</dd></div>' +
      '<div class="ev-item ev-full"><dt>Rentang Waktu (UTC)</dt><dd class="mono">' +
      escapeHtml(activeAlert.firstSeenUtc) +
      ' s/d ' +
      escapeHtml(activeAlert.lastSeenUtc) +
      '</dd></div>' +
      '<div class="ev-item ev-full"><dt>Program / Proses</dt><dd class="mono break-all">' +
      escapeHtml(activeAlert.processName) +
      '</dd></div>' +
      '<div class="ev-item ev-full"><dt>Sidik Jari File (SHA-256)</dt><dd class="mono break-all">' +
      escapeHtml(activeAlert.processSha256) +
      '</dd></div>' +
      '</dl>' +
      '<div class="payload-box">' +
      '<div class="payload-head">' +
      '<span class="field-label">Data Log Mentah</span>' +
      '<button type="button" class="btn btn-compact" data-action="pivot-logs" data-query="' +
      escapeHtml(activeAlert.affectedHost) +
      '">Cek di Catatan Aktivitas</button>' +
      '</div>' +
      '<pre class="payload-pre mono">' +
      escapeHtml(activeAlert.rawPayload) +
      '</pre>' +
      '</div>' +
      '</div>' +
      '</details>' +
      '<div class="inspector-actions">' +
      ackBtnHtml +
      '<button type="button" class="btn" data-action="open-attack-tree-alert" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">Lihat Alur Serangan</button>' +
      '<button type="button" class="btn btn-danger" data-action="toggle-isolation" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.hostIsolated ? 'Sambungkan Kembali Perangkat' : 'Putuskan Jaringan Perangkat') +
      '</button>' +
      '<button type="button" class="btn" data-action="promote-incident" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '">' +
      (activeAlert.linkedIncidentId
        ? 'Lihat Kasus ' + escapeHtml(activeAlert.linkedIncidentId)
        : 'Buat Kasus Insiden') +
      '</button>' +
      '<button type="button" class="btn" data-action="set-disposition" data-alert-id="' +
      escapeHtml(activeAlert.id) +
      '" data-disposition="suppressed">Abaikan (Bukan Ancaman)</button>' +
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
      '<div class="title-row"><h1>Catatan Aktivitas Sistem</h1><span class="sample-marker">DOCKER LIVE LOGS</span></div>' +
      '<p class="page-lead">Pantau rekaman aktivitas login, perangkat, DNS, dan firewall, atau cari kejadian berdasarkan nama perangkat dan alamat IP.</p>' +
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
      '<section class="panel query-panel" aria-label="Filter catatan aktivitas">' +
      '<div class="query-grid">' +
      '<div class="field-group query-main">' +
      '<label class="field-label" for="log-query-input">Cari nama perangkat, alamat IP, atau kata kunci</label>' +
      '<input id="log-query-input" type="search" class="field-input mono" placeholder="Contoh: prod-auth-gw-01.internal, 198.51.100.42" value="' +
      escapeHtml(state.logSearchQuery) +
      '">' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-facility">Sumber</label>' +
      '<select id="log-facility" class="field-select">' +
      '<option value="all">Semua sumber</option>' +
      '<option value="docker">Container (docker)</option>' +
      '<option value="auth">Login (auth)</option>' +
      '<option value="edr">Perangkat (edr)</option>' +
      '<option value="dns">DNS (dns)</option>' +
      '<option value="firewall">Firewall</option>' +
      '<option value="k8s-audit">Cluster (k8s-audit)</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-action">Tindakan</label>' +
      '<select id="log-action" class="field-select">' +
      '<option value="all">Semua tindakan</option>' +
      '<option value="AUTH_FAIL">Gagal Login</option>' +
      '<option value="EXEC">Jalankan Program</option>' +
      '<option value="DENY">Diblokir</option>' +
      '<option value="QUERY">Cek DNS</option>' +
      '<option value="ALLOW">Diizinkan</option>' +
      '</select>' +
      '</div>' +
      '<div class="field-group">' +
      '<label class="field-label" for="log-severity">Tingkat Bahaya</label>' +
      '<select id="log-severity" class="field-select">' +
      '<option value="all">Semua tingkat</option>' +
      '<option value="critical">Kritis</option>' +
      '<option value="high">Tinggi</option>' +
      '<option value="medium">Sedang</option>' +
      '<option value="low">Rendah</option>' +
      '</select>' +
      '</div>' +
      '</div>' +
      '<div id="logs-pivots-zone" class="quick-pivots"></div>' +
      '</section>' +
      '<div id="logs-results-zone"></div>' +
      '<section class="panel" aria-label="Container Discovery">' +
      '<div class="panel-head">' +
      '<h2>Penemuan Container Server (Docker Discovery)</h2>' +
      '<span class="mono" id="docker-discovery-status">' +
      (state.dockerCollectorActive ? 'SOCKET AKTIF (' + (state.discoveredContainers || []).length + ' container)' : 'MODE LOKAL (Socket Docker tidak terpasang)') +
      '</span>' +
      '</div>' +
      '<div id="docker-discovery-body">' +
      renderDiscoveredContainersHtml() +
      '</div>' +
      '</section>' +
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
      (state.liveTailRunning ? 'Jeda Pantau Langsung' : 'Pantau Langsung') +
      '</button>' +
      '<button type="button" class="btn" data-action="export-logs"' +
      disabledAttr +
      '>Unduh JSON (' +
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

    var currentQuery = state.logSearchQuery.trim();
    var containerPivots = (state.discoveredContainers || [])
      .map(function (c) {
        var isActive = currentQuery === c.name;
        return (
          '<button type="button" class="btn btn-compact mono' +
          (isActive ? ' btn-primary' : '') +
          '" data-action="toggle-container-filter" data-term="' +
          escapeHtml(c.name) +
          '" aria-pressed="' +
          String(isActive) +
          '">' +
          escapeHtml(c.name) +
          '</button>'
        );
      })
      .join('');

    pivotsZone.innerHTML =
      '<span class="pivot-caption">Container terdeteksi (' +
      (state.discoveredContainers || []).length +
      '):</span>' +
      (containerPivots || '<span class="mono" style="font-size:12px;">Menunggu discovery container...</span>') +
      (hasFilters
        ? '<button type="button" class="btn btn-compact" data-action="reset-log-filters">Tampilkan Semua</button>'
        : '');

    if (filtered.length === 0) {
      resultsZone.innerHTML =
        '<section class="state-panel">' +
        '<h2 class="state-title">Tidak ada catatan yang cocok</h2>' +
        '<p class="state-desc">Tidak ada catatan aktivitas yang sesuai dengan pencarian atau filter yang dipilih. Hapus filter untuk melihat semua catatan.</p>' +
        '<button type="button" class="btn btn-primary" data-action="reset-log-filters">Tampilkan Semua Catatan</button>' +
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
          '<span class="status-tag">' +
          escapeHtml(formatFacilityLabel(entry.facility)) +
          '</span>' +
          '<span class="status-tag">' +
          escapeHtml(formatActionLabel(entry.action)) +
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
            '<div class="detail-meta mono"><span>ID Catatan: ' +
            escapeHtml(entry.id) +
            '</span><span>Dari ' +
            escapeHtml(entry.sourceIp) +
            ' ke ' +
            escapeHtml(entry.destinationIp) +
            ' (' +
            escapeHtml(entry.protocol) +
            ')</span></div>' +
            renderInlineLogAnalysis(entry) +
            '<details class="tech-details">' +
            '<summary class="tech-summary">Lihat Data Log Mentah (Syslog)</summary>' +
            '<div class="tech-details-body">' +
            '<pre class="raw-syslog mono">' +
            escapeHtml(entry.rawSyslog) +
            '</pre>' +
            '</div>' +
            '</details>' +
            '<div class="detail-pivots">' +
            '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
            escapeHtml(entry.host) +
            '">Cari Perangkat Ini (' +
            escapeHtml(entry.host) +
            ')</button>' +
            '<button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
            escapeHtml(entry.sourceIp) +
            '">Cari IP Pengirim (' +
            escapeHtml(entry.sourceIp) +
            ')</button>' +
            '<button type="button" class="btn btn-compact btn-primary" data-action="promote-log-incident" data-log-id="' +
            escapeHtml(entry.id) +
            '">Buat Kasus Insiden</button>' +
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
      '<h2 id="stream-results-heading" class="section-heading"><span class="panel-index">01</span>Daftar Catatan Aktivitas (' +
      filtered.length +
      ' catatan)</h2>' +
      '<span class="stream-status mono">Status: ' +
      (state.liveTailRunning ? 'LIVE (tiap 2.5 detik)' : 'DIJEDA') +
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
      '<div class="title-row"><h1>Aturan Deteksi Otomatis</h1><span class="sample-marker">RULE ENGINE</span></div>' +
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
      '<h2 id="tactic-heading" class="section-heading"><span class="panel-index">01</span>Kategori Ancaman (Klik untuk menyaring)</h2>' +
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
            ' kali [SAMPLE]</span></div>' +
            '<div class="rule-buttons">' +
            '<button type="button" role="switch" class="btn btn-compact' +
            (rule.enabled ? ' btn-primary' : '') +
            '" data-action="toggle-rule" data-rule-id="' +
            escapeHtml(rule.id) +
            '" aria-checked="' +
            String(rule.enabled) +
            '" aria-label="' +
            escapeHtml('Aktifkan atau matikan aturan ' + rule.id + ' ' + rule.name) +
            '">' +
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

  // Incidents rendering
  function mountIncidentsScaffold(main) {
    var headHtml =
      '<div class="page-stack">' +
      '<header class="page-head">' +
      '<div>' +
      '<div class="title-row"><h1>Penanganan Kasus Insiden</h1><span class="sample-marker">LIVE CASES</span></div>' +
      '<p class="page-lead">Pantau langkah penanganan masalah keamanan, ubah status kasus, dan catat perkembangan investigasi tim.</p>' +
      '</div>' +
      '<a href="#triage" class="btn">Kembali ke Peringatan</a>' +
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
      { key: 'all', label: 'Semua Status (' + state.incidents.length + ')' },
      { key: 'open', label: 'Terbuka' },
      { key: 'containment', label: 'Penahanan' },
      { key: 'eradicated', label: 'Pembersihan' },
      { key: 'closed', label: 'Selesai' }
    ];

    tabsZone.innerHTML =
      '<section class="panel status-bar" aria-label="Filter kasus berdasarkan status">' +
      '<div class="status-tabs" role="group" aria-label="Filter status kasus">' +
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
        '<h2 class="state-title">Tidak ada kasus dengan status "' +
        escapeHtml(formatIncidentStatus(state.incidentStatusFilter)) +
        '"</h2>' +
        '<p class="state-desc">Pilih Semua Status untuk melihat seluruh kasus yang sedang ditangani maupun yang sudah selesai.</p>' +
        '<button type="button" class="btn btn-primary" data-action="set-incident-filter" data-stage="all">Tampilkan Semua Kasus</button>' +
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
          '<div class="case-card-foot mono"><span>Penanggung jawab: ' +
          escapeHtml(inc.ownerStation) +
          '</span><span>Langkah: ' +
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
      '<h2 id="case-detail-heading" class="section-heading"><span class="panel-index">KASUS</span><span class="mono">' +
      escapeHtml(current.id) +
      '</span>: ' +
      escapeHtml(current.title) +
      '</h2>' +
      '<p class="case-opened mono">Dibuka ' +
      escapeHtml(current.openedUtc) +
      ' · Petugas ' +
      escapeHtml(current.ownerStation) +
      '</p>' +
      '</div>' +
      '<div class="field-group stage-picker">' +
      '<label class="field-label" for="case-stage-select">Status Penanganan</label>' +
      '<select id="case-stage-select" class="field-select" data-inc-id="' +
      escapeHtml(current.id) +
      '">' +
      '<option value="open"' +
      (current.status === 'open' ? ' selected' : '') +
      '>Terbuka</option>' +
      '<option value="containment"' +
      (current.status === 'containment' ? ' selected' : '') +
      '>Penahanan</option>' +
      '<option value="eradicated"' +
      (current.status === 'eradicated' ? ' selected' : '') +
      '>Pembersihan</option>' +
      '<option value="closed"' +
      (current.status === 'closed' ? ' selected' : '') +
      '>Selesai</option>' +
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
          return '<span class="status-tag mono">Perangkat: ' + escapeHtml(a) + '</span>';
        })
        .join('') +
      current.linkedAlertIds
        .map(function (aid) {
          return '<span class="status-tag mono">Peringatan: ' + escapeHtml(aid) + '</span>';
        })
        .join('') +
      '</div>' +
      '<div>' +
      '<h3 class="sub-heading">Daftar Langkah Penanganan (' +
      curDone +
      '/' +
      current.playbook.length +
      ' selesai)</h3>' +
      '<ul class="playbook-list">' +
      playbookHtml +
      '</ul>' +
      '</div>' +
      '<div>' +
      '<h3 class="sub-heading">Catatan Tim Penangan (' +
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
      '<label class="field-label" for="responder-station">Peran Petugas</label>' +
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
      '<label class="field-label" for="responder-note-input">Temuan atau perkembangan penanganan</label>' +
      '<input id="responder-note-input" type="text" class="field-input" placeholder="Tulis hasil pemeriksaan atau langkah yang sudah dilakukan..." value="' +
      escapeHtml(state.noteDraft) +
      '">' +
      '</div>' +
      '<div class="note-form-actions">' +
      '<button type="submit" class="btn btn-primary">Simpan Catatan</button>' +
      '<button type="button" class="btn" data-action="open-attack-tree-incident" data-inc-id="' +
      escapeHtml(current.id) +
      '">Lihat Alur Serangan</button>' +
      '</div>' +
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

  // Attack Tree rendering
  function formatRelationBadge(rel) {
    if (rel === 'AND') return 'LANJUTAN (DAN)';
    if (rel === 'OR') return 'JALUR ALTERNATIF (ATAU)';
    return 'LANGKAH AWAL';
  }

  function wrapSvgLabel(text, maxChars) {
    var words = String(text || '').split(/\s+/);
    var lines = [];
    var cur = '';
    words.forEach(function (w) {
      if (!cur) {
        cur = w;
      } else if ((cur + ' ' + w).length <= maxChars) {
        cur += ' ' + w;
      } else {
        lines.push(cur);
        cur = w;
      }
    });
    if (cur) lines.push(cur);
    return lines.slice(0, 2);
  }

  function renderSchneierTreeSvg(rootNode) {
    if (!rootNode) return '';
    var BOX_W = 138;
    var BOX_H = 56;
    var H_GAP = 16;
    var V_GAP = 42;
    var PAD_X = 20;
    var PAD_Y = 16;

    function measureWidth(node) {
      if (!node.children || node.children.length === 0) {
        node._subW = BOX_W;
        return BOX_W;
      }
      var sum = 0;
      node.children.forEach(function (c, i) {
        if (i > 0) sum += H_GAP;
        sum += measureWidth(c);
      });
      node._subW = Math.max(BOX_W, sum);
      return node._subW;
    }

    var totalW = measureWidth(rootNode) + PAD_X * 2;
    var maxDepth = 1;

    function assignCoords(node, leftX, depth) {
      if (depth > maxDepth) maxDepth = depth;
      node._cx = leftX + node._subW / 2;
      node._x = node._cx - BOX_W / 2;
      node._y = PAD_Y + (depth - 1) * (BOX_H + V_GAP);
      if (node.children && node.children.length > 0) {
        var childLeft = leftX;
        var childrenSum = 0;
        node.children.forEach(function (c, i) {
          if (i > 0) childrenSum += H_GAP;
          childrenSum += c._subW;
        });
        if (childrenSum < node._subW) {
          childLeft += (node._subW - childrenSum) / 2;
        }
        node.children.forEach(function (c) {
          assignCoords(c, childLeft, depth + 1);
          childLeft += c._subW + H_GAP;
        });
      }
    }

    assignCoords(rootNode, PAD_X, 1);
    var totalH = PAD_Y + maxDepth * BOX_H + Math.max(0, maxDepth - 1) * V_GAP + 52;

    var linesSvg = [];
    var boxesSvg = [];

    function walkDraw(node) {
      var px = node._cx;
      var py = node._y + BOX_H;

      if (node.children && node.children.length > 0) {
        node.children.forEach(function (c) {
          linesSvg.push(
            '<line class="stree-line" x1="' +
            px.toFixed(1) +
            '" y1="' +
            py.toFixed(1) +
            '" x2="' +
            c._cx.toFixed(1) +
            '" y2="' +
            c._y.toFixed(1) +
            '" />'
          );
          walkDraw(c);
        });

        if (node.gate === 'AND' && node.children.length >= 2) {
          var firstC = node.children[0];
          var lastC = node.children[node.children.length - 1];
          var t = 0.34;
          var ax1 = px + (firstC._cx - px) * t;
          var ay1 = py + (firstC._y - py) * t;
          var ax2 = px + (lastC._cx - px) * t;
          var ay2 = py + (lastC._y - py) * t;
          var ctrlY = Math.max(ay1, ay2) + 8;
          linesSvg.push(
            '<path class="stree-and-arc" d="M ' +
            ax1.toFixed(1) +
            ' ' +
            ay1.toFixed(1) +
            ' Q ' +
            px.toFixed(1) +
            ' ' +
            ctrlY.toFixed(1) +
            ' ' +
            ax2.toFixed(1) +
            ' ' +
            ay2.toFixed(1) +
            '" />' +
            '<text class="stree-and-label" x="' +
            px.toFixed(1) +
            '" y="' +
            (ctrlY + 11).toFixed(1) +
            '" text-anchor="middle">and</text>'
          );
        }
      }

      var sevKey = node.severity || 'low';
      var treeLevel = sevKey === 'critical' ? 'kritis' : (sevKey === 'low' ? 'rendah' : 'sedang');
      var boxCls = 'stree-box stree-box-' + treeLevel;
      var labelCls = 'stree-label stree-label-tree';

      var wrapped = wrapSvgLabel(node.label, 18);
      var textStartY = node._y + (wrapped.length === 1 ? 32 : 24);
      var tspans = wrapped
        .map(function (ln, i) {
          return (
            '<tspan x="' +
            node._cx.toFixed(1) +
            '" dy="' +
            (i === 0 ? '0' : '14') +
            '">' +
            escapeHtml(ln) +
            '</tspan>'
          );
        })
        .join('');

      boxesSvg.push(
        '<g class="stree-node">' +
        '<rect class="' +
        boxCls +
        '" x="' +
        node._x.toFixed(1) +
        '" y="' +
        node._y.toFixed(1) +
        '" width="' +
        BOX_W +
        '" height="' +
        BOX_H +
        '" rx="6" />' +
        '<text class="' +
        labelCls +
        '" x="' +
        node._cx.toFixed(1) +
        '" y="' +
        textStartY.toFixed(1) +
        '" text-anchor="middle">' +
        tspans +
        '</text>' +
        '</g>'
      );
    }

    walkDraw(rootNode);

    var legendY = totalH - 22;
    var legendItems = [
      { cls: 'stree-box-kritis', label: 'Kritis', x: PAD_X },
      { cls: 'stree-box-sedang', label: 'Sedang', x: PAD_X + 78 },
      { cls: 'stree-box-rendah', label: 'Rendah', x: PAD_X + 162 }
    ];
    var legendSvg =
      '<g class="stree-legend">' +
      legendItems
        .map(function (item) {
          return (
            '<rect class="' +
            item.cls +
            '" x="' +
            item.x +
            '" y="' +
            (legendY - 10) +
            '" width="12" height="12" rx="3" />' +
            '<text x="' +
            (item.x + 17) +
            '" y="' +
            legendY +
            '">' +
            item.label +
            '</text>'
          );
        })
        .join('') +
      '</g>';

    return (
      '<div class="schneier-tree-wrap">' +
      '<h3 class="sub-heading">Attack Tree</h3>' +
      '<div class="schneier-tree-scroll" role="region" aria-label="Diagram pohon serangan">' +
      '<svg class="schneier-svg" viewBox="0 0 ' +
      totalW.toFixed(0) +
      ' ' +
      totalH.toFixed(0) +
      '" width="' +
      totalW.toFixed(0) +
      '" height="' +
      totalH.toFixed(0) +
      '">' +
      linesSvg.join('') +
      boxesSvg.join('') +
      legendSvg +
      '</svg>' +
      '</div>' +
      '</div>'
    );
  }

  function renderAttackTreeDiagram(tree) {
    var stepsHtml = tree.steps
      .map(function (step) {
        var matchedBadge = step.matchedAlertId
          ? '<span class="status-tag status-ok">Terdeteksi (' + escapeHtml(step.matchedAlertId) + ')</span>'
          : '';
        return (
          '<li class="tree-node' +
          (step.matchedAlertId ? ' tree-node-matched' : '') +
          '">' +
          '<div class="tree-node-rail" aria-hidden="true">' +
          '<span class="tree-node-num mono">' +
          step.order +
          '</span>' +
          '</div>' +
          '<div class="tree-node-card">' +
          '<div class="tree-node-top">' +
          '<span class="tree-rel-tag mono">' +
          escapeHtml(formatRelationBadge(step.relation)) +
          '</span>' +
          '<span class="status-tag">' +
          escapeHtml(step.stage) +
          '</span>' +
          renderSeverityBadge(step.severity) +
          matchedBadge +
          '</div>' +
          '<strong class="tree-node-title">' +
          escapeHtml(step.title) +
          '</strong>' +
          '<p class="tree-node-desc">' +
          escapeHtml(step.detail) +
          '</p>' +
          '<div class="tree-node-meta mono">' +
          '<span>Aturan: ' +
          escapeHtml(step.ruleId || '-') +
          '</span>' +
          '<span>MITRE: ' +
          escapeHtml(step.mitreId) +
          '</span>' +
          (step.thresholdText
            ? '<span>Pemicu: ' + escapeHtml(step.thresholdText) + '</span>'
            : '') +
          '</div>' +
          '</div>' +
          '</li>'
        );
      })
      .join('');

    var corrHtml = tree.correlationNote
      ? '<p class="tree-corr-note">' + escapeHtml(tree.correlationNote) + '</p>'
      : '';

    return (
      '<div class="attack-tree-box">' +
      '<div class="tree-goal-banner">' +
      '<div class="tree-goal-top">' +
      '<span class="mono tree-goal-tag">TUJUAN PENYERANG</span>' +
      renderSeverityBadge(tree.severity) +
      '</div>' +
      '<p class="tree-goal-text">' +
      escapeHtml(tree.goal) +
      '</p>' +
      corrHtml +
      '</div>' +
      renderSchneierTreeSvg(tree.rootNode) +
      '<h3 class="sub-heading">Rincian Langkah &amp; Aturan</h3>' +
      '<ol class="attack-tree-list">' +
      stepsHtml +
      '</ol>' +
      '</div>'
    );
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

  function openAttackTreeModal(options, triggerEl) {
    if (!window.WARDEN_ATTACK_TREE_RULES) return;
    var analyzed = window.WARDEN_ATTACK_TREE_RULES.analyze(options);
    state.attackTreeModalOpen = true;
    state.lastModalTrigger = triggerEl || document.activeElement;

    var titleEl = document.getElementById('attack-tree-modal-title');
    var subEl = document.getElementById('attack-tree-modal-sub');
    var bodyEl = document.getElementById('attack-tree-modal-body');
    var backdrop = document.getElementById('attack-tree-modal-backdrop');
    var closeBtn = document.getElementById('attack-tree-modal-close');

    if (titleEl) {
      titleEl.textContent = 'Alur Serangan: ' + analyzed.title;
    }
    if (subEl) {
      subEl.textContent =
        'Dianalisa otomatis dari rule base (' +
        analyzed.steps.length +
        ' tahapan, ' +
        analyzed.matchedCount +
        ' cocok dengan kejadian saat ini)';
    }
    if (bodyEl) {
      bodyEl.innerHTML = renderAttackTreeDiagram(analyzed);
    }
    if (backdrop) {
      backdrop.hidden = false;
    }
    if (closeBtn) {
      closeBtn.focus();
    }
  }

  function closeAttackTreeModal() {
    state.attackTreeModalOpen = false;
    var backdrop = document.getElementById('attack-tree-modal-backdrop');
    if (backdrop) backdrop.hidden = true;
    if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === 'function') {
      state.lastModalTrigger.focus();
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

  function renderInlineLogAnalysis(entry) {
    var analysis = analyzeLiveLog(entry);
    return (
      '<div class="detail-explain-box">' +
      '<div class="detail-meta mono"><strong>Analisa Langsung SIEM</strong> · <span>' +
      escapeHtml(analysis.ruleId) +
      (analysis.mitreId !== '-' ? ' (' + escapeHtml(analysis.mitreId) + ')' : '') +
      '</span> · <span>' +
      escapeHtml(analysis.category) +
      '</span></div>' +
      '<p style="margin:6px 0 4px;">' +
      escapeHtml(analysis.whatHappened) +
      '</p>' +
      '<p class="page-lead" style="margin:0;"><strong>Rekomendasi:</strong> ' +
      escapeHtml(analysis.recommendation) +
      '</p>' +
      '</div>'
    );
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

  function exportFilteredLogsJson() {
    var rows = getFilteredLogs();
    var blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'warden-sample-logs-' + rows.length + '.json';
    a.click();
    URL.revokeObjectURL(url);
    announce('Berhasil mengunduh ' + rows.length + ' catatan aktivitas dalam format JSON.');
  }

  function bindEvents() {
    var logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', function () {
        if (typeof window.fetch !== 'function') return;
        window
          .fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' })
          .finally(function () {
            window.location.href = '/login';
          });
      });
    }
    window.addEventListener('hashchange', function () {
      state.route = parseRouteFromHash();
      setMobileMenu(false, false);
      renderCurrentView(true);
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') {
        if (state.attackTreeModalOpen) {
          closeAttackTreeModal();
        } else if (state.ruleModalOpen) {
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
          'Tampilan diganti ke mode ' +
          (next === 'dark' ? 'Gelap' : 'Terang') +
          '.'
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

    var treeBackdrop = document.getElementById('attack-tree-modal-backdrop');
    var treeClose = document.getElementById('attack-tree-modal-close');
    if (treeBackdrop) {
      treeBackdrop.addEventListener('click', function (ev) {
        if (ev.target === treeBackdrop) closeAttackTreeModal();
      });
    }
    if (treeClose) treeClose.addEventListener('click', closeAttackTreeModal);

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
        announce('Menampilkan peringatan yang belum dicek.');
        updateTriageDynamic();
      } else if (action === 'toggle-hour') {
        var hr = target.getAttribute('data-hour');
        if (state.selectedHour === hr) {
          state.selectedHour = null;
          announce('Filter jam ' + hr + ' UTC dihapus.');
        } else {
          state.selectedHour = hr;
          announce('Menampilkan peringatan pada jam ' + hr + ' UTC.');
        }
        updateTriageDynamic();
      } else if (action === 'reset-triage-filters') {
        state.triageSearch = '';
        state.triageSeverity = 'all';
        state.triageDisposition = 'all';
        state.selectedHour = null;
        var sInput = document.getElementById('triage-search');
        if (sInput) sInput.value = '';
        announce('Semua filter peringatan dihapus.');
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
        announce('Peringatan ' + aid + ' ditandai: ' + formatDisposition(disp) + '.');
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
              ? 'Jaringan perangkat ' + found.affectedHost + ' diputus sementara.'
              : 'Jaringan perangkat ' + found.affectedHost + ' disambungkan kembali.'
          );
          updateTriageDynamic();
        }
      } else if (action === 'promote-incident') {
        promoteAlertToIncident(target.getAttribute('data-alert-id'));
      } else if (action === 'pivot-logs') {
        state.logSearchQuery = target.getAttribute('data-query') || '';
        state.mobileInspectorOpen = false;
        announce('Membuka Catatan Aktivitas untuk "' + state.logSearchQuery + '".');
        navigateTo('logs');
      } else if (action === 'toggle-live-tail') {
        toggleLiveTail();
      } else if (action === 'export-logs') {
        exportFilteredLogsJson();
      } else if (action === 'toggle-container-filter') {
        var cTerm = target.getAttribute('data-term') || '';
        state.logSearchQuery = state.logSearchQuery === cTerm ? '' : cTerm;
        var lInputToggle = document.getElementById('log-query-input');
        if (lInputToggle) lInputToggle.value = state.logSearchQuery;
        announce(
          state.logSearchQuery
            ? 'Menyaring catatan untuk container "' + state.logSearchQuery + '".'
            : 'Menampilkan log dari semua container.'
        );
        updateLogsDynamic();
      } else if (action === 'promote-log-incident') {
        promoteLogToIncident(target.getAttribute('data-log-id'));
      } else if (action === 'quick-log-search') {
        state.logSearchQuery = target.getAttribute('data-term') || '';
        var lInput = document.getElementById('log-query-input');
        if (lInput) lInput.value = state.logSearchQuery;
        announce('Menyaring catatan aktivitas untuk "' + state.logSearchQuery + '".');
        updateLogsDynamic();
      } else if (action === 'reset-log-filters') {
        state.logSearchQuery = '';
        state.logFacility = 'all';
        state.logAction = 'all';
        state.logSeverity = 'all';
        var lInputReset = document.getElementById('log-query-input');
        if (lInputReset) lInputReset.value = '';
        announce('Filter catatan aktivitas dihapus.');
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
        announce('Aturan deteksi ' + rid + ' ' + (nextEnabled ? 'diaktifkan' : 'dinonaktifkan') + '.');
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
      } else if (action === 'open-attack-tree-alert') {
        var treeAid = target.getAttribute('data-alert-id');
        var foundAlert = state.alerts.find(function (a) { return a.id === treeAid; });
        if (foundAlert) {
          var plain = getPlainAlertGuide(foundAlert);
          openAttackTreeModal(
            {
              targetId: foundAlert.linkedIncidentId || foundAlert.id,
              title: plain.headline,
              alerts: [foundAlert],
              rules: state.rules,
              fallbackRuleId: foundAlert.ruleId
            },
            target
          );
        }
      } else if (action === 'open-attack-tree-incident') {
        var treeIncId = target.getAttribute('data-inc-id');
        var foundInc = state.incidents.find(function (i) { return i.id === treeIncId; });
        if (foundInc) {
          var linkedAlerts = state.alerts.filter(function (a) {
            return (
              foundInc.linkedAlertIds.indexOf(a.id) !== -1 ||
              (Array.isArray(foundInc.affectedAssets) && foundInc.affectedAssets.indexOf(a.affectedHost) !== -1)
            );
          });
          // Also correlate live logs from affected containers so general server attack tree lights up real events
          var seenLogRules = {};
          state.logs.forEach(function (logItem) {
            if (
              Array.isArray(foundInc.affectedAssets) &&
              foundInc.affectedAssets.length > 0 &&
              foundInc.affectedAssets.indexOf(logItem.host) === -1
            ) {
              return;
            }
            var logAnalysis = analyzeLiveLog(logItem);
            if (logAnalysis.ruleId && logAnalysis.ruleId !== 'INFO' && !seenLogRules[logAnalysis.ruleId]) {
              seenLogRules[logAnalysis.ruleId] = true;
              linkedAlerts.push({
                id: logItem.id,
                ruleId: logAnalysis.ruleId,
                affectedHost: logItem.host,
                severity: logItem.severity
              });
            }
          });
          openAttackTreeModal(
            {
              targetId: foundInc.id,
              title: foundInc.title,
              alerts: linkedAlerts,
              rules: state.rules
            },
            target
          );
        }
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
        announce('Status kasus ' + incId + ' diubah ke ' + formatIncidentStatus(el.value) + '.');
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
          state.noteError = 'Tulis catatan terlebih dahulu sebelum menyimpan.';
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
        announce('Catatan ditambahkan ke kasus ' + incId + '.');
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
        ' Monitor Keamanan · ENV: ' +
        state.runtimeConfig.environment +
        ' · Simpan: ' +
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

  var lastTelemetryUpdatedAt = '';
  var telemetryPollTimerId = null;

  function renderDiscoveredContainersHtml() {
    var list = Array.isArray(state.discoveredContainers) ? state.discoveredContainers : [];
    if (!state.dockerCollectorActive) {
      return '<p class="page-lead" style="padding:12px 16px;margin:0;">Pasang volume <code>/var/run/docker.sock:/var/run/docker.sock:ro</code> di Dokploy agar SIEM otomatis mendeteksi dan membaca log seluruh container di server.</p>';
    }
    if (list.length === 0) {
      return '<p class="page-lead" style="padding:12px 16px;margin:0;">Belum ada container terdeteksi di host Docker.</p>';
    }
    var rows = list
      .map(function (c) {
        var badgeClass = c.state === 'running' ? 'sev-low' : 'sev-medium';
        return (
          '<tr>' +
          '<td class="mono">' + escapeHtml(c.id) + '</td>' +
          '<td><strong>' + escapeHtml(c.name) + '</strong></td>' +
          '<td class="mono">' + escapeHtml(c.image) + '</td>' +
          '<td><span class="sev-badge ' + badgeClass + '">' + escapeHtml(c.state) + '</span></td>' +
          '<td class="mono">' + escapeHtml(c.streaming || 'idle') + '</td>' +
          '<td><button type="button" class="btn btn-compact" data-action="quick-log-search" data-term="' +
          escapeHtml(c.name) +
          '">Lihat Log</button></td>' +
          '</tr>'
        );
      })
      .join('');
    return (
      '<div class="table-wrap"><table class="data-table"><thead><tr>' +
      '<th>ID</th><th>Nama Container</th><th>Image</th><th>Status</th><th>Log Stream</th><th>Aksi</th>' +
      '</tr></thead><tbody>' +
      rows +
      '</tbody></table></div>'
    );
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
    if (feed.updatedAt && feed.updatedAt === lastTelemetryUpdatedAt && !containersChanged) return;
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
        if (existing.eventCount !== item.eventCount || existing.lastSeenUtc !== item.lastSeenUtc) {
          state.alerts[idx] = Object.assign({}, existing, item, { disposition: existing.disposition });
          changed = true;
        }
      } else {
        state.alerts.unshift(item);
        changed = true;
        var matchedRule = state.rules.find(function (r) { return r.id === item.ruleId; });
        if (matchedRule) {
          matchedRule.hits24h = (Number(matchedRule.hits24h) || 0) + 1;
        }
      }
    });

    incomingLogs.forEach(function (logItem) {
      var exists = state.logs.some(function (l) { return l.id === logItem.id; });
      if (!exists) {
        state.logs.unshift(logItem);
        changed = true;
      }
    });

    if (changed || containersChanged) {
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
        return res.ok ? res.json() : null;
      })
      .then(function (feed) {
        if (feed) mergeTelemetryFeed(feed);
      })
      .catch(function () {
        // Ignore transient polling failures
      });
  }

  function startTelemetryPolling() {
    if (telemetryPollTimerId !== null) return;
    pollLiveTelemetryFeed();
    telemetryPollTimerId = window.setInterval(pollLiveTelemetryFeed, 2500);
  }

  function init() {
    state.route = parseRouteFromHash();
    applyTheme(state.theme, false);
    syncRuntimeBranding();
    bindEvents();
    renderCurrentView(true);
    loadRuntimeConfig();
    startTelemetryPolling();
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
