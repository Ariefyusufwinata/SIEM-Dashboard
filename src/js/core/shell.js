// Kerangka halaman: tema, navigasi, status koneksi, notifikasi, dan routing.
'use strict';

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
      hosts[a.id] = true;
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

// Tampilan WARDEN hanya memakai tema gelap (ruang SOC, dipantau lama di layar).
function applyTheme() {
  state.theme = 'dark';
  document.documentElement.setAttribute('data-theme', 'dark');
}

function getEnvDisplayLabel() {
  var raw = String((state.runtimeConfig && state.runtimeConfig.environment) || '').trim();
  if (!raw || raw === 'development' || raw === 'standalone') {
    return 'ZenPrimax Lab';
  }
  return raw;
}

function updateConnectionStatus() {
  var box = document.getElementById('nav-connection-status');
  var labelEl = document.getElementById('nav-conn-label');
  var timeEl = document.getElementById('nav-last-updated');
  if (box) {
    box.classList.toggle('is-disconnected', !state.connectionOk);
  }
  if (labelEl) {
    labelEl.textContent = state.connectionOk
      ? 'Terhubung ke ' + getEnvDisplayLabel()
      : 'Terputus dari server SIEM';
  }
  if (timeEl) {
    if (!state.lastSyncAt) {
      timeEl.textContent = state.connectionOk ? 'Data diperbarui baru saja' : 'Menunggu sambungan ulang';
    } else {
      var secs = Math.max(0, Math.floor((Date.now() - state.lastSyncAt) / 1000));
      if (secs < 5) {
        timeEl.textContent = 'Data diperbarui baru saja';
      } else if (secs < 60) {
        timeEl.textContent = 'Data diperbarui ' + secs + ' detik lalu';
      } else {
        timeEl.textContent = 'Data diperbarui ' + Math.floor(secs / 60) + ' menit lalu';
      }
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
  var notifCount = document.getElementById('topbar-notif-count');
  var notifBtn = document.getElementById('topbar-notif-btn');
  if (notifCount) {
    notifCount.textContent = urgent > 99 ? '99+' : String(urgent);
    notifCount.hidden = urgent === 0;
  }
  if (notifBtn) {
    notifBtn.setAttribute('aria-label', urgent
      ? urgent + ' peringatan kritis atau tinggi belum dicek. Buka daftarnya.'
      : 'Tidak ada peringatan kritis atau tinggi yang menunggu.');
  }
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
    } else if (r === 'rules') {
      link.setAttribute('aria-label', 'Aturan deteksi (' + activeRules + ' aktif)');
    } else if (r === 'incidents') {
      link.setAttribute('aria-label', 'Kasus (' + openInc + ' aktif)');
    }
  });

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
      state.sidebarCollapsed ? 'Perluas menu samping' : 'Ciutkan menu samping'
    );
    collapseGlyph.innerHTML = state.sidebarCollapsed ? EXPAND_RAIL_SVG : COLLAPSE_RAIL_SVG;
  }
  updateConnectionStatus();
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
  if (raw === 'logs' || raw === 'external-logs' || raw === 'rules' || raw === 'incidents' || raw === 'triage' || raw === 'report') {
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
    triage: 'Peringatan | WARDEN',
    logs: 'Catatan aktivitas | WARDEN',
    rules: 'Aturan deteksi | WARDEN',
    incidents: 'Kasus | WARDEN',
    report: 'Laporan | WARDEN'
  };
  document.title = titles[state.route] || 'WARDEN';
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

function main_q(sel) {
  var m = document.getElementById('main-workspace');
  return m ? m.querySelector(sel) : null;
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
    } else if (state.route === 'external-logs') {
      mountExternalLogsScaffold(main);
    } else if (state.route === 'rules') {
      mountRulesScaffold(main);
    } else if (state.route === 'incidents') {
      mountIncidentsScaffold(main);
    } else if (state.route === 'report') {
      mountReportScaffold(main);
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

function syncRuntimeBranding() {
  var brandEl = document.getElementById('brand-app-name');
  var envEl = document.getElementById('brand-env-label');
  var footerMeta = document.getElementById('footer-env-meta');
  if (brandEl) {
    brandEl.textContent = state.runtimeConfig.appName;
  }
  if (envEl) {
    envEl.textContent = getEnvDisplayLabel();
  }
  if (footerMeta) {
    footerMeta.textContent =
      'Sumber data: Activity Log aplikasi dan traffic Vercel. Retensi ' +
      state.runtimeConfig.retentionWindow +
      '.';
  }
  updateConnectionStatus();
  updateDocumentTitle();
}
