// Fungsi bantu: escape HTML, format waktu WIB, angka, dan label.
'use strict';

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// "22 jam lalu", "12 menit lalu", "3 hari lalu"
function formatAgo(iso) {
  if (!iso) return '-';
  var d = new Date(iso);
  if (isNaN(d.getTime())) return '-';
  var mins = Math.floor(Math.max(0, Date.now() - d.getTime()) / 60000);
  if (mins < 1) return 'baru saja';
  if (mins < 60) return mins + ' menit lalu';
  var hours = Math.floor(mins / 60);
  if (hours < 24) return hours + ' jam lalu';
  var days = Math.floor(hours / 24);
  return days + ' hari lalu';
}

// Format tanggal dan jam WIB. opts: { weekday, year, seconds, timeOnly, dateOnly }
function formatWib(iso, opts) {
  if (!iso) return '-';
  var d = new Date(iso);
  if (isNaN(d.getTime())) return '-';
  opts = opts || {};
  var f = { timeZone: 'Asia/Jakarta' };
  if (!opts.timeOnly) {
    f.day = 'numeric';
    f.month = 'short';
    if (opts.year) f.year = 'numeric';
    if (opts.weekday) f.weekday = 'long';
  }
  if (!opts.dateOnly) {
    f.hour = '2-digit';
    f.minute = '2-digit';
    if (opts.seconds) f.second = '2-digit';
  }
  try {
    return new Intl.DateTimeFormat('id-ID', f).format(d).replace(/\s+pukul\s+/i, ', ');
  } catch (_err) {
    return d.toISOString().slice(0, 16).replace('T', ' ');
  }
}

function wibDateKey(ms) {
  var d = new Date(ms + 7 * 3600000);
  return d.toISOString().slice(0, 10);
}

function fmtNum(n) {
  try {
    return Number(n || 0).toLocaleString('id-ID');
  } catch (_err) {
    return String(n || 0);
  }
}

function formatTimeWib(iso) {
  if (!iso) return '-';
  var d = new Date(iso);
  if (isNaN(d.getTime())) return '-';
  try {
    return new Intl.DateTimeFormat('id-ID', {
      timeZone: 'Asia/Jakarta',
      hour: '2-digit',
      minute: '2-digit'
    }).format(d);
  } catch (_err) {
    return d.toISOString().slice(11, 16);
  }
}

function formatWhenTooltip(iso) {
  if (!iso) return '';
  var d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  try {
    var wibFull = new Intl.DateTimeFormat('id-ID', {
      timeZone: 'Asia/Jakarta',
      day: 'numeric',
      month: 'long',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    }).format(d);
    var utcTime = new Intl.DateTimeFormat('id-ID', {
      timeZone: 'UTC',
      hour: '2-digit',
      minute: '2-digit'
    }).format(d);
    return wibFull + ' WIB (' + utcTime + ' UTC)';
  } catch (_err) {
    return d.toISOString();
  }
}

function utcHourToWib(hourUtcStr) {
  var m = String(hourUtcStr || '').match(/^(\d{1,2}):(\d{2})/);
  if (!m) return String(hourUtcStr || '-');
  var h = (parseInt(m[1], 10) + 7) % 24;
  return (h < 10 ? '0' + h : String(h)) + '.' + m[2];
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

function renderSeverityBadge(severity) {
  var labels = {
    critical: 'Kritis',
    high: 'Tinggi',
    medium: 'Sedang',
    low: 'Rendah'
  };
  var safeSev = labels[severity] ? severity : 'low';
  return (
    '<span class="sev ' +
    safeSev +
    '"><span class="mark ' +
    safeSev +
    '" aria-hidden="true"></span><span>' +
    labels[safeSev] +
    '</span></span>'
  );
}

function formatDisposition(disp) {
  var map = {
    unacknowledged: 'Belum dicek',
    investigating: 'Sedang diperiksa',
    escalated: 'Jadi kasus',
    suppressed: 'Bukan ancaman',
    resolved: 'Selesai'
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

function formatPrettyJson(rawPayload) {
  try {
    return JSON.stringify(JSON.parse(rawPayload || '{}'), null, 2);
  } catch (_err) {
    return String(rawPayload || '');
  }
}

function getSeverityRank(sev) {
  var ranks = { critical: 4, high: 3, medium: 2, low: 1 };
  return ranks[sev] || 0;
}

// Nama tingkat bahaya untuk kalimat, huruf kecil.
var SEV_LABEL = { critical: 'kritis', high: 'tinggi', medium: 'sedang', low: 'rendah' };
