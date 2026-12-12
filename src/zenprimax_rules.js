// Aturan korelasi untuk ancaman nyata ZenPrimax.
// Semua jendela waktu dihitung dengan query ke tabel `events` (SQLite), sehingga
// state tidak hilang saat restart dan hasil deteksi bisa dibuktikan ulang dari data.

function envInt(name, fallback) {
  const raw = Number.parseInt(String(process.env[name] ?? '').trim(), 10)
  return Number.isFinite(raw) && raw > 0 ? raw : fallback
}

export const THRESHOLDS = {
  Z01_DISTINCT: envInt('Z01_DISTINCT', 3),
  Z01_WINDOW_MIN: envInt('Z01_WINDOW_MIN', 30),
  Z02_DISTINCT_USERS: envInt('Z02_DISTINCT_USERS', 20),
  Z02_DISTINCT_IPS: envInt('Z02_DISTINCT_IPS', 5),
  Z02_WINDOW_MIN: envInt('Z02_WINDOW_MIN', 10),
  Z03_USER_FAILS: envInt('Z03_USER_FAILS', 8),
  Z03_IP_FAILS: envInt('Z03_IP_FAILS', 10),
  Z03_WINDOW_MIN: envInt('Z03_WINDOW_MIN', 10),
  Z04_PRIOR_FAILS: envInt('Z04_PRIOR_FAILS', 5),
  Z04_WINDOW_MIN: envInt('Z04_WINDOW_MIN', 30),
  Z05_USER_CLAIMS: envInt('Z05_USER_CLAIMS', 3),
  Z05_DEVICE_USERS: envInt('Z05_DEVICE_USERS', 3),
  Z05_WINDOW_DAYS: envInt('Z05_WINDOW_DAYS', 30),
  Z06_404_COUNT: envInt('Z06_404_COUNT', 20),
  Z06_ACTION_PROBES: envInt('Z06_ACTION_PROBES', 10),
  Z07_MIN_REQ_PER_MIN: envInt('Z07_MIN_REQ_PER_MIN', 150),
  Z07_MULTIPLIER: envInt('Z07_MULTIPLIER', 3),
  Z08_DENIED_ORDERS: envInt('Z08_DENIED_ORDERS', 10)
}

const T = THRESHOLDS
const MIN = 60_000

// Katalog aturan yang tampil di halaman "Aturan Deteksi" dashboard.
export const RULE_CATALOG = [
  {
    id: 'Z01', name: 'Account Sharing: satu akun dipakai dari banyak IP/perangkat', severity: 'high',
    mitreTactic: 'Defense Evasion', mitreTechniqueId: 'T1078', logSource: 'zenprimax-app / AUTH_SUCCESS',
    thresholdCount: T.Z01_DISTINCT, windowMinutes: T.Z01_WINDOW_MIN,
    falsePositiveNote: 'Pengguna yang berpindah jaringan (Wi-Fi ke seluler) bisa memakai 2 IP. Ambang 3 dipilih untuk mengurangi alarm palsu.',
    logic: `SELECT COUNT(DISTINCT client_ip), COUNT(DISTINCT device_id) FROM events\nWHERE event_type='AUTH_SUCCESS' AND username=:user AND ts >= now-${T.Z01_WINDOW_MIN}m\nHAVING ips >= ${T.Z01_DISTINCT} OR devices >= ${T.Z01_DISTINCT}`
  },
  {
    id: 'Z02', name: 'Credential Stuffing terdistribusi', severity: 'critical',
    mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.004', logSource: 'zenprimax-app / AUTH_FAIL',
    thresholdCount: T.Z02_DISTINCT_USERS, windowMinutes: T.Z02_WINDOW_MIN,
    falsePositiveNote: 'Gangguan sistem login (misalnya database down) bisa memicu banyak AUTH_FAIL sekaligus. Cek status layanan sebelum eskalasi.',
    logic: `SELECT COUNT(DISTINCT username), COUNT(DISTINCT client_ip), COUNT(*) FROM events\nWHERE event_type='AUTH_FAIL' AND ts >= now-${T.Z02_WINDOW_MIN}m\nHAVING users >= ${T.Z02_DISTINCT_USERS} AND ips >= ${T.Z02_DISTINCT_IPS} AND attempts/users <= 3`
  },
  {
    id: 'Z03', name: 'Brute Force per akun atau per IP', severity: 'high',
    mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.001', logSource: 'zenprimax-app, siem-console / AUTH_FAIL',
    thresholdCount: T.Z03_USER_FAILS, windowMinutes: T.Z03_WINDOW_MIN,
    falsePositiveNote: 'Pengguna yang lupa kata sandi biasanya berhenti di bawah 5 percobaan.',
    logic: `per akun: COUNT(*) AUTH_FAIL WHERE username=:user (semua IP) >= ${T.Z03_USER_FAILS} dalam ${T.Z03_WINDOW_MIN}m\nper IP:   COUNT(*) AUTH_FAIL WHERE client_ip=:ip >= ${T.Z03_IP_FAILS} dalam ${T.Z03_WINDOW_MIN}m`
  },
  {
    id: 'Z04', name: 'Pengambilalihan akun (login berhasil setelah banyak gagal, lalu ganti kredensial)', severity: 'critical',
    mitreTactic: 'Persistence', mitreTechniqueId: 'T1098', logSource: 'zenprimax-app / AUTH_SUCCESS, CREDENTIAL_CHANGE',
    thresholdCount: T.Z04_PRIOR_FAILS, windowMinutes: T.Z04_WINDOW_MIN,
    falsePositiveNote: 'Pengguna asli yang akhirnya ingat kata sandi juga memicu tahap 1 (high). Tahap 2 (critical) hanya muncul jika kredensial langsung diganti.',
    logic: `tahap 1: AUTH_SUCCESS dengan >= ${T.Z04_PRIOR_FAILS} AUTH_FAIL akun sama dalam ${T.Z04_WINDOW_MIN}m sebelumnya\ntahap 2: CREDENTIAL_CHANGE <= 60m setelah tahap 1`
  },
  {
    id: 'Z05', name: 'Penyalahgunaan klaim refund / garansi', severity: 'high',
    mitreTactic: 'Impact', mitreTechniqueId: 'T1657', logSource: 'zenprimax-app / REFUND_REQUEST, WARRANTY_CLAIM',
    thresholdCount: T.Z05_USER_CLAIMS, windowMinutes: T.Z05_WINDOW_DAYS * 1440,
    falsePositiveNote: 'Perangkat bersama dalam satu keluarga bisa dipakai beberapa akun. Verifikasi manual sebelum menolak klaim.',
    logic: `a) klaim per akun >= ${T.Z05_USER_CLAIMS} dalam ${T.Z05_WINDOW_DAYS} hari\nb) satu device_id dipakai >= ${T.Z05_DEVICE_USERS} akun berbeda untuk klaim\nc) klaim <= 24 jam setelah CREDENTIAL_CHANGE akun yang sama`
  },
  {
    id: 'Z06', name: 'Probe & eksploitasi aplikasi Next.js', severity: 'high',
    mitreTactic: 'Initial Access', mitreTechniqueId: 'T1190', logSource: 'vercel / HTTP_REQUEST',
    thresholdCount: T.Z06_404_COUNT, windowMinutes: 2,
    falsePositiveNote: 'Pemindai keamanan resmi (pentest terjadwal) harus dimasukkan daftar pengecualian IP.',
    logic: `a) header x-middleware-subrequest dari luar (CVE-2025-29927)\nb) >= ${T.Z06_ACTION_PROBES} request Next-Action gagal dari IP sama (probe React2Shell CVE-2025-55182)\nc) pola SQLi / traversal / XSS / JNDI pada path\nd) >= ${T.Z06_404_COUNT} respons 404 ke /api/* dari IP sama dalam 2m`
  },
  {
    id: 'Z07', name: 'Korelasi lonjakan traffic dengan aktivitas akun', severity: 'high',
    mitreTactic: 'Impact', mitreTechniqueId: 'T1499.002', logSource: 'vercel + zenprimax-app',
    thresholdCount: T.Z07_MIN_REQ_PER_MIN, windowMinutes: 1,
    falsePositiveNote: 'Promo atau peluncuran produk menimbulkan lonjakan sah. Aturan ini membedakannya dari sebaran IP dan rasio login gagal.',
    logic: `lonjakan: request 1 menit >= max(${T.Z07_MULTIPLIER} x rata-rata 30 menit sebelumnya, ${T.Z07_MIN_REQ_PER_MIN})\nklasifikasi: top-5 IP >= 60% traffic -> terkonsentrasi (bot/DDoS L7)\n             ditambah AUTH_FAIL >= 10 atau request login >= 30% -> serangan login\n             selain itu -> tersebar (pola pengguna sah / flash crowd)`
  },
  {
    id: 'Z08', name: 'Enumerasi data milik pengguna lain (IDOR)', severity: 'high',
    mitreTactic: 'Collection', mitreTechniqueId: 'T1530', logSource: 'zenprimax-app / ORDER_VIEW',
    thresholdCount: T.Z08_DENIED_ORDERS, windowMinutes: 2,
    falsePositiveNote: 'Tautan lama yang dibagikan bisa menghasilkan beberapa 403, tetapi jarang lebih dari 3.',
    logic: `COUNT(DISTINCT order_id) ORDER_VIEW status 403 oleh akun/IP sama >= ${T.Z08_DENIED_ORDERS} dalam 2m`
  },
  {
    id: 'DB-AUTH', name: 'Brute force ke database (dari log mentah PostgreSQL/MySQL)', severity: 'high',
    mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110', logSource: 'docker / container log',
    thresholdCount: 5, windowMinutes: 10,
    falsePositiveNote: 'Aplikasi internal dengan kredensial salah juga memicu aturan ini. Periksa apakah port database terbuka ke internet.',
    logic: 'pesan "password authentication failed" / "Access denied for user" / "role ... does not exist" >= 5 kali dalam 10m pada container yang sama'
  },
  {
    id: 'RUL-109', name: 'Brute force portal (format log lama)', severity: 'high',
    mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.001', logSource: 'legacy /api/telemetry/ingest',
    thresholdCount: 5, windowMinutes: 2, falsePositiveNote: 'Aturan bawaan versi awal, tetap aktif untuk kompatibilitas.',
    logic: 'action AUTH_FAIL/BRUTE_FORCE_BLOCKED >= 5 per IP dalam 2m'
  },
  {
    id: 'RUL-101', name: 'Password spray (format log lama)', severity: 'high',
    mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.004', logSource: 'legacy /api/telemetry/ingest',
    thresholdCount: 4, windowMinutes: 2, falsePositiveNote: 'Aturan bawaan versi awal.',
    logic: 'AUTH_FAIL >= 4 dengan >= 3 akun berbeda per IP dalam 2m'
  },
  {
    id: 'RUL-125', name: 'Login melalui VPN / proxy (sinyal dari klien)', severity: 'medium',
    mitreTactic: 'Command and Control', mitreTechniqueId: 'T1090.003', logSource: 'legacy /api/telemetry/ingest',
    thresholdCount: 1, windowMinutes: 5,
    falsePositiveNote: 'Sinyal VPN berasal dari klien sehingga mudah dipalsukan. Hanya untuk demo.',
    logic: 'vpnDetected=true pada event login'
  },
  {
    id: 'RUL-110', name: 'Pola injeksi pada log container', severity: 'critical',
    mitreTactic: 'Initial Access', mitreTechniqueId: 'T1190', logSource: 'docker / container log',
    thresholdCount: 1, windowMinutes: 1, falsePositiveNote: 'Bisa muncul dari log pemindai keamanan resmi.',
    logic: 'regex UNION SELECT / OR 1=1 / ; cat /etc/passwd'
  },
  {
    id: 'SYS-TLS', name: 'Gangguan sertifikat TLS / ACME', severity: 'high',
    mitreTactic: 'Impact', mitreTechniqueId: 'T1498', logSource: 'docker / container log',
    thresholdCount: 1, windowMinutes: 1, falsePositiveNote: 'Biasanya masalah konfigurasi DNS, bukan serangan.',
    logic: 'pesan acme/certificate/tls disertai error'
  },
  {
    id: 'SYS-ERR', name: 'Error layanan container', severity: 'medium',
    mitreTactic: 'Impact', mitreTechniqueId: 'T1499', logSource: 'docker / container log',
    thresholdCount: 1, windowMinutes: 1, falsePositiveNote: 'Indikator kesehatan layanan, bukan bukti serangan.',
    logic: 'baris log container bertingkat critical/high'
  }
]

const INJECTION_RE =
  /(union(\s|%20|\+)+select|('|%27)(\s|%20|\+)*or(\s|%20|\+)+1=1|\.\.\/|\.\.%2f|%2e%2e%2f|\/etc\/passwd|<script|%3cscript|\$\{jndi:|;\s*(cat|ls|id)\b)/i

export function createZenprimaxRules(db, isEnabled) {
  const q = {
    userIpsDevices: db.query(`
      SELECT COUNT(DISTINCT client_ip) AS ips, COUNT(DISTINCT device_id) AS devices,
             group_concat(DISTINCT client_ip) AS ip_list, group_concat(DISTINCT device_id) AS device_list
      FROM events WHERE event_type = 'AUTH_SUCCESS' AND source = ? AND username = ? AND ts_ms BETWEEN ? AND ?`),
    globalFails: db.query(`
      SELECT COUNT(DISTINCT username) AS users, COUNT(DISTINCT client_ip) AS ips, COUNT(*) AS attempts
      FROM events WHERE event_type = 'AUTH_FAIL' AND source = ? AND ts_ms BETWEEN ? AND ?`),
    topFailIps: db.query(`
      SELECT client_ip AS ip, COUNT(*) AS n FROM events
      WHERE event_type = 'AUTH_FAIL' AND source = ? AND ts_ms BETWEEN ? AND ? GROUP BY client_ip ORDER BY n DESC LIMIT 5`),
    userFails: db.query(`
      SELECT COUNT(*) AS n, COUNT(DISTINCT client_ip) AS ips, group_concat(DISTINCT client_ip) AS ip_list
      FROM events WHERE event_type = 'AUTH_FAIL' AND source = ? AND username = ? AND ts_ms BETWEEN ? AND ?`),
    ipFails: db.query(`
      SELECT COUNT(*) AS n, COUNT(DISTINCT username) AS users
      FROM events WHERE event_type = 'AUTH_FAIL' AND source = ? AND client_ip = ? AND ts_ms BETWEEN ? AND ?`),
    lastSuspiciousLogin: db.query(`
      SELECT s.ts_ms, s.client_ip, s.id FROM events s
      WHERE s.event_type = 'AUTH_SUCCESS' AND s.source = ? AND s.username = ? AND s.ts_ms BETWEEN ? AND ?
        AND (SELECT COUNT(*) FROM events f WHERE f.event_type = 'AUTH_FAIL' AND f.source = s.source AND f.username = s.username
             AND f.ts_ms BETWEEN s.ts_ms - ? AND s.ts_ms) >= ?
      ORDER BY s.ts_ms DESC LIMIT 1`),
    userClaims: db.query(`
      SELECT COUNT(*) AS n, group_concat(order_id) AS orders, SUM(amount) AS total
      FROM events WHERE event_type IN ('REFUND_REQUEST','WARRANTY_CLAIM') AND username = ? AND ts_ms BETWEEN ? AND ?`),
    deviceClaimUsers: db.query(`
      SELECT COUNT(DISTINCT username) AS users, group_concat(DISTINCT username) AS user_list
      FROM events WHERE event_type IN ('REFUND_REQUEST','WARRANTY_CLAIM') AND device_id = ? AND ts_ms BETWEEN ? AND ?`),
    recentCredChange: db.query(`
      SELECT ts_ms, client_ip FROM events WHERE event_type = 'CREDENTIAL_CHANGE' AND username = ?
      AND ts_ms BETWEEN ? AND ? ORDER BY ts_ms DESC LIMIT 1`),
    ip404: db.query(`
      SELECT COUNT(*) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND client_ip = ?
      AND status_code = 404 AND route LIKE '/api/%' AND ts_ms BETWEEN ? AND ?`),
    ipActionProbes: db.query(`
      SELECT COUNT(*) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND client_ip = ?
      AND status_code >= 400 AND extra_json LIKE '%"nextAction":true%' AND ts_ms BETWEEN ? AND ?`),
    reqCount: db.query(`SELECT COUNT(*) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND ts_ms BETWEEN ? AND ?`),
    reqTopIps: db.query(`
      SELECT client_ip AS ip, COUNT(*) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND ts_ms BETWEEN ? AND ?
      GROUP BY client_ip ORDER BY n DESC LIMIT 5`),
    reqDistinctIps: db.query(`SELECT COUNT(DISTINCT client_ip) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND ts_ms BETWEEN ? AND ?`),
    reqLogin: db.query(`SELECT COUNT(*) AS n FROM events WHERE event_type = 'HTTP_REQUEST' AND route LIKE '/api/auth/login%' AND ts_ms BETWEEN ? AND ?`),
    authInWindow: db.query(`
      SELECT SUM(event_type = 'AUTH_FAIL') AS fails, SUM(event_type = 'AUTH_SUCCESS') AS ok
      FROM events WHERE event_type IN ('AUTH_FAIL','AUTH_SUCCESS') AND ts_ms BETWEEN ? AND ?`),
    deniedOrders: db.query(`
      SELECT COUNT(DISTINCT order_id) AS n FROM events WHERE event_type = 'ORDER_VIEW' AND status_code = 403
      AND (username = ? OR client_ip = ?) AND ts_ms BETWEEN ? AND ?`)
  }

  let lastZ07EvalMs = 0 // waktu event (ms) evaluasi Z07 terakhir

  function base(ruleId, ev, extra) {
    const meta = RULE_CATALOG.find((r) => r.id === ruleId)
    return {
      ruleId,
      severity: meta.severity,
      mitreTactic: meta.mitreTactic,
      mitreTechniqueId: meta.mitreTechniqueId,
      mitreTechniqueName: meta.name,
      affectedHost: ev.source === 'vercel' ? 'zenprimax-lab (edge)' : 'zenprimax-lab',
      sourceIp: ev.clientIp || '0.0.0.0',
      destinationIp: ev.route || '-',
      destinationPort: 443,
      protocol: 'HTTPS',
      eventCount: 1,
      firstSeenUtc: ev.tsUtc,
      lastSeenUtc: ev.tsUtc,
      processName: `rule/${ruleId}`,
      ...extra
    }
  }

  function payload(ev, evidence) {
    return JSON.stringify({ correlatedFromEventId: ev.id, eventType: ev.eventType, ...evidence })
  }

  function evaluate(ev) {
    const alerts = []
    const t = ev.tsMs
    const on = (id) => isEnabled(id)

    if (ev.eventType === 'AUTH_SUCCESS' && ev.username) {
      if (on('Z01')) {
        const r = q.userIpsDevices.get(ev.source, ev.username, t - T.Z01_WINDOW_MIN * MIN, t)
        if (r && (r.ips >= T.Z01_DISTINCT || r.devices >= T.Z01_DISTINCT)) {
          alerts.push(base('Z01', ev, {
            title: `Account sharing: akun ${ev.username} login dari ${r.ips} IP dan ${r.devices} perangkat dalam ${T.Z01_WINDOW_MIN} menit`,
            eventCount: Math.max(r.ips, r.devices),
            dedupeKey: `z01-${ev.username}`,
            rawPayload: payload(ev, { entity: { user: ev.username }, ips: r.ip_list, devices: r.device_list })
          }))
        }
      }
      if (on('Z04')) {
        const f = q.userFails.get(ev.source, ev.username, t - T.Z04_WINDOW_MIN * MIN, t)
        if (f && f.n >= T.Z04_PRIOR_FAILS) {
          alerts.push(base('Z04', ev, {
            severity: 'high',
            title: `Login berhasil ke ${ev.username} setelah ${f.n} kali gagal (kemungkinan kata sandi berhasil ditebak)`,
            eventCount: f.n,
            dedupeKey: `z04-login-${ev.username}`,
            rawPayload: payload(ev, { entity: { user: ev.username, ip: ev.clientIp }, stage: 1, priorFails: f.n, failIps: f.ip_list })
          }))
        }
      }
    }

    if (ev.eventType === 'AUTH_FAIL') {
      if (on('Z02')) {
        const g = q.globalFails.get(ev.source, t - T.Z02_WINDOW_MIN * MIN, t)
        if (g && g.users >= T.Z02_DISTINCT_USERS && g.ips >= T.Z02_DISTINCT_IPS && g.attempts / g.users <= 3) {
          const top = q.topFailIps.all(ev.source, t - T.Z02_WINDOW_MIN * MIN, t)
          alerts.push(base('Z02', ev, {
            title: `Credential stuffing: ${g.users} akun berbeda dicoba dari ${g.ips} IP dalam ${T.Z02_WINDOW_MIN} menit`,
            eventCount: g.attempts,
            dedupeKey: 'z02-global',
            rawPayload: payload(ev, { entity: { ips: top.map((x) => x.ip) }, distinctUsers: g.users, distinctIps: g.ips, attempts: g.attempts, topIps: top })
          }))
        }
      }
      if (on('Z03')) {
        if (ev.username) {
          const u = q.userFails.get(ev.source, ev.username, t - T.Z03_WINDOW_MIN * MIN, t)
          if (u && u.n >= T.Z03_USER_FAILS) {
            alerts.push(base('Z03', ev, {
              title: `Brute force ke akun ${ev.username}: ${u.n} gagal login dari ${u.ips} IP dalam ${T.Z03_WINDOW_MIN} menit`,
              eventCount: u.n,
              dedupeKey: `z03-user-${ev.username}`,
              rawPayload: payload(ev, { entity: { user: ev.username }, attempts: u.n, ips: u.ip_list, source: ev.source })
            }))
          }
        }
        if (ev.clientIp) {
          const p = q.ipFails.get(ev.source, ev.clientIp, t - T.Z03_WINDOW_MIN * MIN, t)
          if (p && p.n >= T.Z03_IP_FAILS) {
            alerts.push(base('Z03', ev, {
              title: `Brute force dari IP ${ev.clientIp}: ${p.n} gagal login ke ${p.users} akun`,
              eventCount: p.n,
              dedupeKey: `z03-ip-${ev.clientIp}`,
              rawPayload: payload(ev, { entity: { ip: ev.clientIp }, attempts: p.n, users: p.users, source: ev.source })
            }))
          }
        }
      }
    }

    if (ev.eventType === 'CREDENTIAL_CHANGE' && ev.username && on('Z04')) {
      const s = q.lastSuspiciousLogin.get(ev.source, ev.username, t - 60 * MIN, t, T.Z04_WINDOW_MIN * MIN, T.Z04_PRIOR_FAILS)
      if (s) {
        alerts.push(base('Z04', ev, {
          severity: 'critical',
          title: `Akun ${ev.username} kemungkinan diambil alih: kredensial diganti ${Math.round((t - s.ts_ms) / 1000)} detik setelah login mencurigakan`,
          eventCount: 2,
          dedupeKey: `z04-takeover-${ev.username}`,
          rawPayload: payload(ev, { entity: { user: ev.username, ip: ev.clientIp }, stage: 2, suspiciousLoginEventId: s.id, loginIp: s.client_ip })
        }))
      }
    }

    if ((ev.eventType === 'REFUND_REQUEST' || ev.eventType === 'WARRANTY_CLAIM') && on('Z05')) {
      const from = t - T.Z05_WINDOW_DAYS * 1440 * MIN
      if (ev.username) {
        const c = q.userClaims.get(ev.username, from, t)
        if (c && c.n >= T.Z05_USER_CLAIMS) {
          alerts.push(base('Z05', ev, {
            title: `Klaim berulang: akun ${ev.username} mengajukan ${c.n} refund/garansi dalam ${T.Z05_WINDOW_DAYS} hari`,
            eventCount: c.n,
            dedupeKey: `z05-user-${ev.username}`,
            rawPayload: payload(ev, { entity: { user: ev.username }, variant: 'repeat', claims: c.n, orders: c.orders, totalAmount: c.total })
          }))
        }
        const cc = q.recentCredChange.get(ev.username, t - 1440 * MIN, t)
        if (cc) {
          alerts.push(base('Z05', ev, {
            severity: 'critical',
            title: `Klaim ${ev.eventType === 'REFUND_REQUEST' ? 'refund' : 'garansi'} oleh ${ev.username} kurang dari 24 jam setelah kredensial diganti`,
            dedupeKey: `z05-after-cred-${ev.username}`,
            rawPayload: payload(ev, { entity: { user: ev.username, ip: ev.clientIp }, variant: 'after-credential-change', credChangeIp: cc.client_ip })
          }))
        }
      }
      if (ev.deviceId) {
        const d = q.deviceClaimUsers.get(ev.deviceId, from, t)
        if (d && d.users >= T.Z05_DEVICE_USERS) {
          alerts.push(base('Z05', ev, {
            title: `Satu perangkat (${ev.deviceId}) dipakai ${d.users} akun berbeda untuk klaim refund/garansi`,
            eventCount: d.users,
            dedupeKey: `z05-device-${ev.deviceId}`,
            rawPayload: payload(ev, { entity: { device: ev.deviceId, users: String(d.user_list || '').split(',') }, variant: 'shared-device' })
          }))
        }
      }
    }

    if (ev.eventType === 'HTTP_REQUEST') {
      const extra = ev.extra || {}
      if (on('Z06')) {
        if (extra.middlewareSubrequest) {
          alerts.push(base('Z06', ev, {
            title: `Probe bypass middleware Next.js (header x-middleware-subrequest) dari ${ev.clientIp}`,
            dedupeKey: `z06-mw-${ev.clientIp}`,
            rawPayload: payload(ev, { entity: { ip: ev.clientIp }, variant: 'CVE-2025-29927', path: ev.route })
          }))
        }
        const target = `${ev.route || ''}${extra.query ? `?${extra.query}` : ''}`
        if (INJECTION_RE.test(target)) {
          alerts.push(base('Z06', ev, {
            severity: 'critical',
            title: `Pola injeksi (SQLi / traversal / XSS) pada request ke ${ev.route} dari ${ev.clientIp}`,
            dedupeKey: `z06-inj-${ev.clientIp}`,
            rawPayload: payload(ev, { entity: { ip: ev.clientIp }, variant: 'injection', target: target.slice(0, 300) })
          }))
        }
        if (extra.nextAction && ev.statusCode >= 400) {
          const a = q.ipActionProbes.get(ev.clientIp, t - 2 * MIN, t)
          if (a && a.n >= T.Z06_ACTION_PROBES) {
            alerts.push(base('Z06', ev, {
              severity: 'critical',
              title: `Probe Server Action Next.js (${a.n} request Next-Action gagal) dari ${ev.clientIp}, waspadai React2Shell`,
              eventCount: a.n,
              dedupeKey: `z06-action-${ev.clientIp}`,
              rawPayload: payload(ev, { entity: { ip: ev.clientIp }, variant: 'CVE-2025-55182-probe', probes: a.n })
            }))
          }
        }
        if (ev.statusCode === 404 && String(ev.route || '').startsWith('/api/')) {
          const s = q.ip404.get(ev.clientIp, t - 2 * MIN, t)
          if (s && s.n >= T.Z06_404_COUNT) {
            alerts.push(base('Z06', ev, {
              severity: 'medium',
              mitreTactic: 'Reconnaissance',
              mitreTechniqueId: 'T1595.003',
              title: `Pemindaian endpoint API: ${s.n} respons 404 ke /api/* dari ${ev.clientIp} dalam 2 menit`,
              eventCount: s.n,
              dedupeKey: `z06-scan-${ev.clientIp}`,
              rawPayload: payload(ev, { entity: { ip: ev.clientIp }, variant: 'api-scan', notFound: s.n })
            }))
          }
        }
      }
      // Z07 dievaluasi berdasarkan waktu event (bukan waktu server), maksimal sekali per 5 detik waktu event.
      // Evaluasi tambahan di akhir setiap batch dilakukan lewat evaluateBatchEnd().
      if (on('Z07') && ev.tsMs - lastZ07EvalMs >= 5000) {
        lastZ07EvalMs = ev.tsMs
        const z7 = evaluateTrafficSpike(ev)
        if (z7) alerts.push(z7)
      }
    }

    if (ev.eventType === 'ORDER_VIEW' && ev.statusCode === 403 && on('Z08')) {
      const d = q.deniedOrders.get(ev.username || '', ev.clientIp || '', t - 2 * MIN, t)
      if (d && d.n >= T.Z08_DENIED_ORDERS) {
        alerts.push(base('Z08', ev, {
          title: `Enumerasi pesanan milik orang lain: ${d.n} ID pesanan ditolak (403) untuk ${ev.username || ev.clientIp}`,
          eventCount: d.n,
          dedupeKey: `z08-${ev.username || ev.clientIp}`,
          rawPayload: payload(ev, { entity: { user: ev.username, ip: ev.clientIp }, deniedOrders: d.n })
        }))
      }
    }

    return alerts
  }

  function evaluateTrafficSpike(ev) {
    const t = ev.tsMs
    const current = q.reqCount.get(t - MIN, t).n
    const baselineTotal = q.reqCount.get(t - 31 * MIN, t - MIN).n
    const baselinePerMin = baselineTotal / 30
    const threshold = Math.max(T.Z07_MULTIPLIER * baselinePerMin, T.Z07_MIN_REQ_PER_MIN)
    if (current < threshold) return null

    const top = q.reqTopIps.all(t - MIN, t)
    const topShare = top.reduce((s, x) => s + x.n, 0) / current
    const distinctIps = q.reqDistinctIps.get(t - MIN, t).n
    const login = q.reqLogin.get(t - MIN, t).n
    const auth = q.authInWindow.get(t - MIN, t)
    const fails = auth.fails || 0
    const loginShare = login / current

    let classification
    let severity
    let title
    if (topShare >= 0.6 && (fails >= 10 || loginShare >= 0.3)) {
      classification = 'concentrated-login-attack'
      severity = 'critical'
      title = `Lonjakan traffic ${current} req/menit dari sedikit sumber disertai ${fails} login gagal: indikasi bot / serangan login`
    } else if (topShare >= 0.6) {
      classification = 'concentrated'
      severity = 'high'
      title = `Lonjakan traffic ${current} req/menit, ${Math.round(topShare * 100)}% dari 5 IP: indikasi bot / DDoS lapisan aplikasi`
    } else {
      classification = 'distributed-legit-like'
      severity = 'low'
      title = `Lonjakan traffic ${current} req/menit tersebar dari ${distinctIps} IP dengan login normal: pola mirip pengguna sah (flash crowd)`
    }
    const bucket = Math.floor(t / (10 * MIN))
    return base('Z07', ev, {
      severity,
      title,
      sourceIp: top[0] ? top[0].ip : ev.clientIp,
      eventCount: current,
      dedupeKey: `z07-${classification}-${bucket}`,
      rawPayload: payload(ev, {
        entity: { ips: top.map((x) => x.ip) },
        classification,
        requestsLastMinute: current,
        baselinePerMinute: Number(baselinePerMin.toFixed(1)),
        threshold: Math.round(threshold),
        top5IpShare: Number(topShare.toFixed(2)),
        distinctIps,
        loginRequestShare: Number(loginShare.toFixed(2)),
        authFails: fails,
        authSuccess: auth.ok || 0,
        topIps: top
      })
    })
  }

  // Dipanggil sekali setelah satu batch ingest selesai, memakai event HTTP terakhir di batch tersebut.
  // Tanpa ini, lonjakan yang datang dalam satu batch (ratusan request dalam 1 detik) tidak pernah terhitung utuh.
  function evaluateBatchEnd(lastHttpEvent) {
    if (!lastHttpEvent || !isEnabled('Z07')) return []
    lastZ07EvalMs = lastHttpEvent.tsMs
    const z7 = evaluateTrafficSpike(lastHttpEvent)
    return z7 ? [z7] : []
  }

  return { evaluate, evaluateBatchEnd }
}
