// Inti simulasi: aktor HTTP, definisi skenario, dan pencocokan alert SIEM dengan skenario.
// Dipakai oleh skrip CLI (scripts/simulate.mjs) dan halaman web /simulasi (lewat /api/lab/simulate).
// Semua IP memakai blok dokumentasi/uji (RFC 5737, RFC 2544, RFC 6598, 10.0.0.0/8), bukan IP nyata.

import { SCENARIO_META } from './sim-meta.mjs'

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
export const pad = (n) => String(n).padStart(2, '0')
export const email = (i) => `user${pad(i)}@zenprimax.test`
export const passwordOf = (i) => `Lab#${pad(i)}-zen`

const NORMAL_USERS = Array.from({ length: 25 }, (_, k) => k + 1)
const normalIp = (i) => `192.0.2.${i}`
const normalDevice = (i) => `dev-normal-${pad(i)}`
const normalEmails = new Set(NORMAL_USERS.map(email))
const isNormalIp = (ip) => (/^192\.0\.2\.(\d+)$/.test(ip) && Number(ip.split('.')[3]) <= 125) || /^10\.(10|20)\./.test(ip)

export function entityOf(alert) {
  try {
    const p = JSON.parse(alert.rawPayload || '{}')
    return { entity: p.entity || {}, payload: p }
  } catch {
    return { entity: {}, payload: {} }
  }
}

// Alert yang membuktikan suatu skenario terdeteksi
export function expectedHit(id, alerts) {
  const by = (fn) => alerts.filter(fn)
  switch (id) {
    case 'S1': return by((a) => a.ruleId === 'Z02')
    case 'S2': return by((a) => a.ruleId === 'Z03' && entityOf(a).entity.user === email(38))
    case 'S3': return by((a) => a.ruleId === 'Z04' && a.severity === 'critical' && entityOf(a).entity.user === email(39))
    case 'S4': return by((a) => a.ruleId === 'Z01' && entityOf(a).entity.user === email(40))
    case 'S5': {
      const repeat = by((a) => a.ruleId === 'Z05' && entityOf(a).entity.user === email(36))
      const device = by((a) => a.ruleId === 'Z05' && entityOf(a).entity.device === 'dev-shared-fraud')
      return repeat.length && device.length ? [...repeat, ...device] : []
    }
    case 'S6': return by((a) => a.ruleId === 'Z06' && entityOf(a).entity.ip === '192.0.2.200')
    case 'S7': return by((a) => a.ruleId === 'Z08' && entityOf(a).entity.user === email(27))
    case 'S8': return by((a) => a.ruleId === 'Z07' && String(entityOf(a).payload.classification).startsWith('concentrated'))
    case 'S9': return by((a) => a.ruleId === 'Z07' && entityOf(a).payload.classification === 'distributed-legit-like')
    default: return []
  }
}

// Menentukan alert berasal dari skenario mana (untuk menghitung alarm palsu)
export function matchScenario(alert) {
  const { entity, payload } = entityOf(alert)
  const ips = [entity.ip, ...(entity.ips || []), alert.sourceIp].filter(Boolean)
  const user = entity.user || ''
  if (alert.ruleId === 'Z02') return 'S1'
  if (alert.ruleId === 'Z07') {
    if (payload.classification === 'distributed-legit-like') return 'S9'
    if (ips.some((ip) => ip.startsWith('198.18.'))) return 'S8'
  }
  if (user === email(38)) return 'S2'
  if (user === email(39)) return 'S3'
  if (user === email(40)) return 'S4'
  if (user === email(36) || entity.device === 'dev-shared-fraud') return 'S5'
  if (user === email(27)) return 'S7'
  if (ips.includes('192.0.2.200')) return 'S6'
  if (ips.some((ip) => ip.startsWith('198.18.'))) return 'S8'
  if (ips.some((ip) => ip.startsWith('203.0.113.'))) return 'S1'
  if (ips.some((ip) => ip.startsWith('198.51.100.5'))) return 'S3'
  if (ips.some((ip) => ip.startsWith('198.51.100.'))) return 'S2'
  if (normalEmails.has(user) || ips.some(isNormalIp)) return 'NORMAL'
  return 'LAINNYA'
}

export function isFalsePositive(alert) {
  const s = matchScenario(alert)
  return s === 'NORMAL' || (s === 'S9' && alert.ruleId !== 'Z07')
}

export function createSimulator({ labUrl, onLog = () => {}, rateLimitPerMin = 120, simToken = '' }) {
  const LAB = String(labUrl).replace(/\/$/, '')
  const recent = []
  const pauses = []
  let limiterOn = true
  let requestCount = 0

  async function governor() {
    if (!limiterOn) return
    for (;;) {
      const now = Date.now()
      while (recent.length && recent[0] < now - 60_000) recent.shift()
      if (recent.length < rateLimitPerMin) return
      const wait = recent[0] + 60_000 - now + 50
      pauses.push([now, now + wait])
      await sleep(wait)
    }
  }

  // Tunggu sampai 1 menit terakhir sepi, supaya skenario lonjakan diukur tanpa campuran traffic lain.
  async function idleWindow() {
    const last = recent.length ? recent[recent.length - 1] : 0
    const wait = Math.max(0, last + 62_000 - Date.now())
    if (wait > 0) onLog(`Menunggu ${Math.round(wait / 1000)} detik agar jendela traffic 1 menit bersih...`)
    const now = Date.now()
    pauses.push([now, now + wait])
    await sleep(wait)
  }

  function activeMs(from, to) {
    let paused = 0
    for (const [a, b] of pauses) {
      const s = Math.max(a, from)
      const e = Math.min(b, to)
      if (e > s) paused += e - s
    }
    return Math.max(0, to - from - paused)
  }

  // Aktor: satu IP + satu perangkat + cookie jar
  function actor(ip, deviceId, ua = 'Mozilla/5.0 (ZenPrimaxLab Sim)') {
    const jar = {}
    async function req(method, path, body, extraHeaders = {}) {
      await governor()
      recent.push(Date.now())
      requestCount += 1
      const headers = { 'x-forwarded-for': ip, 'user-agent': ua, ...extraHeaders }
      // Di Vercel, X-Forwarded-For ditimpa dengan IP asli. Header ini (dengan kode akses lab) meniru banyak IP.
      if (simToken) {
        headers['x-lab-sim-ip'] = ip
        headers['x-lab-token'] = simToken
      }
      if (deviceId) headers['x-device-id'] = deviceId
      const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ')
      if (cookie) headers.cookie = cookie
      if (body !== undefined && !headers['content-type']) headers['content-type'] = 'application/json'
      const res = await fetch(`${LAB}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
      for (const sc of res.headers.getSetCookie ? res.headers.getSetCookie() : []) {
        const [pair] = sc.split(';')
        const [k, ...v] = pair.split('=')
        jar[k.trim()] = v.join('=')
      }
      await res.arrayBuffer().catch(() => {})
      return res.status
    }
    return {
      ip,
      deviceId,
      get: (p, h) => req('GET', p, undefined, h),
      post: (p, b, h) => req('POST', p, b ?? {}, h),
      login: (e, pw) => req('POST', '/api/auth/login', { email: e, password: pw })
    }
  }

  async function pool(tasks, concurrency) {
    let i = 0
    const workers = Array.from({ length: concurrency }, async () => {
      while (i < tasks.length) {
        const t = tasks[i++]
        await t()
      }
    })
    await Promise.all(workers)
  }

  const RUNNERS = {
    async N1() {
      for (const i of NORMAL_USERS) {
        const a = actor(normalIp(i), normalDevice(i))
        if (i % 6 === 0) await a.login(email(i), 'salah-ketik')
        await a.login(email(i), passwordOf(i))
        await a.get('/api/me')
        await a.get('/api/plans')
        await a.get('/api/orders')
        await a.get(`/api/orders/ORD-${1000 + (i - 1) * 3 + 1}`)
        if (i % 8 === 0) await a.post('/api/orders', { planId: 'premium-1m' })
        if (i % 7 === 0) await a.post('/api/refund', { orderId: `ORD-${1000 + (i - 1) * 3 + 2}`, reason: 'Salah beli paket' })
        if (i % 9 === 0) await a.post('/api/warranty', { orderId: `ORD-${1000 + (i - 1) * 3 + 3}`, issue: 'Akun tidak bisa dipakai' })
      }
      for (const i of [3, 11]) {
        const m = actor(`192.0.2.${100 + i}`, `dev-mobile-${pad(i)}`)
        await m.login(email(i), passwordOf(i))
        await m.get('/api/me')
      }
    },
    async S1() {
      const leaked = [...Array.from({ length: 45 }, (_, k) => `leak${k}@mail.test`), ...[26, 28, 29, 33, 34, 35, 37].map(email)]
      let n = 0
      for (const e of leaked) {
        const a = actor(`203.0.113.${(n % 30) + 1}`, `dev-bot-${n % 30}`, 'python-requests/2.32')
        await a.login(e, `Password${n}!`)
        if (n % 3 === 0) await a.login(e, 'Summer2026!')
        n += 1
      }
      await actor('203.0.113.7', 'dev-bot-7', 'python-requests/2.32').login(email(33), passwordOf(33))
    },
    async S2() {
      for (let k = 0; k < 12; k += 1) {
        await actor(`198.51.100.${10 + (k % 4)}`, `dev-bf-${k % 4}`, 'hydra').login(email(38), `tebak${k}`)
      }
    },
    async S3() {
      const atk = actor('198.51.100.50', 'dev-ato-1', 'Mozilla/5.0 (X11; Linux) Gecko')
      for (let k = 0; k < 6; k += 1) await atk.login(email(39), `coba${k}`)
      await atk.login(email(39), passwordOf(39))
      await atk.post('/api/account/password', { currentPassword: passwordOf(39), newPassword: 'Dikuasai#2026' })
      await atk.post('/api/refund', { orderId: `ORD-${1000 + 38 * 3 + 1}`, reason: 'refund ke rekening baru' })
    },
    async S4() {
      for (let k = 1; k <= 5; k += 1) {
        const a = actor(`100.64.0.${k}`, `dev-share-${k}`)
        await a.login(email(40), passwordOf(40))
        await a.get('/api/me')
      }
    },
    async S5() {
      const a = actor('192.0.2.136', 'dev-user36')
      await a.login(email(36), passwordOf(36))
      const base = 1000 + 35 * 3
      await a.post('/api/refund', { orderId: `ORD-${base + 1}`, reason: 'tidak puas' })
      await a.post('/api/warranty', { orderId: `ORD-${base + 2}`, issue: 'akun mati' })
      await a.post('/api/refund', { orderId: `ORD-${base + 3}`, reason: 'tidak puas lagi' })
      for (const i of [30, 31, 32]) {
        const f = actor(`192.0.2.${150 + i}`, 'dev-shared-fraud')
        await f.login(email(i), passwordOf(i))
        await f.post('/api/warranty', { orderId: `ORD-${1000 + (i - 1) * 3 + 1}`, issue: 'akun tidak bisa login' })
      }
    },
    async S6() {
      const a = actor('192.0.2.200', 'dev-scanner', 'Nuclei - Open-source project')
      await a.get('/dashboard', { 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' })
      for (let k = 0; k < 12; k += 1) await a.post('/', {}, { 'next-action': `${k}abcdef0123456789`, 'content-type': 'text/plain;charset=UTF-8' })
      await a.get("/api/orders?id=1'%20OR%201=1--")
      await a.get('/api/files?path=../../../../etc/passwd')
      const words = ['admin', 'debug', 'config', 'backup', 'env', 'graphql', 'internal', 'v1/users', 'v2/users', 'export', 'dump', 'swagger', 'actuator', 'health/full', 'keys', 'secrets', 'logs', 'staff', 'billing', 'payments', 'users/all', 'cron', 'test', 'old', 'private']
      for (const w of words) await a.get(`/api/${w}`)
    },
    async S7() {
      const a = actor('192.0.2.127', 'dev-user27')
      await a.login(email(27), passwordOf(27))
      for (let id = 1001; id <= 1016; id += 1) await a.get(`/api/orders/ORD-${id}`)
    },
    async S8() {
      await idleWindow()
      limiterOn = false
      try {
        const ips = ['198.18.0.11', '198.18.0.12', '198.18.0.13', '198.18.0.14']
        const tasks = []
        for (let k = 0; k < 420; k += 1) {
          const a = actor(ips[k % ips.length], `dev-ddos-${k % 4}`, 'Go-http-client/1.1')
          tasks.push(k % 2 === 0 ? () => a.login(`target${k % 40}@mail.test`, 'x') : () => a.get('/api/plans'))
        }
        await pool(tasks, 20)
      } finally {
        limiterOn = true
      }
    },
    async S9() {
      await idleWindow()
      limiterOn = false
      try {
        const tasks = []
        for (let k = 0; k < 260; k += 1) {
          const a = actor(`10.10.${Math.floor(k / 200)}.${(k % 200) + 1}`, `dev-crowd-${k}`)
          tasks.push(async () => {
            await a.get('/')
            await a.get('/api/plans')
          })
        }
        // Pelanggan yang sudah login dari ponsel tidak ikut, agar tiap pelanggan maksimal 2 IP (wajar)
        for (const i of NORMAL_USERS.filter((x) => x !== 3 && x !== 11)) {
          const a = actor(`10.20.0.${i}`, `dev-crowd-login-${i}`)
          tasks.push(() => a.login(email(i), passwordOf(i)))
        }
        await pool(tasks, 20)
      } finally {
        limiterOn = true
      }
    }
  }

  async function runScenario(id) {
    const meta = SCENARIO_META.find((s) => s.id === id)
    if (!meta || !RUNNERS[id]) throw new Error(`Skenario ${id} tidak dikenal`)
    const before = requestCount
    const startMs = Date.now()
    onLog(`${id} ${meta.name}: mulai`)
    await RUNNERS[id]()
    const endMs = Date.now()
    onLog(`${id} selesai (${requestCount - before} request, ${Math.round((endMs - startMs) / 1000)} detik)`)
    return { id, startMs, endMs, requests: requestCount - before }
  }

  function setLimiter(on) {
    limiterOn = on
  }

  return { runScenario, actor, activeMs, setLimiter }
}
