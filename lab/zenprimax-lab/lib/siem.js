// Pengirim telemetri ke SIEM WARDEN.
// 1) Event Activity Log (login, langganan, refund, garansi, dll) -> POST /api/ingest/app
// 2) Traffic HTTP dalam format Vercel Log Drains -> POST /api/ingest/vercel
// Mode server biasa (lokal/Docker): data dikirim per batch setiap 1 detik lewat timer.
// Mode serverless (Vercel): timer tidak bisa diandalkan karena fungsi bisa berhenti setelah respons
// dikirim. Pengiriman dijadwalkan dengan after() dari next/server, yang menjaga fungsi tetap hidup
// sampai pengiriman selesai. Feed dan statistik pengiriman disimpan di Redis agar terlihat dari
// instance mana pun.
import { after } from 'next/server'
import { kv, kvEnabled, kvPipeline, pairsToObject } from './kv'

const SERVERLESS = Boolean(process.env.VERCEL) || process.env.LAB_SERVERLESS === '1'
const SIEM_URL = (process.env.SIEM_URL || 'http://localhost:4200').replace(/\/$/, '')
const SIEM_KEY = process.env.SIEM_INGEST_API_KEY || ''
const FLUSH_MS = 1000
const MAX_QUEUE = 5000
const MAX_RECENT = 150

function remember(item) {
  const s = state()
  if (kvEnabled()) {
    s.pendingRecent.push(item)
    return
  }
  s.recent.unshift({ ...item, delivered: false, error: null })
  if (s.recent.length > MAX_RECENT) s.recent.length = MAX_RECENT
}

function markDelivery(ids, ok, error) {
  const set = new Set(ids)
  for (const r of state().recent) {
    if (set.has(r.id)) {
      r.delivered = ok
      r.error = ok ? null : error
    }
  }
}

function state() {
  if (!globalThis.__zpSiem) {
    // recent: ringkasan event terbaru untuk feed halaman /simulasi (status terkirim atau belum)
    globalThis.__zpSiem = { app: [], traffic: [], recent: [], pendingRecent: [], timer: null, sent: 0, failed: 0, lastError: null, lastOkAt: null }
  }
  return globalThis.__zpSiem
}

let counter = 0
function eventId(prefix) {
  counter = (counter + 1) % 1e6
  return `${prefix}-${Date.now().toString(36)}-${counter.toString(36)}-${Math.random().toString(36).slice(2, 6)}`
}

async function post(path, body) {
  const res = await fetch(`${SIEM_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': SIEM_KEY },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000)
  })
  if (!res.ok) throw new Error(`SIEM ${path} HTTP ${res.status}`)
}

async function flush() {
  const s = state()
  const app = s.app.splice(0, 500)
  const traffic = s.traffic.splice(0, 1000)
  const recentBatch = s.pendingRecent.splice(0)
  if (!app.length && !traffic.length && !recentBatch.length) return
  try {
    if (app.length) await post('/api/ingest/app', { events: app })
    if (traffic.length) await post('/api/ingest/vercel', traffic)
    s.sent += app.length + traffic.length
    if (app.length || traffic.length) s.lastOkAt = new Date().toISOString()
    s.lastError = null
    markDelivery([...app.map((e) => e.id), ...traffic.map((e) => e.id)], true)
    await persistRecent(recentBatch, true, null, app.length + traffic.length)
  } catch (err) {
    s.failed += 1
    s.lastError = String(err.message || err)
    markDelivery([...app.map((e) => e.id), ...traffic.map((e) => e.id)], false, s.lastError)
    await persistRecent(recentBatch, false, s.lastError, 0).catch(() => {})
    // Kembalikan ke antrean agar tidak hilang saat SIEM sementara tidak bisa dihubungi.
    s.app.unshift(...app)
    s.traffic.unshift(...traffic)
    if (s.app.length > MAX_QUEUE) s.app.splice(0, s.app.length - MAX_QUEUE)
    if (s.traffic.length > MAX_QUEUE) s.traffic.splice(0, s.traffic.length - MAX_QUEUE)
  }
}

// Mode Redis: feed dan statistik pengiriman disimpan bersama, bukan di memori instance
async function persistRecent(items, ok, error, sentCount) {
  if (!kvEnabled()) return
  const cmds = []
  if (items.length) {
    cmds.push(['LPUSH', 'zp:recent', ...items.map((it) => JSON.stringify({ ...it, delivered: ok, error: ok ? null : error }))])
    cmds.push(['LTRIM', 'zp:recent', '0', String(MAX_RECENT - 1)])
  }
  if (ok) {
    if (sentCount) cmds.push(['HINCRBY', 'zp:siemstat', 'sent', String(sentCount)])
    cmds.push(['HSET', 'zp:siemstat', 'lastOkAt', new Date().toISOString(), 'lastError', ''])
  } else {
    cmds.push(['HINCRBY', 'zp:siemstat', 'failed', '1'])
    cmds.push(['HSET', 'zp:siemstat', 'lastError', String(error || '')])
  }
  await kvPipeline(cmds)
}

function ensureTimer() {
  const s = state()
  if (SERVERLESS) {
    // Satu jadwal pengiriman per request. Pengiriman kosong langsung selesai.
    try {
      after(() => flush().catch(() => {}))
    } catch {
      // di luar konteks request: kirim langsung tanpa menunggu
      flush().catch(() => {})
    }
    return
  }
  if (s.timer) return
  s.timer = setInterval(() => {
    flush().catch(() => {})
  }, FLUSH_MS)
  if (typeof s.timer.unref === 'function') s.timer.unref()
}

// Event bisnis/keamanan (Activity Log)
export function logEvent(eventType, ctx = {}, fields = {}) {
  ensureTimer()
  const id = eventId('zp')
  const timestampUtc = new Date().toISOString()
  remember({ id, timestampUtc, kind: 'app', eventType, username: fields.username || null, ip: ctx.ip, route: ctx.route, statusCode: fields.statusCode ?? null, orderId: fields.orderId || null })
  state().app.push({
    id,
    timestampUtc,
    eventType,
    clientIp: ctx.ip,
    userAgent: ctx.userAgent,
    deviceId: ctx.deviceId,
    sessionId: ctx.sessionId,
    route: ctx.route,
    ...fields
  })
}

// Satu baris log traffic dengan struktur Vercel Log Drains (source + objek proxy)
export function logTraffic({ ip, method, path, statusCode, userAgent, referer, source = 'lambda', wafAction, extra }) {
  ensureTimer()
  const now = Date.now()
  const id = eventId('req')
  const ex = extra || {}
  // Hanya traffic yang menarik (error, diblokir, atau ber-header probe) yang tampil di feed
  if (statusCode >= 400 || wafAction || ex.middlewareSubrequest || ex.nextAction) {
    remember({ id, timestampUtc: new Date(now).toISOString(), kind: 'traffic', eventType: wafAction ? 'FIREWALL_BLOCK' : 'HTTP_REQUEST', ip, route: `${method} ${path}`.slice(0, 120), statusCode, flags: Object.keys(ex).filter((k) => ex[k]) })
  }
  state().traffic.push({
    id,
    source,
    projectId: 'prj_zenprimax_lab',
    deploymentId: process.env.VERCEL_DEPLOYMENT_ID || 'dpl_lab_local',
    host: process.env.VERCEL_URL || 'zenprimax-lab',
    timestamp: now,
    proxy: {
      timestamp: now,
      method,
      host: process.env.VERCEL_URL || 'zenprimax-lab',
      path,
      userAgent: [userAgent || ''],
      referer: referer || '',
      statusCode,
      clientIp: ip,
      region: 'sin1',
      ...(wafAction ? { wafAction } : {})
    },
    // Ekstensi lab: sinyal header yang di produksi didapat dari WAF / log aplikasi
    zpExtra: extra || {}
  })
}

export async function siemStatus() {
  const s = state()
  if (kvEnabled()) {
    const st = pairsToObject(await kv(['HGETALL', 'zp:siemstat']))
    return { siemUrl: SIEM_URL, keyConfigured: Boolean(SIEM_KEY), queued: s.app.length + s.traffic.length, sent: Number(st.sent || 0), failedFlushes: Number(st.failed || 0), lastError: st.lastError || null, lastOkAt: st.lastOkAt || null, mode: 'serverless' }
  }
  return { siemUrl: SIEM_URL, keyConfigured: Boolean(SIEM_KEY), queued: s.app.length + s.traffic.length, sent: s.sent, failedFlushes: s.failed, lastError: s.lastError, lastOkAt: s.lastOkAt }
}

export async function recentEvents(limit = 80) {
  if (kvEnabled()) {
    const rows = await kv(['LRANGE', 'zp:recent', '0', String(limit - 1)])
    return (rows || []).map((r) => {
      try { return JSON.parse(r) } catch { return null }
    }).filter(Boolean)
  }
  return state().recent.slice(0, limit)
}

export async function clearRecent() {
  if (kvEnabled()) {
    await kv(['DEL', 'zp:recent', 'zp:siemstat'])
    return
  }
  state().recent.length = 0
}

export async function flushNow() {
  await flush()
}
