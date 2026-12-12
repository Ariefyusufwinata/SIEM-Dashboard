// Penyimpanan data lab di memori, disimpan berkala ke data/state.json.
// Disimpan di globalThis supaya semua route handler Next.js memakai objek yang sama.
import { randomBytes, scryptSync, timingSafeEqual } from 'crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { AsyncLocalStorage } from 'node:async_hooks'
import { kvEnabled, kvPipeline, pairsToObject } from './kv'

const DATA_FILE = process.env.LAB_DATA_FILE || join(/* turbopackIgnore: true */ process.cwd(), 'data', 'state.json')
const SCRYPT_N = 4096 // ringan untuk lab agar simulasi cepat; produksi sebaiknya lebih tinggi
export const LAB_PASSWORD_PREFIX = 'Lab#'

export const PLANS = [
  { id: 'premium-1m', name: 'Premium 1 Bulan', price: 49000, warrantyDays: 30 },
  { id: 'premium-3m', name: 'Premium 3 Bulan', price: 129000, warrantyDays: 90 },
  { id: 'family-1m', name: 'Family 1 Bulan', price: 89000, warrantyDays: 30 }
]

export function hashPassword(plain) {
  const salt = randomBytes(16).toString('hex')
  const hash = scryptSync(String(plain), salt, 32, { N: SCRYPT_N }).toString('hex')
  return `scrypt$${salt}$${hash}`
}

export function verifyPassword(plain, stored) {
  const [, salt, hash] = String(stored).split('$')
  if (!salt || !hash) return false
  const test = scryptSync(String(plain), salt, 32, { N: SCRYPT_N })
  const real = Buffer.from(hash, 'hex')
  return test.length === real.length && timingSafeEqual(test, real)
}

// Kata sandi lab bisa ditebak oleh skrip simulasi: Lab#<nomor 2 digit>.
export function labPasswordFor(index) {
  return `${LAB_PASSWORD_PREFIX}${String(index).padStart(2, '0')}-zen`
}

function seed() {
  const users = {}
  const orders = {}
  let orderSeq = 1000
  const now = Date.now()
  for (let i = 1; i <= 40; i += 1) {
    const email = `user${String(i).padStart(2, '0')}@zenprimax.test`
    const plan = PLANS[i % PLANS.length]
    users[email] = {
      id: `U${String(i).padStart(3, '0')}`,
      email,
      name: `Pelanggan ${i}`,
      passwordHash: hashPassword(labPasswordFor(i)),
      plan: plan.id,
      subscriptionUntil: new Date(now + (10 + i) * 86400_000).toISOString(),
      locked: false,
      refundsHeld: false
    }
    for (let k = 0; k < 3; k += 1) {
      orderSeq += 1
      const p = PLANS[(i + k) % PLANS.length]
      const id = `ORD-${orderSeq}`
      orders[id] = {
        id,
        owner: email,
        planId: p.id,
        amount: p.price,
        createdAt: new Date(now - (k * 20 + 2) * 86400_000).toISOString(),
        status: 'paid'
      }
    }
  }
  return { users, orders, orderSeq, claims: [], sessions: {}, blockedIps: {}, actions: [] }
}

function load() {
  try {
    if (existsSync(DATA_FILE)) {
      const data = JSON.parse(readFileSync(DATA_FILE, 'utf8'))
      if (data && data.users) {
        data.sessions = data.sessions || {}
        return data
      }
    }
  } catch {
    // file rusak: mulai ulang dari seed
  }
  return seed()
}

// ---------------------------------------------------------------------------
// Dua mode penyimpanan:
// 1) Lokal / Docker: data di memori, disimpan berkala ke data/state.json.
// 2) Vercel (serverless): data di Upstash Redis. Setiap request memuat data ke
//    salinan miliknya sendiri (AsyncLocalStorage), lalu menyimpan hanya bagian
//    yang berubah. Dengan begitu request yang berjalan bersamaan di instance
//    berbeda tidak saling menimpa seluruh data.
// ---------------------------------------------------------------------------
const reqStore = new AsyncLocalStorage()
const K = { users: 'zp:users', orders: 'zp:orders', sessions: 'zp:sessions', blockedIps: 'zp:blocked', claims: 'zp:claims', actions: 'zp:actions', orderSeq: 'zp:orderSeq', seeded: 'zp:seeded' }
const MAPS = ['users', 'orders', 'sessions', 'blockedIps']
const LISTS = ['claims', 'actions']

export function usingRedis() {
  return kvEnabled()
}

export function db() {
  const scoped = reqStore.getStore()
  if (scoped) return scoped.data
  if (usingRedis()) {
    throw new Error('db() dipanggil di luar withDb() saat memakai Redis')
  }
  if (!globalThis.__zpStore) {
    globalThis.__zpStore = load()
    const timer = setInterval(save, 3000)
    if (typeof timer.unref === 'function') timer.unref()
  }
  return globalThis.__zpStore
}

function parseJsonMap(flat) {
  const raw = pairsToObject(flat)
  const out = {}
  for (const [k, v] of Object.entries(raw)) {
    try {
      out[k] = typeof v === 'string' ? JSON.parse(v) : v
    } catch {
      // abaikan entri rusak
    }
  }
  return out
}

function snapshotOf(data) {
  const snap = {}
  for (const m of MAPS) {
    snap[m] = {}
    for (const [k, v] of Object.entries(data[m])) snap[m][k] = JSON.stringify(v)
  }
  for (const l of LISTS) snap[l] = data[l].length
  snap.orderSeq = data.orderSeq
  return snap
}

function writeAllCommands(data) {
  const cmds = [['DEL', ...Object.values(K)]]
  for (const m of MAPS) {
    const fields = Object.entries(data[m]).flatMap(([k, v]) => [k, JSON.stringify(v)])
    if (fields.length) cmds.push(['HSET', K[m], ...fields])
  }
  for (const l of LISTS) {
    if (data[l].length) cmds.push(['RPUSH', K[l], ...data[l].map((x) => JSON.stringify(x))])
  }
  cmds.push(['SET', K.orderSeq, String(data.orderSeq)])
  cmds.push(['SET', K.seeded, '1'])
  return cmds
}

async function loadFromRedis() {
  const r = await kvPipeline([
    ['HGETALL', K.users], ['HGETALL', K.orders], ['HGETALL', K.sessions], ['HGETALL', K.blockedIps],
    ['LRANGE', K.claims, '0', '-1'], ['LRANGE', K.actions, '0', '-1'], ['GET', K.orderSeq], ['EXISTS', K.seeded]
  ])
  if (!Number(r[7])) {
    const fresh = seed()
    await kvPipeline(writeAllCommands(fresh))
    return fresh
  }
  const list = (arr) => (arr || []).map((x) => {
    try { return JSON.parse(x) } catch { return null }
  }).filter(Boolean)
  return {
    users: parseJsonMap(r[0]),
    orders: parseJsonMap(r[1]),
    sessions: parseJsonMap(r[2]),
    blockedIps: parseJsonMap(r[3]),
    claims: list(r[4]),
    actions: list(r[5]),
    orderSeq: Number(r[6]) || 1000
  }
}

async function saveDiffToRedis(data, snap) {
  const cmds = []
  for (const m of MAPS) {
    const before = snap[m]
    const set = []
    for (const [k, v] of Object.entries(data[m])) {
      const js = JSON.stringify(v)
      if (before[k] !== js) set.push(k, js)
    }
    if (set.length) cmds.push(['HSET', K[m], ...set])
    const gone = Object.keys(before).filter((k) => !(k in data[m]))
    if (gone.length) cmds.push(['HDEL', K[m], ...gone])
  }
  for (const l of LISTS) {
    const added = data[l].slice(snap[l])
    if (added.length) cmds.push(['RPUSH', K[l], ...added.map((x) => JSON.stringify(x))])
  }
  if (data.orderSeq !== snap.orderSeq) cmds.push(['SET', K.orderSeq, String(data.orderSeq)])
  await kvPipeline(cmds)
}

// Menjalankan fn dengan data lab yang sudah dimuat. Di mode Redis, perubahan disimpan setelah fn selesai.
export async function withDb(fn) {
  if (!usingRedis()) return fn()
  if (reqStore.getStore()) return fn()
  const data = await loadFromRedis()
  const scope = { data, snap: snapshotOf(data), reset: false }
  return reqStore.run(scope, async () => {
    const result = await fn()
    if (scope.reset) {
      await kvPipeline(writeAllCommands(scope.data))
    } else {
      await saveDiffToRedis(scope.data, scope.snap)
    }
    return result
  })
}

let dirty = false
export function markDirty() {
  dirty = true
}

function save() {
  if (!dirty || !globalThis.__zpStore) return
  dirty = false
  try {
    mkdirSync(dirname(DATA_FILE), { recursive: true })
    writeFileSync(DATA_FILE, JSON.stringify(globalThis.__zpStore))
  } catch {
    // abaikan: lab tetap jalan di memori
  }
}

export function resetLab() {
  const scoped = reqStore.getStore()
  if (scoped) {
    scoped.data = seed()
    scoped.reset = true
    return scoped.data
  }
  globalThis.__zpStore = seed()
  markDirty()
  return globalThis.__zpStore
}

export function createSession(email, ctx) {
  const token = randomBytes(24).toString('hex')
  db().sessions[token] = { email, ip: ctx.ip, deviceId: ctx.deviceId, createdAt: Date.now() }
  markDirty()
  return token
}

export function getSession(token) {
  if (!token) return null
  const s = db().sessions[token]
  if (!s) return null
  if (Date.now() - s.createdAt > 8 * 3600_000) {
    delete db().sessions[token]
    return null
  }
  const user = db().users[s.email]
  if (!user || user.locked) return null
  return { token, ...s, user }
}

export function destroySessionsFor(email) {
  const sessions = db().sessions
  for (const [token, s] of Object.entries(sessions)) {
    if (s.email === email) delete sessions[token]
  }
  markDirty()
}
