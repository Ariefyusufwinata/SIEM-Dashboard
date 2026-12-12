// Klien Upstash Redis lewat REST (tanpa dependensi tambahan).
// Dipakai saat lab berjalan di Vercel: memori dan file tidak bertahan di fungsi serverless,
// jadi data lab disimpan di Redis.
// Variabel lingkungan yang dikenali (diisi otomatis oleh integrasi Upstash di Vercel Marketplace):
//   UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN, atau KV_REST_API_URL + KV_REST_API_TOKEN

const URL_ = (process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '').replace(/\/$/, '')
const TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || ''

export function kvEnabled() {
  return Boolean(URL_ && TOKEN)
}

async function call(path, body) {
  const res = await fetch(`${URL_}${path}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    cache: 'no-store',
    signal: AbortSignal.timeout(8000)
  })
  if (!res.ok) throw new Error(`Redis HTTP ${res.status}`)
  return res.json()
}

// Satu perintah, misalnya kv(['GET', 'kunci'])
export async function kv(command) {
  const r = await call('/', command)
  if (r.error) throw new Error(`Redis: ${r.error}`)
  return r.result
}

// Banyak perintah dalam satu request HTTP
export async function kvPipeline(commands) {
  if (!commands.length) return []
  const out = await call('/pipeline', commands)
  return out.map((r) => {
    if (r.error) throw new Error(`Redis: ${r.error}`)
    return r.result
  })
}

// HGETALL dari Upstash berupa larik datar [field, nilai, field, nilai, ...]
export function pairsToObject(flat) {
  const obj = {}
  if (Array.isArray(flat)) {
    for (let i = 0; i + 1 < flat.length; i += 2) obj[flat[i]] = flat[i + 1]
  } else if (flat && typeof flat === 'object') {
    Object.assign(obj, flat)
  }
  return obj
}
