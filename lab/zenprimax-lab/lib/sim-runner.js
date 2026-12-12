// Menjalankan skenario simulasi di server (satu per satu) untuk halaman /simulasi.
import { createSimulator } from './sim-core.mjs'
import { SCENARIO_IDS } from './sim-meta.mjs'
import { kv, kvEnabled, kvPipeline, pairsToObject } from './kv'

// Di Vercel, skenario tidak bisa dijalankan di dalam server (fungsi serverless berhenti setelah
// respons dikirim, dan simulasi butuh beberapa menit). Skenario dijalankan dari luar dengan
// scripts/simulate.mjs, lalu skrip itu mencatat waktu mulai dan selesai tiap skenario ke Redis
// lewat /api/lab/runs supaya halaman /simulasi tetap bisa menampilkan hasilnya.
export const EXTERNAL_RUNNER = Boolean(process.env.VERCEL) || process.env.LAB_SERVERLESS === '1'

const SELF_URL = process.env.LAB_SELF_URL || `http://127.0.0.1:${process.env.PORT || 3000}`

export function runnerState() {
  if (!globalThis.__zpSimRun) {
    const st = { running: false, current: null, queue: [], log: [], runs: {}, startedAt: null }
    st.sim = createSimulator({
      labUrl: SELF_URL,
      onLog: (m) => {
        st.log.unshift({ t: new Date().toISOString(), m })
        if (st.log.length > 120) st.log.length = 120
      }
    })
    globalThis.__zpSimRun = st
  }
  return globalThis.__zpSimRun
}

async function drain() {
  const st = runnerState()
  if (st.running) return
  st.running = true
  try {
    while (st.queue.length) {
      const id = st.queue.shift()
      st.current = id
      st.runs[id] = { status: 'running', startMs: Date.now() }
      try {
        const r = await st.sim.runScenario(id)
        st.runs[id] = { status: 'done', startMs: r.startMs, endMs: r.endMs, requests: r.requests }
      } catch (err) {
        st.runs[id] = { ...st.runs[id], status: 'error', endMs: Date.now(), error: String(err.message || err) }
        st.log.unshift({ t: new Date().toISOString(), m: `${id} gagal: ${err.message || err}` })
      }
    }
  } finally {
    st.running = false
    st.current = null
  }
}

export function enqueue(ids) {
  if (EXTERNAL_RUNNER) return []
  const st = runnerState()
  const valid = ids.filter((id) => SCENARIO_IDS.includes(id) && !st.queue.includes(id) && st.current !== id)
  for (const id of valid) st.runs[id] = { status: 'queued' }
  st.queue.push(...valid)
  drain().catch(() => {})
  return valid
}

export async function currentRuns() {
  if (!kvEnabled()) return runnerState().runs
  const raw = pairsToObject(await kv(['HGETALL', 'zp:runs']))
  const runs = {}
  for (const [id, v] of Object.entries(raw)) {
    try { runs[id] = JSON.parse(v) } catch { /* abaikan */ }
  }
  return runs
}

export async function publicState() {
  if (kvEnabled()) {
    const runs = await currentRuns()
    const log = ((await kv(['LRANGE', 'zp:runlog', '0', '59'])) || []).map((r) => {
      try { return JSON.parse(r) } catch { return null }
    }).filter(Boolean)
    const current = Object.entries(runs).find(([, r]) => r.status === 'running')
    return { running: Boolean(current), current: current ? current[0] : null, queue: [], runs, log, external: EXTERNAL_RUNNER }
  }
  const st = runnerState()
  return { running: st.running, current: st.current, queue: [...st.queue], runs: st.runs, log: st.log.slice(0, 60), selfUrl: SELF_URL, external: EXTERNAL_RUNNER }
}

// Dicatat oleh skrip simulasi dari luar (mode Vercel)
export async function recordRun(id, run, message) {
  const cmds = [['HSET', 'zp:runs', id, JSON.stringify(run)]]
  if (message) {
    cmds.push(['LPUSH', 'zp:runlog', JSON.stringify({ t: new Date().toISOString(), m: message })])
    cmds.push(['LTRIM', 'zp:runlog', '0', '119'])
  }
  if (kvEnabled()) await kvPipeline(cmds)
  else {
    const st = runnerState()
    st.runs[id] = run
    if (message) st.log.unshift({ t: new Date().toISOString(), m: message })
  }
}

export async function runnerBusy() {
  if (kvEnabled()) return false
  return runnerState().running
}

export async function resetRuns() {
  if (kvEnabled()) {
    await kv(['DEL', 'zp:runs', 'zp:runlog'])
    return true
  }
  const st = runnerState()
  if (st.running) return false
  st.runs = {}
  st.log = []
  return true
}
