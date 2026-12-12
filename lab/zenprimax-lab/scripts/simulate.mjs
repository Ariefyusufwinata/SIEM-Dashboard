#!/usr/bin/env node
// Simulasi traffic normal dan serangan terhadap ZenPrimax Lab, lalu mengukur deteksi SIEM WARDEN.
// Pakai: node scripts/simulate.mjs [--respond] [--no-reset]
// Variabel lingkungan: LAB_URL, SIEM_URL, SIEM_TOKEN (CONSOLE_ACCESS_TOKEN SIEM), LAB_ADMIN_TOKEN
//
// Semua IP memakai blok dokumentasi/uji (RFC 5737, RFC 2544, RFC 6598, 10.0.0.0/8) agar tidak menyasar IP nyata.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { join } from 'path'

// Baca .env.local (jika ada) supaya di Windows cukup menjalankan: npm run simulate
const envFile = join(process.cwd(), '.env.local')
if (existsSync(envFile)) {
  for (const line of readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/)
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '')
  }
}

import { SCENARIO_META } from '../lib/sim-meta.mjs'
import { createSimulator, email, entityOf, expectedHit, matchScenario, passwordOf, sleep } from '../lib/sim-core.mjs'

const LAB = (process.env.LAB_URL || 'http://localhost:3000').replace(/\/$/, '')
const SIEM = (process.env.SIEM_URL || 'http://localhost:4200').replace(/\/$/, '')
const SIEM_TOKEN = process.env.SIEM_TOKEN || ''
const LAB_ADMIN = process.env.LAB_ADMIN_TOKEN || ''
const ARGS = new Set(process.argv.slice(2))
const RESPOND = ARGS.has('--respond')
const NO_RESET = ARGS.has('--no-reset')
const ONLY = process.argv.slice(2).filter((a) => /^(N1|S\d)$/.test(a))

const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a)
const sim = createSimulator({ labUrl: LAB, onLog: (m) => log(m), simToken: LAB_ADMIN })

// Catat waktu skenario ke lab, supaya halaman /simulasi bisa menampilkan hasil (wajib saat lab di Vercel)
async function recordRun(run) {
  if (!LAB_ADMIN) return
  try {
    await fetch(`${LAB}/api/lab/runs`, { method: 'POST', headers: { Authorization: `Bearer ${LAB_ADMIN}`, 'Content-Type': 'application/json' }, body: JSON.stringify(run) })
  } catch {
    // pencatatan gagal tidak menghentikan simulasi
  }
}

async function siem(path, opts = {}) {
  const res = await fetch(`${SIEM}${path}`, {
    ...opts,
    headers: { Authorization: `Bearer ${SIEM_TOKEN}`, 'Content-Type': 'application/json', ...(opts.headers || {}) }
  })
  if (!res.ok && res.status !== 202) throw new Error(`SIEM ${path} HTTP ${res.status}`)
  return res.json()
}

const scenarios = SCENARIO_META.filter((s) => ONLY.length === 0 || ONLY.includes(s.id))

// Mitigasi otomatis (hanya dengan opsi --respond)
async function testMitigation(alerts) {
  const results = []
  const pick = (fn) => alerts.find(fn)
  const steps = [
    { label: 'Blokir IP pemindai 192.0.2.200', alert: pick((a) => a.ruleId === 'Z06'), action: 'block_ip', target: '192.0.2.200',
      verify: async () => (await sim.actor('192.0.2.200', 'dev-scanner').get('/api/plans')) === 403, expectText: 'request berikutnya ditolak 403' },
    { label: 'Kunci akun user39 yang diambil alih', alert: pick((a) => a.ruleId === 'Z04'), action: 'lock_account', target: email(39),
      verify: async () => (await sim.actor('198.51.100.50', 'dev-ato-1').login(email(39), 'Dikuasai#2026')) === 423, expectText: 'login penyerang ditolak 423' },
    { label: 'Tahan refund user36', alert: pick((a) => a.ruleId === 'Z05'), action: 'hold_refunds', target: email(36),
      verify: async () => {
        const a = sim.actor('192.0.2.136', 'dev-user36')
        await a.login(email(36), passwordOf(36))
        return (await a.post('/api/refund', { orderId: `ORD-${1000 + 35 * 3 + 1}`, reason: 'coba lagi' })) === 409
      }, expectText: 'pengajuan refund berikutnya ditolak 409' }
  ]
  for (const s of steps) {
    const t0 = Date.now()
    const r = await siem('/api/response-actions', { method: 'POST', body: JSON.stringify({ alertId: s.alert ? s.alert.id : null, action: s.action, target: s.target }) })
    const enforced = r.ok ? await s.verify() : false
    results.push({ step: s.label, delivered: Boolean(r.ok), enforced, ms: Date.now() - t0, note: r.ok ? s.expectText : (r.result && r.result.message) || 'gagal' })
    log(`  ${s.label}: terkirim=${Boolean(r.ok)} efektif=${enforced}`)
  }
  return results
}

// Jalankan skenario
async function main() {
  if (!SIEM_TOKEN) throw new Error('SIEM_TOKEN kosong. Isi dengan CONSOLE_ACCESS_TOKEN dari SIEM.')
  log(`Lab: ${LAB} | SIEM: ${SIEM}`)
  const stats = await siem('/api/events/stats')
  const existing = stats.last24h.reduce((s, x) => s + x.n, 0)
  if (existing > 0) {
    log(`PERINGATAN: SIEM sudah berisi ${existing} event dalam 24 jam. Untuk hasil bersih, pakai database SIEM baru (docker compose down -v).`)
  }
  if (!NO_RESET && LAB_ADMIN) {
    const r = await fetch(`${LAB}/api/lab/reset`, { method: 'POST', headers: { Authorization: `Bearer ${LAB_ADMIN}` } })
    log(`Reset data lab: HTTP ${r.status}`)
  }

  const runStart = new Date().toISOString()
  const timeline = []
  for (const s of scenarios) {
    const startMs = Date.now()
    await recordRun({ id: s.id, status: 'running', startMs, message: `${s.id} mulai` })
    const r = await sim.runScenario(s.id)
    await recordRun({ id: s.id, status: 'done', startMs: r.startMs, endMs: r.endMs, requests: r.requests, message: `${s.id} selesai (${r.requests} request)` })
    timeline.push(r)
  }
  log('Menunggu SIEM memproses sisa antrean (5 detik)...')
  await sleep(5000)

  const feed = await siem('/api/telemetry/feed')
  const alerts = feed.alerts.filter((a) => a.lastSeenUtc >= runStart)
  const rows = []
  for (const s of scenarios) {
    if (s.id === 'N1') continue
    const hits = expectedHit(s.id, alerts)
    const tl = timeline.find((t) => t.id === s.id)
    const firstSeen = hits.length ? Math.min(...hits.map((a) => Date.parse(a.firstSeenUtc))) : null
    rows.push({
      id: s.id,
      name: s.name,
      expectation: s.expectation,
      detected: hits.length > 0,
      alerts: hits.map((a) => `${a.ruleId}/${a.severity}`),
      latencySec: firstSeen ? Math.round(sim.activeMs(tl.startMs, Math.max(firstSeen, tl.startMs)) / 100) / 10 : null
    })
  }
  const attributed = alerts.map((a) => ({ id: a.id, ruleId: a.ruleId, severity: a.severity, title: a.title, scenario: matchScenario(a) }))
  const falsePositives = attributed.filter((a) => a.scenario === 'NORMAL' || (a.scenario === 'S9' && a.ruleId !== 'Z07'))
  const unattributed = attributed.filter((a) => a.scenario === 'LAINNYA')
  const attackScenarios = rows.filter((r) => r.id !== 'S9')
  const tp = attackScenarios.filter((r) => r.detected).length
  const fn = attackScenarios.length - tp
  const s9 = rows.find((r) => r.id === 'S9')
  const flashCrowdCorrect = Boolean(s9 && s9.detected) && !alerts.some((a) => a.ruleId === 'Z07' && matchScenario(a) === 'S9' && String(entityOf(a).payload.classification).startsWith('concentrated'))
  const truePositiveAlerts = attributed.filter((a) => !['NORMAL', 'LAINNYA'].includes(a.scenario) && !(a.scenario === 'S9' && a.ruleId !== 'Z07')).length
  const precision = truePositiveAlerts / Math.max(1, truePositiveAlerts + falsePositives.length)

  let mitigation = []
  if (RESPOND) {
    log('Uji mitigasi melalui tindakan respons SIEM...')
    sim.setLimiter(false)
    mitigation = await testMitigation(alerts)
  }
  const integrity = await siem('/api/integrity')

  const summary = {
    runStart,
    runEnd: new Date().toISOString(),
    lab: LAB,
    siem: SIEM,
    detectionRate: `${tp}/${attackScenarios.length}`,
    missed: fn,
    flashCrowdClassifiedAsLegit: flashCrowdCorrect,
    alertsInRun: alerts.length,
    falsePositiveAlerts: falsePositives.length,
    alertPrecision: Number(precision.toFixed(3)),
    integrity: { events: integrity.events, audit: integrity.audit },
    scenarios: rows,
    falsePositives,
    unattributed,
    mitigation,
    alerts: attributed
  }

  const dir = join(process.cwd(), 'results')
  mkdirSync(dir, { recursive: true })
  const stamp = runStart.replace(/[:.]/g, '-').slice(0, 19)
  writeFileSync(join(dir, `hasil-simulasi-${stamp}.json`), JSON.stringify(summary, null, 2))
  const md = [
    `# Hasil simulasi deteksi SIEM WARDEN`,
    ``,
    `Waktu uji: ${runStart} sampai ${summary.runEnd} (UTC)`,
    ``,
    `| Metrik | Nilai |`,
    `|---|---|`,
    `| Skenario serangan terdeteksi | ${tp} dari ${attackScenarios.length} |`,
    `| Lonjakan pengguna sah diklasifikasikan benar (bukan serangan) | ${s9 ? (flashCrowdCorrect ? 'Ya' : 'Tidak') : 'Tidak diuji'} |`,
    `| Total alert selama uji | ${alerts.length} |`,
    `| Alarm palsu (alert terhadap pelanggan normal) | ${falsePositives.length} |`,
    `| Presisi alert | ${(precision * 100).toFixed(1)}% |`,
    `| Integritas rantai hash event | ${integrity.events.intact ? 'Utuh' : 'RUSAK'} (${integrity.events.checked ?? '-'} event) |`,
    ``,
    `## Per skenario`,
    ``,
    `| ID | Skenario | Harapan | Terdeteksi | Alert | Waktu sampai terdeteksi (detik, tanpa jeda pembatas laju) |`,
    `|---|---|---|---|---|---|`,
    ...rows.map((r) => `| ${r.id} | ${r.name} | ${r.expectation} | ${r.detected ? 'Ya' : 'Tidak'} | ${r.alerts.join(', ') || '-'} | ${r.latencySec ?? '-'} |`),
    ``,
    `## Alarm palsu`,
    ``,
    falsePositives.length ? falsePositives.map((a) => `- ${a.ruleId} (${a.severity}): ${a.title}`).join('\n') : 'Tidak ada.',
    ``,
    `## Alert yang tidak terpetakan ke skenario`,
    ``,
    unattributed.length ? unattributed.map((a) => `- ${a.ruleId} (${a.severity}): ${a.title}`).join('\n') : 'Tidak ada.',
    ...(mitigation.length
      ? ['', '## Uji mitigasi (tindakan respons dari SIEM)', '', '| Langkah | Terkirim ke aplikasi | Efektif | Waktu (ms) | Keterangan |', '|---|---|---|---|---|',
        ...mitigation.map((m) => `| ${m.step} | ${m.delivered ? 'Ya' : 'Tidak'} | ${m.enforced ? 'Ya' : 'Tidak'} | ${m.ms} | ${m.note} |`)]
      : [])
  ].join('\n')
  writeFileSync(join(dir, `hasil-simulasi-${stamp}.md`), md)
  console.log(`\n${md}\n`)
  log(`Hasil disimpan di results/hasil-simulasi-${stamp}.md dan .json`)
}

main().catch((err) => {
  console.error('Simulasi gagal:', err.message)
  process.exit(1)
})
