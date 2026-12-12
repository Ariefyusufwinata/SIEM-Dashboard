// Mengambil alert dari SIEM WARDEN lalu mencocokkannya dengan skenario yang sudah dijalankan.
import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { expectedHit, isFalsePositive, matchScenario } from '@/lib/sim-core.mjs'
import { currentRuns } from '@/lib/sim-runner'

const SIEM_URL = (process.env.SIEM_URL || 'http://localhost:4200').replace(/\/$/, '')
const SIEM_TOKEN = process.env.SIEM_TOKEN || ''

export async function GET(req) {
  if (!labAuthorized(req)) return labDenied()
  if (!SIEM_TOKEN) {
    return NextResponse.json({ siemReachable: false, error: 'SIEM_TOKEN belum diisi di .env.local (isi dengan CONSOLE_ACCESS_TOKEN SIEM).' })
  }
  let feed
  try {
    const res = await fetch(`${SIEM_URL}/api/telemetry/feed`, { headers: { Authorization: `Bearer ${SIEM_TOKEN}` }, signal: AbortSignal.timeout(5000), cache: 'no-store' })
    if (!res.ok) return NextResponse.json({ siemReachable: false, error: `SIEM menjawab HTTP ${res.status}` })
    feed = await res.json()
  } catch (err) {
    return NextResponse.json({ siemReachable: false, error: String(err.message || err) })
  }

  const runs = await currentRuns()
  const firstStart = Math.min(...Object.values(runs).map((r) => r.startMs || Infinity))
  const sinceIso = Number.isFinite(firstStart) ? new Date(firstStart - 5000).toISOString() : null
  const alerts = sinceIso ? feed.alerts.filter((a) => a.lastSeenUtc >= sinceIso) : []

  const perScenario = {}
  for (const [id, run] of Object.entries(runs)) {
    if (!run.startMs || id === 'N1') continue
    const since = new Date(run.startMs - 1000).toISOString()
    const hits = expectedHit(id, alerts.filter((a) => a.lastSeenUtc >= since))
    perScenario[id] = {
      detected: hits.length > 0,
      alerts: hits.slice(0, 6).map((a) => ({ id: a.id, ruleId: a.ruleId, severity: a.severity, title: a.title, firstSeenUtc: a.firstSeenUtc }))
    }
  }
  const falsePositives = alerts.filter(isFalsePositive)
  if (runs.N1 && runs.N1.startMs) {
    perScenario.N1 = { detected: false, falsePositives: falsePositives.length }
  }

  return NextResponse.json({
    siemReachable: true,
    siemUpdatedAt: feed.updatedAt,
    falsePositives: falsePositives.map((a) => ({ id: a.id, ruleId: a.ruleId, title: a.title })),
    perScenario,
    latestAlerts: alerts.slice(0, 12).map((a) => ({ id: a.id, ruleId: a.ruleId, severity: a.severity, title: a.title, lastSeenUtc: a.lastSeenUtc, scenario: matchScenario(a) }))
  })
}
