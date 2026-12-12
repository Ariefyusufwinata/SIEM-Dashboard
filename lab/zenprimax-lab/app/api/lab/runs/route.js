// Pencatatan waktu skenario oleh skrip simulasi yang berjalan dari luar (dipakai saat lab di Vercel).
import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { recordRun } from '@/lib/sim-runner'
import { SCENARIO_IDS } from '@/lib/sim-meta.mjs'

const STATUSES = new Set(['running', 'done', 'error'])

export async function POST(req) {
  if (!labAuthorized(req)) return labDenied()
  let body = {}
  try {
    body = await req.json()
  } catch {
    body = {}
  }
  const id = String(body.id || '')
  if (!SCENARIO_IDS.includes(id) || !STATUSES.has(body.status)) {
    return NextResponse.json({ ok: false, error: 'id atau status tidak valid.' }, { status: 400 })
  }
  const run = { status: body.status, startMs: Number(body.startMs) || Date.now() }
  if (body.endMs) run.endMs = Number(body.endMs)
  if (body.requests) run.requests = Number(body.requests)
  if (body.error) run.error = String(body.error).slice(0, 200)
  await recordRun(id, run, body.message ? String(body.message).slice(0, 200) : '')
  return NextResponse.json({ ok: true })
}
