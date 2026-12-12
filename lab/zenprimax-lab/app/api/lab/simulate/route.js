import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { EXTERNAL_RUNNER, enqueue, publicState } from '@/lib/sim-runner'
import { SCENARIO_IDS } from '@/lib/sim-meta.mjs'

export async function GET(req) {
  if (!labAuthorized(req)) return labDenied()
  return NextResponse.json(await publicState())
}

export async function POST(req) {
  if (!labAuthorized(req)) return labDenied()
  let body = {}
  try {
    body = await req.json()
  } catch {
    body = {}
  }
  if (EXTERNAL_RUNNER) {
    return NextResponse.json({ ok: false, error: 'Di Vercel, skenario dijalankan dari laptop dengan perintah: npm run simulate (LAB_URL diisi alamat Vercel lab).', state: await publicState() }, { status: 409 })
  }
  const ids = body.scenario === 'ALL' ? SCENARIO_IDS : [String(body.scenario || '')]
  const queued = enqueue(ids)
  if (queued.length === 0) {
    return NextResponse.json({ ok: false, error: 'Skenario tidak dikenal atau sudah dalam antrean.', state: await publicState() }, { status: 409 })
  }
  return NextResponse.json({ ok: true, queued, state: await publicState() }, { status: 202 })
}
