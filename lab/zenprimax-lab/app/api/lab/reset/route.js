// Mengembalikan data lab ke kondisi awal (akun, pesanan, blokir, kunci). Data di SIEM tidak ikut terhapus.
import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { clearRecent, flushNow } from '@/lib/siem'
import { resetRuns, runnerBusy } from '@/lib/sim-runner'
import { resetLab, withDb } from '@/lib/store'

export async function POST(req) {
  if (!labAuthorized(req)) return labDenied()
  if (await runnerBusy()) {
    return NextResponse.json({ ok: false, error: 'Simulasi sedang berjalan. Tunggu sampai selesai.' }, { status: 409 })
  }
  await withDb(() => resetLab())
  await resetRuns()
  await flushNow()
  await clearRecent()
  return NextResponse.json({ ok: true, message: 'Data lab dikembalikan ke kondisi awal.' })
}
