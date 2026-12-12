// Webhook tindakan respons dari SIEM WARDEN.
// Hanya diterima jika tanda tangan HMAC-SHA256 (header x-warden-signature) cocok dengan RESPONSE_WEBHOOK_SECRET.
import { createHmac, timingSafeEqual } from 'crypto'
import { NextResponse } from 'next/server'
import { logEvent } from '@/lib/siem'
import { db, destroySessionsFor, markDirty, withDb } from '@/lib/store'

const SECRET = process.env.RESPONSE_WEBHOOK_SECRET || ''

function validSignature(raw, sig) {
  if (!SECRET || !sig) return false
  const expected = createHmac('sha256', SECRET).update(raw).digest('hex')
  const a = Buffer.from(String(sig))
  const b = Buffer.from(expected)
  return a.length === b.length && timingSafeEqual(a, b)
}

export async function POST(req) {
  const raw = await req.text()
  if (!validSignature(raw, req.headers.get('x-warden-signature'))) {
    return NextResponse.json({ ok: false, error: 'Tanda tangan tidak valid.' }, { status: 401 })
  }
  let body
  try {
    body = JSON.parse(raw)
  } catch {
    return NextResponse.json({ ok: false, error: 'JSON tidak valid.' }, { status: 400 })
  }
  return withDb(() => applyAction(body))
}

function applyAction(body) {
  const store = db()
  const target = String(body.target || '').toLowerCase()
  let applied = ''
  switch (body.action) {
    case 'block_ip':
      store.blockedIps[target] = { by: body.requestedBy, at: new Date().toISOString(), alertId: body.alertId }
      applied = `IP ${target} diblokir`
      break
    case 'unblock_ip':
      delete store.blockedIps[target]
      applied = `IP ${target} dibuka kembali`
      break
    case 'lock_account':
    case 'unlock_account':
    case 'hold_refunds':
    case 'release_refunds': {
      const user = store.users[target]
      if (!user) return NextResponse.json({ ok: false, error: 'Akun tidak ditemukan.' }, { status: 404 })
      if (body.action === 'lock_account') {
        user.locked = true
        destroySessionsFor(user.email)
        applied = `Akun ${target} dikunci dan semua sesinya diputus`
      } else if (body.action === 'unlock_account') {
        user.locked = false
        applied = `Akun ${target} dibuka kembali`
      } else if (body.action === 'hold_refunds') {
        user.refundsHeld = true
        applied = `Refund dan garansi akun ${target} ditahan`
      } else {
        user.refundsHeld = false
        applied = `Penahanan refund akun ${target} dicabut`
      }
      break
    }
    default:
      return NextResponse.json({ ok: false, error: 'Aksi tidak dikenal.' }, { status: 400 })
  }
  store.actions.push({ ...body, applied, appliedAt: new Date().toISOString() })
  markDirty()
  logEvent('RESPONSE_ACTION', { ip: 'siem-webhook', route: '/api/siem/action' }, { username: body.requestedBy, extra: { action: body.action, target, alertId: body.alertId, applied } })
  return NextResponse.json({ ok: true, applied })
}
