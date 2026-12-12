import { json, readJson, requireUser, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { db, markDirty } from '@/lib/store'

export const POST = withTelemetry(async (req, ctx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const body = await readJson(req)
  const order = db().orders[String(body.orderId || '')]
  if (!order || order.owner !== user.email) return json({ error: 'Pesanan tidak valid.' }, 400)
  if (user.refundsHeld) {
    logEvent('REFUND_REQUEST', ctx, { username: user.email, userId: user.id, orderId: order.id, amount: order.amount, statusCode: 409, extra: { held: true } })
    return json({ error: 'Pengajuan refund untuk akun ini sedang ditahan untuk verifikasi.' }, 409)
  }
  const claim = { id: `CLM-${db().claims.length + 1}`, type: 'refund', orderId: order.id, owner: user.email, deviceId: ctx.deviceId, reason: String(body.reason || '').slice(0, 200), createdAt: new Date().toISOString(), status: 'review' }
  db().claims.push(claim)
  markDirty()
  logEvent('REFUND_REQUEST', ctx, { username: user.email, userId: user.id, orderId: order.id, amount: order.amount, statusCode: 201, extra: { reason: claim.reason } })
  return json({ ok: true, claim }, 201)
})
