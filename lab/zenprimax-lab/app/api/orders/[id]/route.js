import { json, requireUser, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { db } from '@/lib/store'

export const GET = withTelemetry(async (req, ctx, routeCtx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const { id } = await routeCtx.params
  const order = db().orders[String(id)]
  if (!order) {
    logEvent('ORDER_VIEW', ctx, { username: user.email, userId: user.id, orderId: String(id).slice(0, 40), statusCode: 404 })
    return json({ error: 'Pesanan tidak ditemukan.' }, 404)
  }
  // Pemeriksaan kepemilikan (mencegah IDOR). Penolakan tetap dicatat untuk dianalisis SIEM.
  if (order.owner !== user.email) {
    logEvent('ORDER_VIEW', ctx, { username: user.email, userId: user.id, orderId: order.id, statusCode: 403 })
    return json({ error: 'Anda tidak berhak melihat pesanan ini.' }, 403)
  }
  logEvent('ORDER_VIEW', ctx, { username: user.email, userId: user.id, orderId: order.id, statusCode: 200 })
  return json({ order })
})
