import { json, readJson, requireUser, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { PLANS, db, markDirty } from '@/lib/store'

export const GET = withTelemetry(async (req, ctx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const orders = Object.values(db().orders).filter((o) => o.owner === user.email)
  return json({ orders })
})

export const POST = withTelemetry(async (req, ctx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const body = await readJson(req)
  const plan = PLANS.find((p) => p.id === body.planId)
  if (!plan) return json({ error: 'Paket tidak ditemukan.' }, 400)
  const store = db()
  store.orderSeq += 1
  const id = `ORD-${store.orderSeq}`
  store.orders[id] = { id, owner: user.email, planId: plan.id, amount: plan.price, createdAt: new Date().toISOString(), status: 'paid' }
  user.plan = plan.id
  markDirty()
  logEvent('TRANSACTION', ctx, { username: user.email, userId: user.id, orderId: id, amount: plan.price, extra: { plan: plan.id } })
  return json({ ok: true, order: store.orders[id] }, 201)
})
