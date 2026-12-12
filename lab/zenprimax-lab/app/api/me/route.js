import { json, requireUser, withTelemetry } from '@/lib/http'
import { PLANS } from '@/lib/store'

export const GET = withTelemetry(async (req, ctx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const plan = PLANS.find((p) => p.id === user.plan)
  return json({ email: user.email, name: user.name, plan, subscriptionUntil: user.subscriptionUntil, refundsHeld: user.refundsHeld })
})
