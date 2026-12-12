import { SESSION_COOKIE, json, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { db, markDirty } from '@/lib/store'

export const POST = withTelemetry(async (req, ctx) => {
  if (ctx.session) {
    delete db().sessions[ctx.session.token]
    markDirty()
    logEvent('LOGOUT', ctx, { username: ctx.session.email, userId: ctx.session.user.id })
  }
  const res = json({ ok: true })
  res.cookies.set(SESSION_COOKIE, '', { path: '/', maxAge: 0 })
  return res
})
