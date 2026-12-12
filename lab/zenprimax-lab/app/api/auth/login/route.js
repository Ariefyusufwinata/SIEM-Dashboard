import { SESSION_COOKIE, json, readJson, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { createSession, db, verifyPassword } from '@/lib/store'

// Sengaja tanpa rate limit di aplikasi: lab ini meniru kondisi yang ingin dibuktikan,
// yaitu serangan login hanya terlihat jika log akun dianalisis oleh SIEM.
export const POST = withTelemetry(async (req, ctx) => {
  const body = await readJson(req)
  const email = String(body.email || '').trim().toLowerCase().slice(0, 160)
  const password = String(body.password || '')
  const user = db().users[email]
  const ev = { ...ctx, sessionId: null }

  if (!user) {
    logEvent('AUTH_FAIL', ev, { username: email, statusCode: 401, extra: { reason: 'unknown_account' } })
    return json({ error: 'Email atau kata sandi salah.' }, 401)
  }
  if (user.locked) {
    logEvent('AUTH_FAIL', ev, { username: email, userId: user.id, statusCode: 423, extra: { reason: 'account_locked' } })
    return json({ error: 'Akun dikunci oleh tim keamanan. Hubungi layanan pelanggan.' }, 423)
  }
  if (!verifyPassword(password, user.passwordHash)) {
    logEvent('AUTH_FAIL', ev, { username: email, userId: user.id, statusCode: 401, extra: { reason: 'wrong_password' } })
    return json({ error: 'Email atau kata sandi salah.' }, 401)
  }

  const token = createSession(email, ctx)
  logEvent('AUTH_SUCCESS', { ...ev, sessionId: token.slice(0, 12) }, { username: email, userId: user.id, statusCode: 200 })
  if (new Date(user.subscriptionUntil) > new Date()) {
    logEvent('SUBSCRIPTION_ACTIVE', { ...ev, sessionId: token.slice(0, 12) }, { username: email, userId: user.id, extra: { plan: user.plan, until: user.subscriptionUntil } })
  }
  const res = json({ ok: true, user: { email, name: user.name, plan: user.plan } })
  res.cookies.set(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', path: '/', maxAge: 8 * 3600 })
  return res
})
