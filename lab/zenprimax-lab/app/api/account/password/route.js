import { json, readJson, requireUser, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { destroySessionsFor, hashPassword, markDirty, verifyPassword, createSession } from '@/lib/store'
import { SESSION_COOKIE } from '@/lib/http'

export const POST = withTelemetry(async (req, ctx) => {
  const { user, error } = requireUser(ctx)
  if (error) return error
  const body = await readJson(req)
  const current = String(body.currentPassword || '')
  const next = String(body.newPassword || '')
  if (!verifyPassword(current, user.passwordHash)) {
    return json({ error: 'Kata sandi lama salah.' }, 400)
  }
  if (next.length < 8) {
    return json({ error: 'Kata sandi baru minimal 8 karakter.' }, 400)
  }
  user.passwordHash = hashPassword(next)
  markDirty()
  logEvent('CREDENTIAL_CHANGE', ctx, { username: user.email, userId: user.id, extra: { field: 'password' } })
  // Semua sesi lain diputus, sesi saat ini diperbarui.
  destroySessionsFor(user.email)
  const token = createSession(user.email, ctx)
  const res = json({ ok: true })
  res.cookies.set(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', path: '/', maxAge: 8 * 3600 })
  return res
})
