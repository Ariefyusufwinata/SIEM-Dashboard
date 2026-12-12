import { json, readJson, withTelemetry } from '@/lib/http'
import { logEvent } from '@/lib/siem'
import { db } from '@/lib/store'

// Selalu menjawab sama agar tidak membocorkan apakah email terdaftar.
export const POST = withTelemetry(async (req, ctx) => {
  const body = await readJson(req)
  const email = String(body.email || '').trim().toLowerCase().slice(0, 160)
  const user = db().users[email]
  logEvent('PASSWORD_RESET_REQUEST', ctx, { username: email, userId: user ? user.id : null, extra: { accountExists: Boolean(user) } })
  return json({ ok: true, message: 'Jika email terdaftar, tautan reset sudah dikirim.' })
})
