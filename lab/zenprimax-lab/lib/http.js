// Pembungkus route handler: menentukan konteks permintaan (IP, perangkat, sesi),
// menerapkan blokir IP dari SIEM, dan mencatat setiap request sebagai log traffic.
import { randomBytes } from 'crypto'
import { NextResponse } from 'next/server'
import { logTraffic } from './siem'
import { simIpFrom } from './labauth'
import { db, getSession, withDb } from './store'

const TRUST_PROXY = String(process.env.TRUST_PROXY || 'true').toLowerCase() !== 'false'
export const SESSION_COOKIE = 'zp_session'
export const DEVICE_COOKIE = 'zp_device'

function readCookie(req, name) {
  const raw = req.headers.get('cookie') || ''
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === name) return decodeURIComponent(v.join('='))
  }
  return ''
}

export function contextOf(req) {
  const url = new URL(req.url)
  let ip = 'unknown'
  if (TRUST_PROXY) {
    const xff = req.headers.get('x-forwarded-for')
    if (xff) ip = xff.split(',')[0].trim()
    else if (req.headers.get('x-real-ip')) ip = req.headers.get('x-real-ip').trim()
  }
  const simIp = simIpFrom(req)
  if (simIp) ip = simIp
  if (ip === 'unknown' || ip === '') ip = '127.0.0.1'
  let deviceId = req.headers.get('x-device-id') || readCookie(req, DEVICE_COOKIE)
  const newDevice = !deviceId
  if (newDevice) deviceId = `dev-${randomBytes(6).toString('hex')}`
  const token = readCookie(req, SESSION_COOKIE)
  return {
    ip: ip.slice(0, 64),
    userAgent: (req.headers.get('user-agent') || '').slice(0, 300),
    referer: req.headers.get('referer') || '',
    deviceId: deviceId.slice(0, 80),
    newDevice,
    sessionToken: token,
    session: getSession(token),
    route: url.pathname,
    query: url.search ? url.search.slice(1) : '',
    method: req.method
  }
}

export function json(body, status = 200) {
  return NextResponse.json(body, { status })
}

export function withTelemetry(handler) {
  return async function wrapped(req, routeCtx) {
    return withDb(() => handleWithTelemetry(handler, req, routeCtx))
  }
}

async function handleWithTelemetry(handler, req, routeCtx) {
  const ctx = contextOf(req)
  const fullPath = ctx.query ? `${ctx.route}?${ctx.query}` : ctx.route
  const extra = {
    middlewareSubrequest: req.headers.has('x-middleware-subrequest'),
    nextAction: req.headers.has('next-action')
  }

  // Firewall: IP yang diblokir lewat tindakan respons SIEM langsung ditolak.
  const blocked = db().blockedIps[ctx.ip]
  if (blocked) {
    logTraffic({ ip: ctx.ip, method: ctx.method, path: fullPath, statusCode: 403, userAgent: ctx.userAgent, source: 'firewall', wafAction: 'deny', extra })
    return json({ error: 'IP Anda diblokir oleh kebijakan keamanan.' }, 403)
  }

  let res
  try {
    res = await handler(req, ctx, routeCtx)
  } catch (err) {
    console.error('[zenprimax-lab] handler error', err)
    res = json({ error: 'Terjadi kesalahan server.' }, 500)
  }
  if (ctx.newDevice && res && res.cookies) {
    res.cookies.set(DEVICE_COOKIE, ctx.deviceId, { httpOnly: true, sameSite: 'lax', path: '/', maxAge: 365 * 86400 })
  }
  logTraffic({ ip: ctx.ip, method: ctx.method, path: fullPath, statusCode: res.status, userAgent: ctx.userAgent, referer: ctx.referer, extra })
  return res
}

export function requireUser(ctx) {
  if (!ctx.session) return { error: json({ error: 'Silakan login terlebih dahulu.' }, 401) }
  return { user: ctx.session.user }
}

export async function readJson(req) {
  try {
    return await req.json()
  } catch {
    return {}
  }
}
