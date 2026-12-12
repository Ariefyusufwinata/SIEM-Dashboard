// Proxy (pengganti middleware di Next.js 16), berjalan sebelum setiap request.
// 1) Aplikasi ini tidak memakai Server Actions, jadi request ber-header Next-Action pasti probe
//    (misalnya pemindaian React2Shell CVE-2025-55182) dan langsung ditolak.
// 2) Header internal x-middleware-subrequest dari luar ditolak (pola probe CVE-2025-29927).
// 3) Request halaman dicatat sebagai traffic. Request /api/* dicatat oleh withTelemetry.
import { NextResponse } from 'next/server'
import { logTraffic } from './lib/siem'
import { simIpFrom } from './lib/labauth'

function clientIp(req) {
  const simIp = simIpFrom(req)
  if (simIp) return simIp
  const xff = req.headers.get('x-forwarded-for')
  return (xff ? xff.split(',')[0].trim() : req.headers.get('x-real-ip')) || '127.0.0.1'
}

export function proxy(req) {
  const url = req.nextUrl
  const path = url.search ? `${url.pathname}${url.search}` : url.pathname
  const ip = clientIp(req)
  const ua = req.headers.get('user-agent') || ''
  const extra = {
    middlewareSubrequest: req.headers.has('x-middleware-subrequest'),
    nextAction: req.headers.has('next-action')
  }

  if (extra.nextAction || extra.middlewareSubrequest) {
    logTraffic({ ip, method: req.method, path, statusCode: 400, userAgent: ua, extra })
    return NextResponse.json({ error: 'Request ditolak.' }, { status: 400 })
  }

  if (!url.pathname.startsWith('/api/')) {
    logTraffic({ ip, method: req.method, path, statusCode: 200, userAgent: ua, referer: req.headers.get('referer') || '', extra })
  }
  return NextResponse.next()
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)']
}
