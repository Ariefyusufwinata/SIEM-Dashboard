// Kode akses lab (LAB_ADMIN_TOKEN). Diterima lewat header Authorization: Bearer <token> atau x-lab-token.
// Tanpa token, fitur simulasi dan inspeksi ditutup, agar orang lain tidak bisa memicu serangan
// atau melihat username dan IP pengunjung (kelemahan yang ditemukan pada portal use case lama).
import { timingSafeEqual } from 'crypto'
import { NextResponse } from 'next/server'

export function labAuthorized(req) {
  const token = process.env.LAB_ADMIN_TOKEN || ''
  if (!token) return false
  const auth = req.headers.get('authorization') || ''
  const given = auth.startsWith('Bearer ') ? auth.slice(7) : req.headers.get('x-lab-token') || ''
  const a = Buffer.from(given)
  const b = Buffer.from(token)
  return a.length === b.length && timingSafeEqual(a, b)
}

export function labDenied() {
  const configured = Boolean(process.env.LAB_ADMIN_TOKEN)
  return NextResponse.json(
    { error: configured ? 'Kode akses lab salah.' : 'LAB_ADMIN_TOKEN belum diisi di .env.local.' },
    { status: configured ? 401 : 503 }
  )
}

// IP simulasi untuk skrip uji.
// Vercel menimpa header X-Forwarded-For dengan IP asli pengirim, jadi skrip simulasi dari satu laptop
// akan terlihat sebagai satu IP. Untuk meniru serangan dari banyak IP, skrip mengirim header
// x-lab-sim-ip. Header ini HANYA dipakai jika request juga membawa kode akses lab yang benar,
// jadi pengunjung biasa tidak bisa memalsukan IP-nya.
export function simIpFrom(req) {
  const ip = (req.headers.get('x-lab-sim-ip') || '').trim()
  if (!ip || !/^[0-9a-fA-F.:]{3,45}$/.test(ip)) return ''
  return labAuthorized(req) ? ip : ''
}
