// Status lab untuk pengujian (butuh kode akses lab).
import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { siemStatus } from '@/lib/siem'
import { db, withDb } from '@/lib/store'

export async function GET(req) {
  if (!labAuthorized(req)) return labDenied()
  const siem = await siemStatus()
  return withDb(() => {
  const s = db()
  return NextResponse.json({
    siem,
    users: Object.keys(s.users).length,
    orders: Object.keys(s.orders).length,
    claims: s.claims.length,
    blockedIps: s.blockedIps,
    lockedAccounts: Object.values(s.users).filter((u) => u.locked).map((u) => u.email),
    refundsHeld: Object.values(s.users).filter((u) => u.refundsHeld).map((u) => u.email),
    recentActions: s.actions.slice(-20)
  })
  })
}
