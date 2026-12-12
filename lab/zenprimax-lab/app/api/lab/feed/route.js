import { NextResponse } from 'next/server'
import { labAuthorized, labDenied } from '@/lib/labauth'
import { recentEvents, siemStatus } from '@/lib/siem'
import { db, withDb } from '@/lib/store'

export async function GET(req) {
  if (!labAuthorized(req)) return labDenied()
  const [siem, events] = await Promise.all([siemStatus(), recentEvents(80)])
  return withDb(() => {
  const s = db()
  return NextResponse.json({
    siem,
    events,
    mitigation: {
      blockedIps: Object.keys(s.blockedIps),
      lockedAccounts: Object.values(s.users).filter((u) => u.locked).map((u) => u.email),
      refundsHeld: Object.values(s.users).filter((u) => u.refundsHeld).map((u) => u.email),
      recentActions: s.actions.slice(-8).reverse().map((a) => ({ action: a.action, target: a.target, by: a.requestedBy, at: a.appliedAt, applied: a.applied }))
    }
  })
  })
}
