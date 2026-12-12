import { json, withTelemetry } from '@/lib/http'
import { PLANS } from '@/lib/store'

export const GET = withTelemetry(async () => json({ plans: PLANS }))
