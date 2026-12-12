// Semua endpoint /api/* yang tidak ada dijawab 404 dan tetap dicatat (bahan deteksi pemindaian API).
import { json, withTelemetry } from '@/lib/http'

const notFound = withTelemetry(async () => json({ error: 'Endpoint tidak ditemukan.' }, 404))
export const GET = notFound
export const POST = notFound
export const PUT = notFound
export const PATCH = notFound
export const DELETE = notFound
