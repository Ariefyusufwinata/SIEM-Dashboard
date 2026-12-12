import { createHmac, randomBytes, timingSafeEqual } from 'crypto';
import { join, normalize } from 'path';
import {
  SESSION_COOKIE_NAME,
  createSessionToken,
  decryptDashboardUsers,
  parseCookieValue,
  verifyPassword,
  verifySessionToken
} from './auth.js';
import {
  buildPublicRuntimeConfig,
  buildSecurityHeaders,
  isAuthorized,
  loadAppEnv,
  resolveServerConfig
} from './config/env.js';
import { startDockerLogCollector } from './docker_collector.js';
import { createTelemetryStore, mapVercelDrainEntry } from './telemetry_store.js';

const SRC_ROOT = import.meta.dir;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

// Urutan ini sama dengan urutan <script> di index.html.
export const APP_SCRIPTS = [
  'js/attack_tree_rules.js',
  'js/core/format.js',
  'js/core/state.js',
  'js/core/shell.js',
  'js/core/api.js',
  'js/pages/alerts.js',
  'js/pages/activity_chart.js',
  'js/pages/overview.js',
  'js/pages/logs.js',
  'js/pages/rules.js',
  'js/pages/incidents.js',
  'js/pages/attack_tree.js',
  'js/pages/report.js',
  'js/events.js',
  'js/main.js'
];

// Urutan ini sama dengan urutan <link> di index.html. login.html memakai empat file pertama ditambah login.css.
export const APP_STYLES = [
  'css/tokens.css',
  'css/base.css',
  'css/components.css',
  'css/layout.css',
  'css/pages/alerts.css',
  'css/pages/activity_chart.css',
  'css/pages/logs.css',
  'css/pages/rules.css',
  'css/pages/incidents.css',
  'css/pages/attack_tree.css',
  'css/pages/report.css',
  'css/print.css'
];
const LOGIN_STYLES = ['css/tokens.css', 'css/base.css', 'css/components.css', 'css/login.css'];

// Hanya file di daftar ini yang boleh diakses dari browser. config/, tests/, dan kode server tidak pernah dibuka.
const ALLOWED_STATIC_PATHS = new Set([
  '/index.html',
  '/login.html',
  '/fonts/fonts.css',
  '/fonts/plus-jakarta-sans-latin-400-normal.woff2',
  '/fonts/plus-jakarta-sans-latin-500-normal.woff2',
  '/fonts/plus-jakarta-sans-latin-600-normal.woff2',
  '/fonts/plus-jakarta-sans-latin-700-normal.woff2',
  '/fonts/plus-jakarta-sans-latin-800-normal.woff2',
  '/fonts/jetbrains-mono-latin-400-normal.woff2',
  '/fonts/jetbrains-mono-latin-500-normal.woff2',
  '/js/login.js',
  ...APP_STYLES.map((f) => '/' + f),
  '/css/login.css',
  ...APP_SCRIPTS.map((f) => '/' + f)
]);

const RESPONSE_ACTIONS = new Set(['block_ip', 'unblock_ip', 'lock_account', 'unlock_account', 'hold_refunds', 'release_refunds']);
const LOGIN_MAX_FAILS = 5;
const LOGIN_WINDOW_MS = 15 * 60_000;

function getMime(filePath) {
  const dot = filePath.lastIndexOf('.');
  const ext = dot >= 0 ? filePath.slice(dot).toLowerCase() : '';
  return MIME_TYPES[ext] || 'application/octet-stream';
}

function isSensitivePath(pathname) {
  return (
    pathname.startsWith('/.') ||
    pathname.startsWith('/config') ||
    pathname.startsWith('/data') ||
    pathname.startsWith('/docs') ||
    pathname.startsWith('/tests') ||
    pathname === '/auth.js' ||
    pathname === '/correlation_engine.js' ||
    pathname === '/zenprimax_rules.js' ||
    pathname === '/db.js' ||
    pathname === '/docker_collector.js' ||
    pathname === '/server.js' ||
    pathname === '/telemetry_store.js' ||
    pathname.includes('..')
  );
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a), 'utf8');
  const y = Buffer.from(String(b), 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

// Ingest WAJIB memakai API key. Jika key belum diisi, ingest ditolak (bukan dibuka untuk umum).
function checkIngestKey(req, env) {
  const ingestKey = String(env.SIEM_INGEST_API_KEY || '').trim();
  if (!ingestKey) {
    return { ok: false, status: 503, error: 'SIEM_INGEST_API_KEY belum dikonfigurasi. Ingest dinonaktifkan.' };
  }
  const apiKeyHeader = req.headers.get('x-api-key') || '';
  const authHeader = req.headers.get('authorization') || '';
  if (safeEqual(apiKeyHeader, ingestKey) || safeEqual(authHeader, `Bearer ${ingestKey}`)) {
    return { ok: true };
  }
  return { ok: false, status: 401, error: 'Unauthorized ingest key' };
}

// Verifikasi tanda tangan Vercel Drains (header x-vercel-signature = HMAC-SHA1 body dengan secret drain).
function checkVercelSignature(req, rawBody, env) {
  const secret = String(env.VERCEL_DRAIN_SECRET || '').trim();
  const sig = req.headers.get('x-vercel-signature') || '';
  if (!secret || !sig) return false;
  const expected = createHmac('sha1', secret).update(rawBody).digest('hex');
  return safeEqual(sig, expected);
}

function json(env, status, body, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: buildSecurityHeaders(env, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extra
    })
  });
}

function isJsonRequest(req) {
  return String(req.headers.get('content-type') || '').toLowerCase().includes('application/json');
}

export function createFetchHandler(
  env = loadAppEnv(),
  telemetryStore = createTelemetryStore(),
  collector = { active: false, getDiscoveredContainers: () => [] }
) {
  const dashboardAuthKey = String(env.DASHBOARD_AUTH_KEY || '').trim();
  const dashboardUsers = decryptDashboardUsers(env.DASHBOARD_USERS_ENCRYPTED, dashboardAuthKey);
  const loginGateEnabled = dashboardUsers.size > 0;
  const trustProxy = String(env.TRUST_PROXY || 'true').toLowerCase() !== 'false';
  const loginFailures = new Map();
  const revokedTokens = new Map();

  function clientIp(req, server) {
    if (trustProxy) {
      const xff = req.headers.get('x-forwarded-for');
      if (xff) return xff.split(',')[0].trim().slice(0, 64);
      const real = req.headers.get('x-real-ip');
      if (real) return real.trim().slice(0, 64);
    }
    try {
      const info = server && typeof server.requestIP === 'function' ? server.requestIP(req) : null;
      if (info && info.address) return info.address;
    } catch {
      // header atau body tidak valid, anggap tanda tangan salah
    }
    return 'unknown';
  }

  function isHttps(req, url) {
    if (String(env.COOKIE_SECURE || '').toLowerCase() === 'true') return true;
    return url.protocol === 'https:' || String(req.headers.get('x-forwarded-proto') || '').toLowerCase() === 'https';
  }

  function sessionFrom(req) {
    if (!loginGateEnabled) return null;
    const cookie = parseCookieValue(req.headers.get('cookie'), SESSION_COOKIE_NAME);
    if (!cookie || revokedTokens.has(cookie)) return null;
    return verifySessionToken(cookie, dashboardAuthKey);
  }

  // Siapa yang sedang mengakses: sesi login atau token API. null berarti belum terautentikasi.
  function resolveActor(req) {
    const session = sessionFrom(req);
    if (session) return { name: session.sub, role: session.role || 'SOC Analyst' };
    const tokenSet = Boolean(String(env.CONSOLE_ACCESS_TOKEN || '').trim());
    if (tokenSet && isAuthorized(req, env)) return { name: 'api-token', role: 'SOC Admin' };
    if (!loginGateEnabled && !tokenSet) return { name: 'anonymous-dev', role: 'SOC Admin' };
    return null;
  }

  function pruneLoginFailures(now) {
    for (const [key, list] of loginFailures) {
      const fresh = list.filter((t) => t > now - LOGIN_WINDOW_MS);
      if (fresh.length === 0) loginFailures.delete(key);
      else loginFailures.set(key, fresh);
    }
    for (const [token, exp] of revokedTokens) {
      if (exp < now) revokedTokens.delete(token);
    }
  }

  async function forwardResponseAction(body) {
    const url = String(env.RESPONSE_WEBHOOK_URL || '').trim();
    const secret = String(env.RESPONSE_WEBHOOK_SECRET || '').trim();
    if (!url || !secret) {
      return { delivered: false, status: 0, message: 'RESPONSE_WEBHOOK_URL / SECRET belum diisi. Tindakan hanya dicatat di audit log.' };
    }
    const raw = JSON.stringify(body);
    const signature = createHmac('sha256', secret).update(raw).digest('hex');
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-warden-signature': signature },
        body: raw,
        signal: AbortSignal.timeout(5000)
      });
      let message = '';
      try {
        message = JSON.stringify(await res.json()).slice(0, 300);
      } catch {
        message = '';
      }
      return { delivered: res.ok, status: res.status, message };
    } catch (err) {
      return { delivered: false, status: 0, message: String(err && err.message ? err.message : err).slice(0, 200) };
    }
  }

  return async function fetchHandler(req, server) {
    const url = new URL(req.url);
    const rawPathname = url.pathname === '/' ? '/index.html' : url.pathname;
    const pathname = rawPathname === '/login' ? '/login.html' : rawPathname;

    if (pathname === '/health') {
      return json(env, 200, { status: 'ok' });
    }

    // Ingest dari aplikasi lain, memakai API key.
    if (pathname === '/api/telemetry/ingest' || pathname === '/api/ingest/app' || pathname === '/api/ingest/vercel') {
      if (req.method !== 'POST') {
        return json(env, 405, { error: 'Method Not Allowed' });
      }
      const rawBody = await req.text();
      const keyCheck = checkIngestKey(req, env);
      const vercelSigned = pathname === '/api/ingest/vercel' && checkVercelSignature(req, rawBody, env);
      if (!keyCheck.ok && !vercelSigned) {
        return json(env, keyCheck.status, { error: keyCheck.error });
      }
      let body;
      try {
        body = JSON.parse(rawBody);
      } catch {
        return json(env, 400, { error: 'Invalid JSON payload' });
      }
      if (pathname === '/api/telemetry/ingest') {
        const result = telemetryStore.ingest(body);
        return json(env, 201, { ok: true, ...result });
      }
      if (pathname === '/api/ingest/app') {
        const events = Array.isArray(body) ? body : Array.isArray(body.events) ? body.events : [body];
        const result = telemetryStore.ingestEvents('zenprimax-app', events);
        return json(env, 201, { ok: true, accepted: result.accepted, rejected: result.rejected, rejectedTypes: result.rejectedTypes, alertsRaised: result.alerts.length });
      }
      const entries = Array.isArray(body) ? body : [body];
      const mapped = entries.map(mapVercelDrainEntry).filter(Boolean);
      const result = telemetryStore.ingestEvents('vercel', mapped);
      return json(env, 201, { ok: true, accepted: result.accepted, rejected: result.rejected, alertsRaised: result.alerts.length });
    }

    // Login konsol SIEM.
    if (pathname === '/api/auth/login' && req.method === 'POST') {
      if (!loginGateEnabled) {
        return json(env, 400, { ok: false, error: 'Login gate tidak aktif.' });
      }
      const ip = clientIp(req, server);
      const now = Date.now();
      pruneLoginFailures(now);
      let body;
      try {
        body = await req.json();
      } catch {
        return json(env, 400, { ok: false, error: 'Payload JSON tidak valid.' });
      }
      const username = String(body.username || '').trim().toLowerCase().slice(0, 160);
      const password = String(body.password || '');
      const keyIp = `ip:${ip}`;
      const keyUser = `user:${username}`;
      const ipFails = (loginFailures.get(keyIp) || []).length;
      const userFails = (loginFailures.get(keyUser) || []).length;
      if (ipFails >= LOGIN_MAX_FAILS || userFails >= LOGIN_MAX_FAILS) {
        telemetryStore.ingestEvents('siem-console', [{ eventType: 'AUTH_FAIL', username, clientIp: ip, route: '/api/auth/login', statusCode: 429, userAgent: req.headers.get('user-agent'), extra: { reason: 'rate_limited' } }]);
        return json(env, 429, { ok: false, error: 'Terlalu banyak percobaan gagal. Coba lagi dalam 15 menit.' }, { 'Retry-After': '900' });
      }
      const userRecord = dashboardUsers.get(username);
      if (!userRecord || !verifyPassword(password, userRecord.password)) {
        loginFailures.set(keyIp, [...(loginFailures.get(keyIp) || []), now]);
        loginFailures.set(keyUser, [...(loginFailures.get(keyUser) || []), now]);
        telemetryStore.ingestEvents('siem-console', [{ eventType: 'AUTH_FAIL', username, clientIp: ip, route: '/api/auth/login', statusCode: 401, userAgent: req.headers.get('user-agent') }]);
        return json(env, 401, { ok: false, error: 'Username atau kata sandi salah.' });
      }
      loginFailures.delete(keyUser);
      telemetryStore.ingestEvents('siem-console', [{ eventType: 'AUTH_SUCCESS', username, clientIp: ip, route: '/api/auth/login', statusCode: 200, userAgent: req.headers.get('user-agent') }]);
      const token = createSessionToken(username, userRecord.role, dashboardAuthKey);
      const secureFlag = isHttps(req, url) ? '; Secure' : '';
      const cookieFlags = `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800${secureFlag}`;
      return json(env, 200, { ok: true, user: { username, role: userRecord.role } }, { 'Set-Cookie': cookieFlags });
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      const cookie = parseCookieValue(req.headers.get('cookie'), SESSION_COOKIE_NAME);
      const session = cookie ? verifySessionToken(cookie, dashboardAuthKey) : null;
      if (session) {
        revokedTokens.set(cookie, Number(session.exp) * 1000);
        telemetryStore.recordAudit(session.sub, 'auth.logout', 'siem-console');
      }
      return json(env, 200, { ok: true }, {
        'Set-Cookie': `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
      });
    }

    const isPublicLoginAsset =
      pathname === '/login.html' ||
      LOGIN_STYLES.includes(pathname.slice(1)) ||
      pathname === '/js/login.js' ||
      pathname.startsWith('/fonts/') ||
      pathname === '/favicon.ico';

    if (pathname === '/favicon.ico') {
      return new Response(null, { status: 204, headers: buildSecurityHeaders(env) });
    }

    // Semua route di bawah ini butuh sesi login atau token API.
    const actor = isPublicLoginAsset ? { name: 'public', role: 'none' } : resolveActor(req);
    if (!actor) {
      if (pathname === '/index.html' && loginGateEnabled) {
        return new Response(null, { status: 302, headers: buildSecurityHeaders(env, { Location: '/login' }) });
      }
      return new Response('Unauthorized', {
        status: 401,
        headers: buildSecurityHeaders(env, { 'Content-Type': 'text/plain; charset=utf-8', 'WWW-Authenticate': 'Bearer realm="WARDEN-SIEM"' })
      });
    }

    const isApi = pathname.startsWith('/api/');
    const isMutation = req.method === 'POST' || req.method === 'PATCH' || req.method === 'DELETE';
    // Perlindungan CSRF sederhana: perubahan data wajib JSON (form lintas situs tidak bisa mengirim JSON tanpa CORS).
    if (isApi && isMutation && !isJsonRequest(req)) {
      return json(env, 415, { error: 'Content-Type harus application/json' });
    }

    if (pathname === '/api/me' && req.method === 'GET') {
      return json(env, 200, { username: actor.name, role: actor.role });
    }

    if (pathname === '/api/telemetry/feed' && req.method === 'GET') {
      const feed = telemetryStore.getFeed();
      const liveContainers =
        collector && typeof collector.getDiscoveredContainers === 'function' ? collector.getDiscoveredContainers() : [];
      return json(env, 200, {
        ...feed,
        dockerCollectorActive: Boolean(collector && collector.active),
        containers: liveContainers.length > 0 ? liveContainers : feed.containers || []
      });
    }

    if (pathname === '/api/containers' && req.method === 'GET') {
      const liveContainers =
        collector && typeof collector.getDiscoveredContainers === 'function' ? collector.getDiscoveredContainers() : [];
      return json(env, 200, {
        active: Boolean(collector && collector.active),
        containers: liveContainers.length > 0 ? liveContainers : telemetryStore.getDiscoveredContainers()
      });
    }

    if (pathname === '/api/rules' && req.method === 'GET') {
      return json(env, 200, { rules: telemetryStore.getRules() });
    }

    if (pathname.startsWith('/api/rules/') && req.method === 'PATCH') {
      const ruleId = decodeURIComponent(pathname.slice('/api/rules/'.length));
      let patch;
      try {
        patch = await req.json();
      } catch {
        return json(env, 400, { error: 'Invalid JSON' });
      }
      const updated = telemetryStore.setRuleEnabled(ruleId, Boolean(patch.enabled), actor.name);
      return updated ? json(env, 200, { ok: true, rule: updated }) : json(env, 404, { error: 'Rule not found' });
    }

    if (pathname === '/api/audit' && req.method === 'GET') {
      return json(env, 200, { entries: telemetryStore.getAuditLog(300) });
    }

    if (pathname === '/api/integrity' && req.method === 'GET') {
      return json(env, 200, telemetryStore.verifyIntegrity());
    }

    if (pathname === '/api/activity' && req.method === 'GET') {
      const range = url.searchParams.get('range') || '24h';
      const date = url.searchParams.get('date') || '';
      return json(env, 200, telemetryStore.getActivity({ range, date }));
    }

    if (pathname === '/api/report' && req.method === 'GET') {
      const fromMs = Date.parse(url.searchParams.get('from') || '');
      const toMs = Date.parse(url.searchParams.get('to') || '');
      if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || toMs <= fromMs) {
        return json(env, 400, { error: 'Periode laporan tidak valid. Isi tanggal mulai dan selesai.' });
      }
      if (toMs - fromMs > 31 * 86400_000) {
        return json(env, 400, { error: 'Periode laporan maksimal 31 hari.' });
      }
      return json(env, 200, telemetryStore.getReport(fromMs, Math.min(toMs, Date.now() + 60_000), actor.name));
    }

    if (pathname === '/api/events/stats' && req.method === 'GET') {
      return json(env, 200, { last24h: telemetryStore.getEventStats() });
    }

    if (pathname === '/api/external-logs/sources' && req.method === 'GET') {
      return json(env, 200, { sources: telemetryStore.listLogApiSources() });
    }

    if (pathname.startsWith('/api/external-logs/sources/') && req.method === 'DELETE') {
      const sourceId = decodeURIComponent(pathname.slice('/api/external-logs/sources/'.length));
      const result = telemetryStore.deleteLogApiSource(sourceId);
      return result.deleted
        ? json(env, 200, { ok: true, sources: result.sources })
        : json(env, 404, { error: 'Sumber URL tidak ditemukan' });
    }

    if (pathname === '/api/external-logs/fetch' && req.method === 'POST') {
      let body;
      try {
        body = await req.json();
      } catch {
        return json(env, 400, { error: 'Invalid JSON' });
      }
      const rawUrl = String(body.url || '').trim();
      let parsedUrl;
      try {
        parsedUrl = new URL(rawUrl);
        if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
          return json(env, 400, { error: 'URL harus menggunakan http atau https.' });
        }
      } catch {
        return json(env, 400, { error: 'Format URL tidak valid.' });
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10_000);
      let payload;
      try {
        const upstream = await fetch(parsedUrl.toString(), {
          headers: { accept: 'application/json' },
          signal: controller.signal
        });
        if (!upstream.ok) {
          return json(env, 502, { error: `API sumber merespons HTTP ${upstream.status}` });
        }
        payload = await upstream.json();
      } catch (err) {
        const msg = err && err.name === 'AbortError'
          ? 'Permintaan ke API sumber timeout (10 detik).'
          : `Gagal mengambil log dari API sumber: ${err && err.message ? err.message : 'Unknown error'}`;
        return json(env, 502, { error: msg });
      } finally {
        clearTimeout(timer);
      }

      const logs = Array.isArray(payload)
        ? payload
        : Array.isArray(payload && payload.logs)
          ? payload.logs
          : null;
      if (!logs) {
        return json(env, 422, { error: 'Format respons API tidak dikenali (harus berisi array logs).' });
      }

      const save = Boolean(body.save);
      const sources = save
        ? telemetryStore.saveLogApiSource({ name: body.name, url: parsedUrl.toString() })
        : telemetryStore.listLogApiSources();

      return json(env, 200, {
        ok: true,
        sourceUrl: parsedUrl.toString(),
        saved: save,
        generatedAt: payload && payload.generatedAt ? payload.generatedAt : new Date().toISOString(),
        windowMinutes: payload && payload.windowMinutes ? payload.windowMinutes : null,
        summary: payload && payload.summary ? payload.summary : null,
        logs,
        sources
      });
    }

    if (pathname.startsWith('/api/alerts/') && req.method === 'PATCH') {
      const alertId = decodeURIComponent(pathname.slice('/api/alerts/'.length));
      try {
        const patch = await req.json();
        const updated = telemetryStore.updateAlert(alertId, patch, actor.name);
        if (!updated) return json(env, 404, { error: 'Alert not found' });
        return json(env, 200, { ok: true, alert: updated });
      } catch (err) {
        return json(env, 400, { error: err && err.message ? err.message : 'Invalid JSON' });
      }
    }

    if (pathname === '/api/response-actions' && req.method === 'POST') {
      let body;
      try {
        body = await req.json();
      } catch {
        return json(env, 400, { error: 'Invalid JSON' });
      }
      const action = String(body.action || '');
      const target = String(body.target || '').trim().slice(0, 160);
      if (!RESPONSE_ACTIONS.has(action) || !target) {
        return json(env, 400, { error: 'action atau target tidak valid' });
      }
      const alert = body.alertId ? telemetryStore.getAlert(String(body.alertId)) : null;
      const requestBody = {
        id: `ACT-${randomBytes(4).toString('hex').toUpperCase()}`,
        action,
        target,
        alertId: alert ? alert.id : null,
        ruleId: alert ? alert.ruleId : null,
        reason: String(body.reason || (alert ? alert.title : '')).slice(0, 300),
        requestedBy: actor.name,
        requestedAt: new Date().toISOString()
      };
      const result = await forwardResponseAction(requestBody);
      telemetryStore.recordAudit(actor.name, `response.${action}`, target, { ...requestBody, result });
      telemetryStore.ingestEvents('siem-console', [{
        eventType: 'RESPONSE_ACTION', username: actor.name, clientIp: clientIp(req, server), route: `${action}:${target}`,
        statusCode: result.status, extra: { alertId: requestBody.alertId, delivered: result.delivered }
      }]);
      if (alert && result.delivered && (action === 'block_ip' || action === 'lock_account' || action === 'hold_refunds')) {
        telemetryStore.updateAlert(alert.id, { hostIsolated: true }, actor.name);
      }
      return json(env, result.delivered ? 200 : 202, { ok: result.delivered, request: requestBody, result });
    }

    if (pathname === '/api/incidents' && req.method === 'POST') {
      try {
        const inc = await req.json();
        const saved = telemetryStore.saveIncident(inc, actor.name);
        return json(env, 201, { ok: true, incident: saved });
      } catch {
        return json(env, 400, { error: 'Invalid JSON' });
      }
    }

    if (pathname === '/api/telemetry/clear' && req.method === 'POST') {
      if (!/admin/i.test(actor.role)) {
        telemetryStore.recordAudit(actor.name, 'telemetry.clear.denied', 'alerts,logs,incidents', { role: actor.role });
        return json(env, 403, { error: 'Hanya SOC Admin yang boleh menghapus data.' });
      }
      return json(env, 200, telemetryStore.clear(actor.name));
    }

    if (pathname === '/api/runtime-config') {
      return json(env, 200, buildPublicRuntimeConfig(env));
    }

    if (isSensitivePath(pathname) || !ALLOWED_STATIC_PATHS.has(pathname)) {
      const status = isSensitivePath(pathname) ? 403 : 404;
      return new Response(status === 403 ? 'Forbidden' : 'Not Found', {
        status,
        headers: buildSecurityHeaders(env, { 'Content-Type': 'text/plain; charset=utf-8' })
      });
    }

    const resolved = normalize(join(SRC_ROOT, pathname));
    if (!resolved.startsWith(SRC_ROOT)) {
      return new Response('Forbidden', { status: 403, headers: buildSecurityHeaders(env) });
    }

    const file = Bun.file(resolved);
    if (await file.exists()) {
      return new Response(file, {
        headers: buildSecurityHeaders(env, { 'Content-Type': getMime(resolved) })
      });
    }

    return new Response('Not Found', { status: 404, headers: buildSecurityHeaders(env) });
  };
}

if (import.meta.main) {
  const env = loadAppEnv();
  const { host, port } = resolveServerConfig(env);
  const appName = String(env.PUBLIC_APP_NAME || '').trim() || 'WARDEN';
  const appEnv = String(env.PUBLIC_ENVIRONMENT || '').trim() || 'production';
  if (!String(env.SIEM_INGEST_API_KEY || '').trim()) {
    console.warn(`${appName} PERINGATAN: SIEM_INGEST_API_KEY kosong, semua endpoint ingest akan menolak data.`);
  }
  const telemetryStore = createTelemetryStore(env.SIEM_DB_PATH || undefined);
  const collector = startDockerLogCollector(telemetryStore, {
    socketPath: env.DOCKER_SOCKET_PATH || '/var/run/docker.sock',
    enabled: env.ENABLE_DOCKER_COLLECTOR || 'false'
  });

  const server = Bun.serve({
    hostname: host,
    port,
    fetch: createFetchHandler(env, telemetryStore, collector)
  });

  console.log(`${appName} SIEM Console (${appEnv}) listening on http://${server.hostname}:${server.port}/`);
  if (collector.active) {
    console.log(`${appName} Docker socket log collector active`);
  }
}
