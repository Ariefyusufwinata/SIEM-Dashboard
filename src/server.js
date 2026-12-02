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
import { createTelemetryStore } from './telemetry_store.js';

const SRC_ROOT = import.meta.dir;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

// Strict public static allowlist: config/, tests/, and server.js are never exposed
const ALLOWED_STATIC_PATHS = new Set([
  '/index.html',
  '/login.html',
  '/css/styles.css',
  '/js/data.js',
  '/js/attack_tree_rules.js',
  '/js/app.js',
  '/js/login.js'
]);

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
    pathname === '/db.js' ||
    pathname === '/docker_collector.js' ||
    pathname === '/server.js' ||
    pathname === '/telemetry_store.js' ||
    pathname.includes('..')
  );
}

function isIngestAuthorized(req, env) {
  const ingestKey = String(env.SIEM_INGEST_API_KEY || '').trim();
  if (!ingestKey) {
    return true;
  }
  const apiKeyHeader = req.headers.get('x-api-key') || '';
  const authHeader = req.headers.get('authorization') || '';
  return apiKeyHeader === ingestKey || authHeader === `Bearer ${ingestKey}`;
}

export function createFetchHandler(
  env = loadAppEnv(),
  telemetryStore = createTelemetryStore(),
  collector = { active: false, getDiscoveredContainers: () => [] }
) {
  const dashboardAuthKey = String(env.DASHBOARD_AUTH_KEY || '').trim();
  const dashboardUsers = decryptDashboardUsers(env.DASHBOARD_USERS_ENCRYPTED, dashboardAuthKey);
  const loginGateEnabled = dashboardUsers.size > 0;

  return async function fetchHandler(req) {
    const url = new URL(req.url);
    const rawPathname = url.pathname === '/' ? '/index.html' : url.pathname;
    const pathname = rawPathname === '/login' ? '/login.html' : rawPathname;

    if (pathname === '/health') {
      return new Response(JSON.stringify({ status: 'ok' }), {
        status: 200,
        headers: buildSecurityHeaders(env, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        })
      });
    }

    if (pathname === '/api/telemetry/ingest') {
      if (req.method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: buildSecurityHeaders(env, {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, X-API-Key, Authorization'
          })
        });
      }
      if (req.method !== 'POST') {
        return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
          status: 405,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
      if (!isIngestAuthorized(req, env)) {
        return new Response(JSON.stringify({ error: 'Unauthorized ingest key' }), {
          status: 401,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
      try {
        const body = await req.json();
        const result = telemetryStore.ingest(body);
        return new Response(JSON.stringify({ ok: true, ...result }), {
          status: 201,
          headers: buildSecurityHeaders(env, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
          })
        });
      } catch {
        return new Response(JSON.stringify({ error: 'Invalid JSON payload' }), {
          status: 400,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
      if (!loginGateEnabled) {
        return new Response(JSON.stringify({ ok: false, error: 'Login gate tidak aktif.' }), {
          status: 400,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
      try {
        const body = await req.json();
        const username = String(body.username || '').trim().toLowerCase();
        const password = String(body.password || '');
        const userRecord = dashboardUsers.get(username);
        if (!userRecord || !verifyPassword(password, userRecord.password)) {
          return new Response(JSON.stringify({ ok: false, error: 'Username atau kata sandi salah.' }), {
            status: 401,
            headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
          });
        }
        const token = createSessionToken(username, userRecord.role, dashboardAuthKey);
        const cookieFlags = `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800`;
        return new Response(JSON.stringify({ ok: true, user: { username, role: userRecord.role } }), {
          status: 200,
          headers: buildSecurityHeaders(env, {
            'Content-Type': 'application/json; charset=utf-8',
            'Set-Cookie': cookieFlags,
            'Cache-Control': 'no-store'
          })
        });
      } catch {
        return new Response(JSON.stringify({ ok: false, error: 'Payload JSON tidak valid.' }), {
          status: 400,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: buildSecurityHeaders(env, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
          'Cache-Control': 'no-store'
        })
      });
    }

    const isPublicLoginAsset =
      pathname === '/login.html' ||
      pathname === '/css/styles.css' ||
      pathname === '/js/login.js' ||
      pathname === '/favicon.ico';

    if (loginGateEnabled && !isPublicLoginAsset) {
      const sessionCookie = parseCookieValue(req.headers.get('cookie'), SESSION_COOKIE_NAME);
      const session = verifySessionToken(sessionCookie, dashboardAuthKey);
      const hasBearer = Boolean((env.CONSOLE_ACCESS_TOKEN || '').trim()) && isAuthorized(req, env);
      if (!session && !hasBearer) {
        if (pathname === '/index.html') {
          return new Response(null, {
            status: 302,
            headers: buildSecurityHeaders(env, { Location: '/login' })
          });
        }
        return new Response('Unauthorized', {
          status: 401,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'text/plain; charset=utf-8' })
        });
      }
    }

    if (!isAuthorized(req, env)) {
      return new Response('Unauthorized', {
        status: 401,
        headers: buildSecurityHeaders(env, { 'WWW-Authenticate': 'Bearer realm="WARDEN-SIEM"' })
      });
    }

    if (pathname === '/api/telemetry/feed' && req.method === 'GET') {
      const feed = telemetryStore.getFeed();
      const liveContainers =
        collector && typeof collector.getDiscoveredContainers === 'function'
          ? collector.getDiscoveredContainers()
          : [];
      return new Response(
        JSON.stringify({
          ...feed,
          dockerCollectorActive: Boolean(collector && collector.active),
          containers: liveContainers.length > 0 ? liveContainers : feed.containers || []
        }),
        {
          status: 200,
          headers: buildSecurityHeaders(env, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
          })
        }
      );
    }

    if (pathname === '/api/containers' && req.method === 'GET') {
      const liveContainers =
        collector && typeof collector.getDiscoveredContainers === 'function'
          ? collector.getDiscoveredContainers()
          : [];
      const storedContainers = telemetryStore.getDiscoveredContainers ? telemetryStore.getDiscoveredContainers() : [];
      return new Response(
        JSON.stringify({
          active: Boolean(collector && collector.active),
          containers: liveContainers.length > 0 ? liveContainers : storedContainers
        }),
        {
          status: 200,
          headers: buildSecurityHeaders(env, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
          })
        }
      );
    }

    if (pathname.startsWith('/api/alerts/') && req.method === 'PATCH') {
      const alertId = decodeURIComponent(pathname.slice('/api/alerts/'.length));
      try {
        const patch = await req.json();
        const updated = telemetryStore.updateAlert(alertId, patch);
        if (!updated) {
          return new Response(JSON.stringify({ error: 'Alert not found' }), {
            status: 404,
            headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
          });
        }
        return new Response(JSON.stringify({ ok: true, alert: updated }), {
          status: 200,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      } catch {
        return new Response(JSON.stringify({ error: 'Invalid JSON' }), {
          status: 400,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
    }

    if (pathname === '/api/incidents' && req.method === 'POST') {
      try {
        const inc = await req.json();
        const saved = telemetryStore.saveIncident(inc);
        return new Response(JSON.stringify({ ok: true, incident: saved }), {
          status: 201,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      } catch {
        return new Response(JSON.stringify({ error: 'Invalid JSON' }), {
          status: 400,
          headers: buildSecurityHeaders(env, { 'Content-Type': 'application/json; charset=utf-8' })
        });
      }
    }

    if (pathname === '/api/telemetry/clear' && req.method === 'POST') {
      return new Response(JSON.stringify(telemetryStore.clear()), {
        status: 200,
        headers: buildSecurityHeaders(env, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        })
      });
    }

    if (pathname === '/favicon.ico') {
      return new Response(null, {
        status: 204,
        headers: buildSecurityHeaders(env)
      });
    }

    if (pathname === '/api/runtime-config') {
      const payload = JSON.stringify(buildPublicRuntimeConfig(env));
      return new Response(payload, {
        status: 200,
        headers: buildSecurityHeaders(env, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        })
      });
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
      return new Response('Forbidden', {
        status: 403,
        headers: buildSecurityHeaders(env)
      });
    }

    const file = Bun.file(resolved);
    if (await file.exists()) {
      return new Response(file, {
        headers: buildSecurityHeaders(env, { 'Content-Type': getMime(resolved) })
      });
    }

    return new Response('Not Found', {
      status: 404,
      headers: buildSecurityHeaders(env)
    });
  };
}

if (import.meta.main) {
  const env = loadAppEnv();
  const { host, port } = resolveServerConfig(env);
  const appName = String(env.PUBLIC_APP_NAME || '').trim() || '[WARDEN]';
  const appEnv = String(env.PUBLIC_ENVIRONMENT || '').trim() || 'production';
  const telemetryStore = createTelemetryStore();
  const collector = startDockerLogCollector(telemetryStore, {
    socketPath: env.DOCKER_SOCKET_PATH || '/var/run/docker.sock',
    enabled: env.ENABLE_DOCKER_COLLECTOR || 'auto'
  });

  const server = Bun.serve({
    hostname: host,
    port,
    fetch: createFetchHandler(env, telemetryStore, collector)
  });

  console.log(
    `${appName} SIEM Console (${appEnv}) listening on http://${server.hostname}:${server.port}/`
  );
  if (collector.active) {
    console.log(`${appName} Docker socket log collector active (/var/run/docker.sock)`);
  }
}
