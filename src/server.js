import { join, normalize } from 'path';
import {
  buildPublicRuntimeConfig,
  buildSecurityHeaders,
  isAuthorized,
  loadAppEnv,
  resolveServerConfig
} from './config/env.js';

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
  '/css/styles.css',
  '/js/data.js',
  '/js/attack_tree_rules.js',
  '/js/app.js'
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
    pathname.startsWith('/docs') ||
    pathname.startsWith('/tests') ||
    pathname === '/server.js' ||
    pathname.includes('..')
  );
}

export function createFetchHandler(env = loadAppEnv()) {
  return async function fetchHandler(req) {
    const url = new URL(req.url);
    const pathname = url.pathname === '/' ? '/index.html' : url.pathname;

    if (pathname === '/health') {
      return new Response(JSON.stringify({ status: 'ok' }), {
        status: 200,
        headers: buildSecurityHeaders(env, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        })
      });
    }

    if (!isAuthorized(req, env)) {
      return new Response('Unauthorized', {
        status: 401,
        headers: buildSecurityHeaders(env, { 'WWW-Authenticate': 'Bearer realm="WARDEN-SIEM"' })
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
  const server = Bun.serve({
    hostname: host,
    port,
    fetch: createFetchHandler(env)
  });

  console.log(
    `${appName} SIEM Console (${appEnv}) listening on http://${server.hostname}:${server.port}/`
  );
}
