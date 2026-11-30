import { existsSync, readFileSync } from 'fs';
import { join } from 'path';

const ROOT_ENV_PATH = join(import.meta.dir, '..', '..', '.env');
const CONFIG_ENV_PATH = join(import.meta.dir, '.env');
const DEFAULT_ENV_PATH = existsSync(ROOT_ENV_PATH) ? ROOT_ENV_PATH : CONFIG_ENV_PATH;

export function parseEnvContent(rawText) {
  const result = {};
  const lines = String(rawText || '').split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }

  return result;
}

export function loadAppEnv(envFilePath = DEFAULT_ENV_PATH, runtimeEnv = Bun.env) {
  const fileVars = existsSync(envFilePath)
    ? parseEnvContent(readFileSync(envFilePath, 'utf8'))
    : {};

  return {
    ...fileVars,
    ...runtimeEnv
  };
}

export function buildPublicRuntimeConfig(env = loadAppEnv()) {
  const rawTheme = env.PUBLIC_DEFAULT_THEME === 'dark' ? 'dark' : 'light';
  const parsedInterval = Number.parseInt(env.PUBLIC_LIVE_TAIL_INTERVAL_MS || '2500', 10);
  const liveTailIntervalMs =
    Number.isFinite(parsedInterval) && parsedInterval >= 500 ? parsedInterval : 2500;

  return {
    appName: (env.PUBLIC_APP_NAME || '[WARDEN]').trim(),
    environment: (env.PUBLIC_ENVIRONMENT || 'development').trim(),
    defaultTheme: rawTheme,
    liveTailIntervalMs,
    retentionWindow: (env.PUBLIC_RETENTION_WINDOW || '12h').trim(),
    upstreamConfigured: Boolean((env.SIEM_UPSTREAM_API_URL || '').trim())
  };
}

export function buildSecurityHeaders(env = loadAppEnv(), extraHeaders = {}) {
  const headers = new Headers(extraHeaders);
  if (String(env.ENABLE_SECURITY_HEADERS || 'true').toLowerCase() !== 'false') {
    headers.set(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('X-Frame-Options', 'DENY');
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  }
  return headers;
}

export function isAuthorized(req, env = loadAppEnv()) {
  const requiredToken = (env.CONSOLE_ACCESS_TOKEN || '').trim();
  if (!requiredToken) {
    return true;
  }
  const authHeader = req.headers.get('authorization') || '';
  return authHeader === `Bearer ${requiredToken}`;
}
