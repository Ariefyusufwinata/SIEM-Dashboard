import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'crypto';

export const SESSION_COOKIE_NAME = 'warden_session';

function deriveAesKey(secret) {
  const clean = String(secret || '').trim();
  if (!clean) {
    throw new Error('DASHBOARD_AUTH_KEY is required');
  }
  return createHash('sha256').update(clean, 'utf8').digest();
}

export function encryptDashboardUsers(users, secret) {
  const key = deriveAesKey(secret);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(users), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptDashboardUsers(encryptedPayload, secret) {
  const raw = String(encryptedPayload || '').trim();
  if (!raw || !String(secret || '').trim()) {
    return new Map();
  }
  const parts = raw.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid DASHBOARD_USERS_ENCRYPTED format');
  }
  const [ivHex, tagHex, cipherHex] = parts;
  const key = deriveAesKey(secret);
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]).toString('utf8');
  const parsed = JSON.parse(decrypted);

  const map = new Map();
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (item && item.username && item.password) {
        map.set(String(item.username).trim().toLowerCase(), {
          password: String(item.password),
          role: String(item.role || 'SOC Admin')
        });
      }
    }
  }
  return map;
}

// Kata sandi disimpan sebagai hash argon2id (Bun.password). Kata sandi teks biasa dari versi
// lama tetap diterima agar .env lama tidak langsung rusak, tetapi sebaiknya dibuat ulang.
export function hashPassword(plain) {
  return Bun.password.hashSync(String(plain), { algorithm: 'argon2id' });
}

export function isHashedPassword(stored) {
  return /^\$argon2(id|i|d)\$/.test(String(stored || '')) || /^\$2[aby]\$/.test(String(stored || ''));
}

export function verifyPassword(inputPassword, storedPassword) {
  const stored = String(storedPassword || '');
  if (isHashedPassword(stored)) {
    try {
      return Bun.password.verifySync(String(inputPassword || ''), stored);
    } catch {
      return false;
    }
  }
  const a = createHash('sha256').update(String(inputPassword || ''), 'utf8').digest();
  const b = createHash('sha256').update(stored, 'utf8').digest();
  return timingSafeEqual(a, b);
}

export function createSessionToken(username, role, secret, ttlSeconds = 28800) {
  const payload = Buffer.from(
    JSON.stringify({
      sub: username,
      role,
      exp: Math.floor(Date.now() / 1000) + ttlSeconds
    }),
    'utf8'
  ).toString('base64url');

  const sig = createHmac('sha256', deriveAesKey(secret)).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

export function verifySessionToken(token, secret) {
  if (!token || !secret) return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const payload = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!payload || !sig) return null;

  const expectedSig = createHmac('sha256', deriveAesKey(secret)).update(payload).digest('hex');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed || !parsed.sub || Number(parsed.exp) < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function parseCookieValue(cookieHeader, name) {
  const raw = String(cookieHeader || '');
  const parts = raw.split(';');
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === name) {
      return decodeURIComponent(part.slice(eq + 1).trim());
    }
  }
  return '';
}

if (import.meta.main) {
  const args = Bun.argv.slice(2);
  if (args.length < 2) {
    console.log('Usage: bun run src/auth.js <username> <password> [role]');
    process.exit(1);
  }
  const [username, password, role = 'SOC Admin'] = args;
  const key = String(Bun.env.DASHBOARD_AUTH_KEY || '').trim() || randomBytes(24).toString('hex');
  const encrypted = encryptDashboardUsers([{ username, password: hashPassword(password), role }], key);
  console.log('DASHBOARD_AUTH_KEY=' + key);
  console.log('DASHBOARD_USERS_ENCRYPTED=' + encrypted);
}
