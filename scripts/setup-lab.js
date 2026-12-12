// Menyiapkan konfigurasi lab dalam satu langkah:
//   bun run setup-lab                      -> buat/isi kunci acak yang belum ada
//   bun run setup-lab <email> <kata-sandi> -> sekaligus buat akun admin dashboard
// Menulis .env (SIEM) dan lab/zenprimax-lab/.env.local (aplikasi target) dengan kunci yang sama.
// Nilai yang sudah terisi tidak ditimpa.
import { randomBytes } from 'crypto';
import { existsSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { encryptDashboardUsers, hashPassword } from '../src/auth.js';

const ROOT = join(import.meta.dir, '..');
const SIEM_ENV = join(ROOT, '.env');
const LAB_ENV = join(ROOT, 'lab', 'zenprimax-lab', '.env.local');

function readEnv(path) {
  const map = new Map();
  if (!existsSync(path)) return map;
  for (const line of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=(.*)$/);
    if (m) map.set(m[1], m[2].trim());
  }
  return map;
}

function writeEnv(path, current, updates) {
  const lines = existsSync(path) ? readFileSync(path, 'utf8').split(/\r?\n/) : [];
  const done = new Set();
  const out = lines.map((line) => {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=/);
    if (m && updates.has(m[1])) {
      done.add(m[1]);
      return `${m[1]}=${updates.get(m[1])}`;
    }
    return line;
  });
  for (const [k, v] of updates) if (!done.has(k)) out.push(`${k}=${v}`);
  writeFileSync(path, out.join('\n').replace(/\n*$/, '\n'));
}

const rand = () => randomBytes(24).toString('hex');
const siem = readEnv(SIEM_ENV);
const pick = (key, fallbackKey) => siem.get(key) || (fallbackKey && siem.get(fallbackKey)) || rand();

const ingest = pick('SIEM_INGEST_API_KEY', 'LAB_INGEST_KEY');
const consoleToken = pick('CONSOLE_ACCESS_TOKEN', 'LAB_CONSOLE_TOKEN');
const webhook = pick('RESPONSE_WEBHOOK_SECRET', 'LAB_WEBHOOK_SECRET');
const labAdmin = siem.get('LAB_ADMIN_TOKEN') || rand();

const siemUpdates = new Map([
  ['SIEM_INGEST_API_KEY', ingest],
  ['CONSOLE_ACCESS_TOKEN', consoleToken],
  ['RESPONSE_WEBHOOK_URL', siem.get('RESPONSE_WEBHOOK_URL') || 'http://localhost:3000/api/siem/action'],
  ['RESPONSE_WEBHOOK_SECRET', webhook],
  ['LAB_INGEST_KEY', ingest],
  ['LAB_CONSOLE_TOKEN', consoleToken],
  ['LAB_WEBHOOK_SECRET', webhook],
  ['LAB_ADMIN_TOKEN', labAdmin]
]);

const [email, password] = Bun.argv.slice(2);
if (email && password) {
  const authKey = siem.get('DASHBOARD_AUTH_KEY') || rand();
  siemUpdates.set('DASHBOARD_AUTH_KEY', authKey);
  siemUpdates.set('DASHBOARD_USERS_ENCRYPTED', encryptDashboardUsers([{ username: email, password: hashPassword(password), role: 'SOC Admin' }], authKey));
} else if (!siem.get('DASHBOARD_USERS_ENCRYPTED')) {
  console.log('Catatan: belum ada akun admin dashboard. Jalankan: bun run setup-lab <email> <kata-sandi>');
}

writeEnv(SIEM_ENV, siem, siemUpdates);
writeEnv(LAB_ENV, readEnv(LAB_ENV), new Map([
  ['SIEM_URL', 'http://localhost:4200'],
  ['SIEM_INGEST_API_KEY', ingest],
  ['RESPONSE_WEBHOOK_SECRET', webhook],
  ['LAB_ADMIN_TOKEN', labAdmin],
  ['TRUST_PROXY', 'true'],
  ['LAB_URL', 'http://localhost:3000'],
  ['SIEM_TOKEN', consoleToken]
]));

console.log('Selesai. Kunci yang sama sudah ditulis ke:');
console.log('  .env');
console.log('  lab/zenprimax-lab/.env.local');
console.log('Kedua file berisi rahasia dan sudah masuk .gitignore. Jangan dibagikan.');
