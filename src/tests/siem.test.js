import { describe, expect, it } from 'bun:test';
import { existsSync, readdirSync, readFileSync, statSync } from 'fs';
import { join } from 'path';
import { encryptDashboardUsers, hashPassword } from '../auth.js';
import { buildPublicRuntimeConfig, loadAppEnv, resolveServerConfig } from '../config/env.js';
import { APP_SCRIPTS, APP_STYLES, createFetchHandler } from '../server.js';
import { createTelemetryStore } from '../telemetry_store.js';

const SRC_DIR = join(import.meta.dir, '..');
// Semua test memakai database di memori agar tidak membuat file warden.db di folder proyek.
const memStore = () => createTelemetryStore(':memory:');
const REPO_ROOT = join(SRC_DIR, '..');

// Semua file teks di bawah src/ (tanpa font dan data runtime)
function listSourceFiles(dir = SRC_DIR) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name !== 'fonts' && name !== 'data') out.push(...listSourceFiles(full));
    } else if (/\.(js|css|html|md)$/.test(name)) {
      out.push(full);
    }
  }
  return out;
}

describe('Konfigurasi, keamanan server, dan struktur file', () => {
  it('membaca .env dan memastikan .env tidak ikut ke git', () => {
    const gitignore = readFileSync(join(REPO_ROOT, '.gitignore'), 'utf8');
    expect(gitignore).toContain('.env');
    expect(gitignore).toContain('!.env.example');
    expect(existsSync(join(REPO_ROOT, '.env.example'))).toBe(true);

    // Variabel runtime (Docker/Dokploy) harus menimpa isi file .env
    const loaded = loadAppEnv(join(REPO_ROOT, '.env.example'), { PUBLIC_APP_NAME: 'WARDEN', PORT: '4200' });
    expect(loaded.PUBLIC_APP_NAME).toBe('WARDEN');
    expect(loaded.PORT).toBe('4200');
  });

  it('/api/runtime-config tidak membocorkan rahasia server', async () => {
    const mockEnv = {
      PUBLIC_APP_NAME: '[WARDEN-STAGE]',
      PUBLIC_ENVIRONMENT: 'staging',
      PUBLIC_DEFAULT_THEME: 'light',
      PUBLIC_LIVE_TAIL_INTERVAL_MS: '4000',
      PUBLIC_RETENTION_WINDOW: '24h',
      SIEM_UPSTREAM_API_URL: 'https://siem-collector.internal:8443',
      SIEM_INGEST_API_KEY: 'top-secret-ingest-key-999',
      CONSOLE_ACCESS_TOKEN: ''
    };

    const cfg = buildPublicRuntimeConfig(mockEnv);
    expect(cfg.appName).toBe('[WARDEN-STAGE]');
    expect(cfg.environment).toBe('staging');
    expect(cfg.defaultTheme).toBe('light');
    expect(cfg.liveTailIntervalMs).toBe(4000);
    expect(cfg.upstreamConfigured).toBe(true);

    const handler = createFetchHandler(mockEnv, memStore());
    const res = await handler(new Request('http://127.0.0.1:4200/api/runtime-config'));
    expect(res.status).toBe(200);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    const rawJson = await res.text();
    expect(rawJson).not.toContain('top-secret-ingest-key-999');
    expect(rawJson).not.toContain('SIEM_INGEST_API_KEY');
    expect(rawJson).not.toContain('https://siem-collector.internal:8443');
  });

  it('file rahasia dan kode server tidak bisa diakses dari browser (403)', async () => {
    const handler = createFetchHandler({ ENABLE_SECURITY_HEADERS: 'true' }, memStore());

    const forbiddenPaths = [
      '/.env',
      '/.env.example',
      '/config/env.js',
      '/docs/AGENTS.md',
      '/docs/DESIGN.md',
      '/server.js',
      '/tests/siem.test.js'
    ];

    for (const blockedPath of forbiddenPaths) {
      const res = await handler(new Request(`http://127.0.0.1:4200${blockedPath}`));
      expect(res.status).toBe(403);
    }

    const indexRes = await handler(new Request('http://127.0.0.1:4200/'));
    expect(indexRes.status).toBe(200);
    expect(indexRes.headers.get('Content-Security-Policy')).toContain("script-src 'self'");
    expect(indexRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(indexRes.headers.get('X-Frame-Options')).toBe('DENY');
  });

  it('CONSOLE_ACCESS_TOKEN menutup dashboard, /health tetap bisa diakses', async () => {
    const handler = createFetchHandler({ CONSOLE_ACCESS_TOKEN: 'soc-operator-token' }, memStore());

    const healthRes = await handler(new Request('http://127.0.0.1:4200/health'));
    expect(healthRes.status).toBe(200);

    const unauth = await handler(new Request('http://127.0.0.1:4200/'));
    expect(unauth.status).toBe(401);

    const auth = await handler(
      new Request('http://127.0.0.1:4200/', {
        headers: { Authorization: 'Bearer soc-operator-token' }
      })
    );
    expect(auth.status).toBe(200);
  });

  it('HOST dan PORT kosong memakai nilai bawaan 0.0.0.0:4200', () => {
    expect(resolveServerConfig({ HOST: '', PORT: '' })).toEqual({ host: '0.0.0.0', port: 4200 });
    expect(resolveServerConfig({ HOST: '   ', PORT: '   ' })).toEqual({ host: '0.0.0.0', port: 4200 });
    expect(resolveServerConfig({ HOST: '127.0.0.1', PORT: '8080' })).toEqual({
      host: '127.0.0.1',
      port: 8080
    });
  });

  it('setiap script dan stylesheet di index.html terdaftar di server dan ada filenya', async () => {
    const html = readFileSync(join(SRC_DIR, 'index.html'), 'utf8');
    const scripts = [...html.matchAll(/<script defer src="([^"]+)"><\/script>/g)].map((m) => m[1]);
    const styles = [...html.matchAll(/<link rel="stylesheet" href="(css\/[^"]+)"/g)].map((m) => m[1]);
    expect(scripts).toEqual(APP_SCRIPTS);
    expect(styles).toEqual(APP_STYLES);

    const handler = createFetchHandler({ CONSOLE_ACCESS_TOKEN: 't' }, memStore());
    for (const file of [...APP_SCRIPTS, ...APP_STYLES]) {
      expect(existsSync(join(SRC_DIR, file))).toBe(true);
      const res = await handler(new Request(`http://127.0.0.1:4200/${file}`, { headers: { Authorization: 'Bearer t' } }));
      expect(res.status).toBe(200);
    }
  });

  it('index.html punya landmark aksesibilitas dan script dimuat dengan defer', () => {
    const html = readFileSync(join(SRC_DIR, 'index.html'), 'utf8');
    expect(html).toContain('<html lang="id" data-theme="dark">');
    expect(html).toContain('class="skip-link" href="#main-workspace"');
    expect(html).toContain('<header class="topbar">');
    expect(html).toContain('<nav id="primary-soc-nav"');
    expect(html).toContain('<main id="main-workspace"');
    expect(html).toContain('<footer class="console-footer">');
    expect(html).toContain('<script defer src="js/main.js"></script>');
    expect(html).not.toContain('user-scalable=no');
  });

  it('tampilan memakai palet resmi dan kerangka 100dvh (menu, topbar, area kerja)', () => {
    const tokens = readFileSync(join(SRC_DIR, 'css', 'tokens.css'), 'utf8').toLowerCase();
    for (const hex of ['#161e2f', '#242f49', '#384358', '#ffa586', '#b51a2b', '#541a2e', '#f8fafc', '#94a3b8']) {
      expect(tokens).toContain(hex);
    }
    const css = APP_STYLES.map((f) => readFileSync(join(SRC_DIR, f), 'utf8')).join('\n');
    // Warna lama (biru) tidak boleh tersisa, dan kaca hanya lewat token
    expect(css.toLowerCase().includes('#23408e')).toBe(false);
    expect(css.includes('transparent')).toBe(false);
    expect(css.replace(/backdrop-filter: var\(--glass-blur\)/g, '').includes('backdrop-filter')).toBe(false);
    expect(css).toContain('height: 100dvh');
    expect(css).toContain('overflow-y: auto');
  });

  it('.env tidak masuk image Docker dan container berjalan sebagai user non-root', () => {
    const dockerignore = readFileSync(join(REPO_ROOT, '.dockerignore'), 'utf8');
    const dockerfile = readFileSync(join(REPO_ROOT, 'Dockerfile'), 'utf8');
    const compose = readFileSync(join(REPO_ROOT, 'docker-compose.yml'), 'utf8');

    expect(dockerignore).toContain('.env');
    expect(dockerignore).toContain('.env.*');
    expect(dockerfile).toContain('USER bun');
    expect(compose).toContain('no-new-privileges:true');
    // Compose tidak boleh memaksa container berjalan sebagai root
    expect(compose).not.toMatch(/user:\s*["']?0:0/);
  });

  it('tidak ada karakter em dash di file proyek', () => {
    const rootFiles = ['.env.example', '.dockerignore', 'Dockerfile', 'docker-compose.yml', 'README.md']
      .map((rel) => join(REPO_ROOT, rel))
      .filter((f) => existsSync(f));
    for (const file of [...rootFiles, ...listSourceFiles()]) {
      const content = readFileSync(file, 'utf8');
      expect(content.includes('\u2014')).toBe(false);
    }
  });

  it('login dashboard memakai akun terenkripsi, /health dan ingest tetap bisa diakses', async () => {
    const key = 'test-dashboard-auth-key';
    const encrypted = encryptDashboardUsers(
      [{ username: 'admin@warden.local', password: 'WardenSIEM#2026!', role: 'SOC Admin' }],
      key
    );
    const handler = createFetchHandler({
      DASHBOARD_AUTH_KEY: key,
      DASHBOARD_USERS_ENCRYPTED: encrypted,
      ENABLE_SECURITY_HEADERS: 'true'
    }, memStore());

    const unauthIndex = await handler(new Request('http://127.0.0.1:4200/'));
    expect(unauthIndex.status).toBe(302);
    expect(unauthIndex.headers.get('Location')).toBe('/login');

    const loginPage = await handler(new Request('http://127.0.0.1:4200/login'));
    expect(loginPage.status).toBe(200);

    const healthRes = await handler(new Request('http://127.0.0.1:4200/health'));
    expect(healthRes.status).toBe(200);

    const badLogin = await handler(
      new Request('http://127.0.0.1:4200/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin@warden.local', password: 'wrong' })
      })
    );
    expect(badLogin.status).toBe(401);

    const goodLogin = await handler(
      new Request('http://127.0.0.1:4200/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin@warden.local', password: 'WardenSIEM#2026!' })
      })
    );
    expect(goodLogin.status).toBe(200);
    const setCookie = goodLogin.headers.get('Set-Cookie') || '';
    expect(setCookie).toContain('warden_session=');

    const cookiePair = setCookie.split(';')[0];
    const authIndex = await handler(
      new Request('http://127.0.0.1:4200/', {
        headers: { Cookie: cookiePair }
      })
    );
    expect(authIndex.status).toBe(200);
  });

  it('log mentah lama tetap dikorelasikan menjadi alert RUL-109 dan RUL-125', async () => {
    const handler = createFetchHandler({ ENABLE_SECURITY_HEADERS: 'true', SIEM_INGEST_API_KEY: 'k1' }, memStore());

    const ingestRes = await handler(
      new Request('http://127.0.0.1:4200/api/telemetry/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': 'k1' },
        body: JSON.stringify({
          log: {
            facility: 'auth',
            host: 'auth-portal.warden.local',
            sourceIp: '185.213.154.66',
            action: 'BRUTE_FORCE_BLOCKED',
            protocol: 'HTTP',
            username: 'admin@warden.local',
            vpnDetected: true,
            vpnProvider: 'Mullvad VPN',
            summary: 'Brute force via Mullvad VPN'
          }
        })
      })
    );
    expect(ingestRes.status).toBe(201);
    const body = await ingestRes.json();
    expect(body.ingestedLogs).toBe(1);
    expect(body.ingestedAlerts).toBe(2);
    const ruleIds = body.alerts.map((a) => a.ruleId);
    expect(ruleIds).toContain('RUL-109');
    expect(ruleIds).toContain('RUL-125');
  });

  it('log, alert, kasus, dan container tersimpan di SQLite', async () => {
    const store = createTelemetryStore(':memory:');
    store.upsertDiscoveredContainers([
      { id: 'abc123456789', name: 'dokploy-traefik', image: 'traefik:v3', state: 'running', status: 'Up', streaming: 'active' }
    ]);
    store.saveIncident({
      id: 'INC-900',
      title: 'Brute force incident',
      severity: 'high',
      status: 'open',
      ownerStation: '[SOC-T1]',
      openedUtc: '2026-12-02T16:00:00Z',
      affectedAssets: ['auth-portal'],
      linkedAlertIds: [],
      summary: 'Test SQLite incident',
      playbook: [],
      notes: []
    });

    const handler = createFetchHandler({ ENABLE_SECURITY_HEADERS: 'true' }, store);
    const feedRes = await handler(new Request('http://127.0.0.1:4200/api/telemetry/feed'));
    expect(feedRes.status).toBe(200);
    const feed = await feedRes.json();
    expect(feed.containers.length).toBe(1);
    expect(feed.containers[0].name).toBe('dokploy-traefik');
    expect(feed.incidents.length).toBe(1);
    expect(feed.incidents[0].id).toBe('INC-900');
  });

  it('semua script dashboard valid dan attack tree server umum bisa dianalisa', () => {
    const rulesCode = readFileSync(join(SRC_DIR, 'js', 'attack_tree_rules.js'), 'utf8');
    const win = {};
    new Function('window', rulesCode)(win);
    expect(win.WARDEN_ATTACK_TREE_RULES).toBeTruthy();

    for (const file of APP_SCRIPTS) {
      const code = readFileSync(join(SRC_DIR, file), 'utf8');
      expect(() => new Function('window', 'document', code)).not.toThrow();
    }

    const tree = win.WARDEN_ATTACK_TREE_RULES.analyze({
      targetId: 'INC-311',
      title: 'Gangguan Sertifikat TLS / ACME (dokploy-traefik)',
      alerts: [{ id: 'LOG-1', ruleId: 'SYS-TLS', affectedHost: 'dokploy-traefik', severity: 'high' }],
      rules: []
    });
    expect(tree.steps.length).toBeGreaterThan(0);
    expect(tree.matchedCount).toBe(1);
  });
});

describe('ZenPrimax: keamanan SIEM dan aturan korelasi', () => {
  const INGEST = 'ingest-key';
  const AUTH_KEY = 'auth-key';
  const users = encryptDashboardUsers(
    [
      { username: 'admin@warden.local', password: hashPassword('Admin#Pass1'), role: 'SOC Admin' },
      { username: 'analyst@warden.local', password: hashPassword('Analyst#Pass1'), role: 'SOC Analyst' }
    ],
    AUTH_KEY
  );
  const baseEnv = {
    SIEM_INGEST_API_KEY: INGEST,
    DASHBOARD_AUTH_KEY: AUTH_KEY,
    DASHBOARD_USERS_ENCRYPTED: users,
    CONSOLE_ACCESS_TOKEN: 'api-token'
  };
  const post = (handler, path, body, headers = {}) =>
    handler(
      new Request(`http://127.0.0.1:4200${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body)
      })
    );
  const login = async (handler, username, password, ip = '192.0.2.10') => {
    const res = await post(handler, '/api/auth/login', { username, password }, { 'X-Forwarded-For': ip });
    return { status: res.status, cookie: (res.headers.get('Set-Cookie') || '').split(';')[0] };
  };

  it('menolak ingest tanpa API key, termasuk saat key belum dikonfigurasi', async () => {
    const noKey = createFetchHandler({}, memStore());
    expect((await post(noKey, '/api/telemetry/ingest', { log: { action: 'AUTH_FAIL' } })).status).toBe(503);
    const handler = createFetchHandler(baseEnv, memStore());
    expect((await post(handler, '/api/ingest/app', { events: [] })).status).toBe(401);
  });

  it('menolak alert buatan pengirim: alert hanya boleh dibuat mesin korelasi', async () => {
    const store = memStore();
    const handler = createFetchHandler(baseEnv, store);
    const res = await post(handler, '/api/telemetry/ingest', { alert: { id: 'ALT-1', title: 'palsu', severity: 'critical' } }, { 'X-API-Key': INGEST });
    const body = await res.json();
    expect(body.rejectedAlerts).toBe(1);
    expect(store.getFeed().alerts.length).toBe(0);
  });

  it('cookie sesi tetap berlaku walau CONSOLE_ACCESS_TOKEN diisi, dan login dibatasi setelah 5 kali gagal', async () => {
    const handler = createFetchHandler(baseEnv, memStore());
    const ok = await login(handler, 'admin@warden.local', 'Admin#Pass1');
    expect(ok.status).toBe(200);
    const feed = await handler(new Request('http://127.0.0.1:4200/api/telemetry/feed', { headers: { Cookie: ok.cookie } }));
    expect(feed.status).toBe(200);
    const statuses = [];
    for (let i = 0; i < 6; i += 1) statuses.push((await login(handler, 'admin@warden.local', `salah${i}`, '203.0.113.99')).status);
    expect(statuses.slice(0, 5).every((s) => s === 401)).toBe(true);
    expect(statuses[5]).toBe(429);
  });

  it('hanya SOC Admin yang boleh menghapus data, dan setiap upaya tercatat di audit log', async () => {
    const store = memStore();
    const handler = createFetchHandler(baseEnv, store);
    const analyst = await login(handler, 'analyst@warden.local', 'Analyst#Pass1');
    expect((await post(handler, '/api/telemetry/clear', {}, { Cookie: analyst.cookie })).status).toBe(403);
    const admin = await login(handler, 'admin@warden.local', 'Admin#Pass1');
    expect((await post(handler, '/api/telemetry/clear', {}, { Cookie: admin.cookie })).status).toBe(200);
    const actions = store.getAuditLog().map((e) => e.action);
    expect(actions).toContain('telemetry.clear.denied');
    expect(actions).toContain('telemetry.clear');
  });

  it('mendeteksi Z01 sampai Z06 dari event ZenPrimax dan format Vercel Drains', async () => {
    const store = memStore();
    const handler = createFetchHandler(baseEnv, store);
    const send = (events) => post(handler, '/api/ingest/app', { events }, { 'X-API-Key': INGEST });
    await send(Array.from({ length: 25 }, (_, i) => ({ eventType: 'AUTH_FAIL', username: `u${i}@mail.test`, clientIp: `203.0.113.${i % 7}` })));
    await send(Array.from({ length: 9 }, (_, i) => ({ eventType: 'AUTH_FAIL', username: 'korban@mail.test', clientIp: `198.51.100.${i % 3}` })));
    await send([
      { eventType: 'AUTH_SUCCESS', username: 'korban@mail.test', clientIp: '198.51.100.1' },
      { eventType: 'CREDENTIAL_CHANGE', username: 'korban@mail.test', clientIp: '198.51.100.1' }
    ]);
    await send([1, 2, 3].map((i) => ({ eventType: 'AUTH_SUCCESS', username: 'premium@mail.test', clientIp: `10.0.0.${i}`, deviceId: `dev-${i}` })));
    await send([1, 2, 3].map((i) => ({ eventType: 'REFUND_REQUEST', username: 'refund@mail.test', orderId: `ORD-${i}`, amount: 99000 })));
    await post(
      handler,
      '/api/ingest/vercel',
      [{ id: 'v1', source: 'lambda', proxy: { clientIp: '192.0.2.66', path: '/api/orders?id=1%27%20OR%201=1', method: 'GET', statusCode: 200, userAgent: ['sqlmap'] } }],
      { 'X-API-Key': INGEST }
    );
    const rules = new Set(store.getFeed().alerts.map((a) => a.ruleId));
    for (const id of ['Z01', 'Z02', 'Z03', 'Z04', 'Z05', 'Z06']) {
      expect(rules.has(id)).toBe(true);
    }
    expect(store.getFeed().alerts.some((a) => a.ruleId === 'Z04' && a.severity === 'critical')).toBe(true);
  });

  it('mengenali brute force database dari log mentah PostgreSQL (kasus nyata di server)', () => {
    const store = memStore();
    for (let i = 0; i < 6; i += 1) {
      store.ingest({ log: { facility: 'docker', host: 'app-postgresql-1', action: 'CONTAINER_LOG', severity: 'critical', summary: 'FATAL:  password authentication failed for user "admin"' } });
    }
    const alerts = store.getFeed().alerts;
    expect(alerts.some((a) => a.ruleId === 'DB-AUTH')).toBe(true);
    expect(alerts.some((a) => a.ruleId === 'SYS-ERR')).toBe(false);
  });

  it('rantai hash mendeteksi perubahan data event setelah dicatat', async () => {
    const store = memStore();
    store.ingestEvents('zenprimax-app', [
      { eventType: 'AUTH_SUCCESS', username: 'a@mail.test', clientIp: '192.0.2.1' },
      { eventType: 'AUTH_FAIL', username: 'b@mail.test', clientIp: '192.0.2.2' },
      { eventType: 'REFUND_REQUEST', username: 'a@mail.test', orderId: 'ORD-9', amount: 10 }
    ]);
    expect(store.verifyIntegrity().events.intact).toBe(true);
    store.db.exec("UPDATE events SET amount = 1 WHERE seq = 3");
    const result = store.verifyIntegrity().events;
    expect(result.intact).toBe(false);
    expect(result.brokenAtSeq).toBe(3);
  });

  it('status aturan dan status alert disimpan di server (bukan hanya di browser)', async () => {
    const store = memStore();
    const handler = createFetchHandler(baseEnv, store);
    const admin = await login(handler, 'admin@warden.local', 'Admin#Pass1');
    const patchRule = await handler(
      new Request('http://127.0.0.1:4200/api/rules/Z03', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Cookie: admin.cookie },
        body: JSON.stringify({ enabled: false })
      })
    );
    expect(patchRule.status).toBe(200);
    expect(store.getRules().find((r) => r.id === 'Z03').enabled).toBe(false);
    store.ingestEvents('zenprimax-app', Array.from({ length: 12 }, () => ({ eventType: 'AUTH_FAIL', username: 'x@mail.test', clientIp: '192.0.2.5' })));
    expect(store.getFeed().alerts.some((a) => a.ruleId === 'Z03')).toBe(false);
  });

  it('Z07 membedakan lonjakan bot terkonsentrasi dari lonjakan pengguna sah yang tersebar', () => {
    const bot = memStore();
    const botEvents = [];
    for (let i = 0; i < 300; i += 1) {
      const ip = `198.18.0.${(i % 4) + 1}`;
      botEvents.push({ eventType: 'HTTP_REQUEST', clientIp: ip, route: i % 2 ? '/api/plans' : '/api/auth/login', method: i % 2 ? 'GET' : 'POST', statusCode: i % 2 ? 200 : 401 });
      if (i % 2 === 0) botEvents.push({ eventType: 'AUTH_FAIL', clientIp: ip, username: `t${i % 30}@mail.test` });
    }
    bot.ingestEvents('vercel', botEvents);
    const botZ07 = bot.getFeed().alerts.filter((a) => a.ruleId === 'Z07');
    expect(botZ07.length).toBe(1);
    expect(JSON.parse(botZ07[0].rawPayload).classification).toBe('concentrated-login-attack');

    const crowd = memStore();
    crowd.ingestEvents(
      'vercel',
      Array.from({ length: 300 }, (_, i) => ({ eventType: 'HTTP_REQUEST', clientIp: `10.10.${Math.floor(i / 200)}.${(i % 200) + 1}`, route: '/api/plans', method: 'GET', statusCode: 200 }))
    );
    const crowdZ07 = crowd.getFeed().alerts.filter((a) => a.ruleId === 'Z07');
    expect(crowdZ07.length).toBe(1);
    expect(JSON.parse(crowdZ07[0].rawPayload).classification).toBe('distributed-legit-like');
    expect(crowdZ07[0].severity).toBe('low');
  });
});
