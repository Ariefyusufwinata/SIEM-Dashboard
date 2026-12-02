import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import { encryptDashboardUsers } from '../auth.js';
import { buildPublicRuntimeConfig, loadAppEnv, resolveServerConfig } from '../config/env.js';
import { createFetchHandler } from '../server.js';
import { createTelemetryStore } from '../telemetry_store.js';

const SRC_DIR = join(import.meta.dir, '..');
const REPO_ROOT = join(SRC_DIR, '..');

describe('WARDEN Clean src/ Layout, .env Security & Anti-Slop Suite', () => {
  it('loads .env automatically and protects it via .gitignore', () => {
    const gitignore = readFileSync(join(REPO_ROOT, '.gitignore'), 'utf8');
    expect(gitignore).toContain('.env');
    expect(gitignore).toContain('!.env.example');
    expect(existsSync(join(REPO_ROOT, '.env.example'))).toBe(true);

    const loaded = loadAppEnv(undefined, {});
    expect(loaded.PUBLIC_APP_NAME).toBe('[WARDEN]');
    expect(loaded.PORT).toBe('4200');
  });

  it('isolates server-only secrets from /api/runtime-config public payload', async () => {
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

    const handler = createFetchHandler(mockEnv);
    const res = await handler(new Request('http://127.0.0.1:4200/api/runtime-config'));
    expect(res.status).toBe(200);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    const rawJson = await res.text();
    expect(rawJson).not.toContain('top-secret-ingest-key-999');
    expect(rawJson).not.toContain('SIEM_INGEST_API_KEY');
    expect(rawJson).not.toContain('https://siem-collector.internal:8443');
  });

  it('blocks HTTP access to /.env, /config, /docs, /server.js, and /tests with 403', async () => {
    const handler = createFetchHandler({ ENABLE_SECURITY_HEADERS: 'true' });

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

  it('enforces optional CONSOLE_ACCESS_TOKEN Bearer gate while keeping /health reachable', async () => {
    const handler = createFetchHandler({ CONSOLE_ACCESS_TOKEN: 'soc-operator-token' });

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

  it('defaults blank HOST and PORT env values safely to 0.0.0.0:4200 for container reverse proxies', () => {
    expect(resolveServerConfig({ HOST: '', PORT: '' })).toEqual({ host: '0.0.0.0', port: 4200 });
    expect(resolveServerConfig({ HOST: '   ', PORT: '   ' })).toEqual({ host: '0.0.0.0', port: 4200 });
    expect(resolveServerConfig({ HOST: '127.0.0.1', PORT: '8080' })).toEqual({
      host: '127.0.0.1',
      port: 8080
    });
  });

  it('loads initial [SAMPLE TELEMETRY] dataset with RFC 5737 addresses and valid MITRE IDs', () => {
    const dataCode = readFileSync(join(SRC_DIR, 'js', 'data.js'), 'utf8');
    const sandbox = { window: {} };
    new Function('window', dataCode)(sandbox.window);

    const data = sandbox.window.WARDEN_INITIAL_DATA;
    expect(data).toBeTruthy();
    expect(data.alerts.length).toBe(8);
    expect(data.hourlyBuckets.length).toBe(12);
    expect(data.logs.length).toBe(7);
    expect(data.rules.length).toBe(9);
    expect(data.incidents.length).toBe(2);

    for (const alert of data.alerts) {
      expect(alert.rawPayload).toContain('"sample_telemetry":true');
      expect(alert.mitreTechniqueId).toMatch(/^T\d{4}(\.\d{3})?$/);
    }
  });

  it('verifies semantic landmarks, accessible labels, and deferred scripts in src/index.html', () => {
    const html = readFileSync(join(SRC_DIR, 'index.html'), 'utf8');
    expect(html).toContain('<html lang="en" data-theme="light">');
    expect(html).toContain('class="skip-link" href="#main-workspace"');
    expect(html).toContain('<header class="topbar">');
    expect(html).toContain('<nav id="primary-soc-nav"');
    expect(html).toContain('<main id="main-workspace"');
    expect(html).toContain('<footer class="console-footer">');
    expect(html).toContain('<script defer src="js/data.js"></script>');
    expect(html).toContain('<script defer src="js/app.js"></script>');
    expect(html).not.toContain('user-scalable=no');
  });

  it('enforces solid component surfaces and stationary 100dvh shell frame (topbar, sidebar, footer)', () => {
    const css = readFileSync(join(SRC_DIR, 'css', 'styles.css'), 'utf8');
    expect(css.includes('transparent')).toBe(false);
    expect(css.includes('opacity:')).toBe(false);
    expect(css).toContain('height: 100dvh');
    expect(css).toContain('overflow-y: auto');
  });

  it('protects .env in .dockerignore and runs Dockerfile as non-root bun user', () => {
    const dockerignore = readFileSync(join(REPO_ROOT, '.dockerignore'), 'utf8');
    const dockerfile = readFileSync(join(REPO_ROOT, 'Dockerfile'), 'utf8');
    const compose = readFileSync(join(REPO_ROOT, 'docker-compose.yml'), 'utf8');

    expect(dockerignore).toContain('.env');
    expect(dockerignore).toContain('.env.*');
    expect(dockerfile).toContain('USER bun');
    expect(compose).toContain('no-new-privileges:true');
  });

  it('enforces zero em-dash characters across all root and src files (R-02)', () => {
    const rootFiles = ['.env', '.env.example', '.dockerignore', 'Dockerfile', 'docker-compose.yml', 'README.md'];
    const srcFiles = [
      'config/env.js',
      'docs/AGENTS.md',
      'docs/DESIGN.md',
      'index.html',
      'css/styles.css',
      'js/data.js',
      'js/app.js',
      'server.js'
    ];

    for (const rel of rootFiles) {
      const content = readFileSync(join(REPO_ROOT, rel), 'utf8');
      expect(content.includes('\u2014')).toBe(false);
      expect(content.includes(' -- ')).toBe(false);
    }

    for (const rel of srcFiles) {
      const content = readFileSync(join(SRC_DIR, rel), 'utf8');
      expect(content.includes('\u2014')).toBe(false);
      expect(content.includes(' -- ')).toBe(false);
    }
  });

  it('protects SIEM-Dashboard with encrypted env login gate while keeping /health and /api/telemetry/ingest accessible', async () => {
    const key = 'test-dashboard-auth-key';
    const encrypted = encryptDashboardUsers(
      [{ username: 'admin@warden.local', password: 'WardenSIEM#2026!', role: 'SOC Admin' }],
      key
    );
    const handler = createFetchHandler({
      DASHBOARD_AUTH_KEY: key,
      DASHBOARD_USERS_ENCRYPTED: encrypted,
      ENABLE_SECURITY_HEADERS: 'true'
    });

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

  it('correlates pure raw logs into RUL-109 and RUL-125 alerts inside SIEM-Dashboard', async () => {
    const handler = createFetchHandler({ ENABLE_SECURITY_HEADERS: 'true' });

    const ingestRes = await handler(
      new Request('http://127.0.0.1:4200/api/telemetry/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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

  it('persists logs, alerts, incidents, and discovered containers in bun:sqlite', async () => {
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

  it('parses attack_tree_rules.js and app.js cleanly and resolves general server Attack Tree', () => {
    const rulesCode = readFileSync(join(SRC_DIR, 'js', 'attack_tree_rules.js'), 'utf8');
    const appCode = readFileSync(join(SRC_DIR, 'js', 'app.js'), 'utf8');
    const win = {};
    new Function('window', rulesCode)(win);
    expect(win.WARDEN_ATTACK_TREE_RULES).toBeTruthy();

    // Ensure app.js parses without SyntaxError
    expect(() => new Function('window', 'document', appCode)).not.toThrow();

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
