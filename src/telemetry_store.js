import { createHash, randomUUID } from 'crypto';
import { createCorrelationEngine } from './correlation_engine.js';
import { createDatabase } from './db.js';
import { RULE_CATALOG, createZenprimaxRules } from './zenprimax_rules.js';

// Retensi berbasis waktu, bukan jumlah baris, agar bukti tidak terdorong keluar oleh log ramai.
const LOG_RETENTION_DAYS = Number(process.env.LOG_RETENTION_DAYS) || 30;
const EVENT_RETENTION_DAYS = Number(process.env.EVENT_RETENTION_DAYS) || 30;
const MAX_LOGS = Number(process.env.MAX_LOGS) || 200000;
const FEED_ALERT_LIMIT = 300;
const FEED_LOG_LIMIT = 500;
const GENESIS_HASH = '0'.repeat(64);

export const EVENT_TYPES = new Set([
  'AUTH_SUCCESS',
  'AUTH_FAIL',
  'LOGOUT',
  'PASSWORD_RESET_REQUEST',
  'CREDENTIAL_CHANGE',
  'SUBSCRIPTION_ACTIVE',
  'SUBSCRIPTION_CHANGE',
  'TRANSACTION',
  'REFUND_REQUEST',
  'WARRANTY_CLAIM',
  'ORDER_VIEW',
  'HTTP_REQUEST',
  'FIREWALL_BLOCK',
  'RESPONSE_ACTION'
]);

const ALLOWED_DISPOSITIONS = new Set(['unacknowledged', 'investigating', 'escalated', 'suppressed', 'resolved']);

const EVENT_SEVERITY = {
  AUTH_FAIL: 'medium',
  FIREWALL_BLOCK: 'high',
  CREDENTIAL_CHANGE: 'medium',
  REFUND_REQUEST: 'medium',
  WARRANTY_CLAIM: 'medium',
  RESPONSE_ACTION: 'high'
};

const AUTH_TACTICS = new Set(['Credential Access', 'Defense Evasion', 'Persistence', 'Collection']);
const HOST_RULES = new Set(['SYS-ERR', 'SYS-TLS', 'DB-AUTH']);

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function newId(prefix) {
  return `${prefix}-${randomUUID().slice(0, 8).toUpperCase()}`;
}

function formatHourBucket(isoString) {
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) {
    return '00:00';
  }
  return `${String(d.getUTCHours()).padStart(2, '0')}:00`;
}

function sanitizeSeverity(value) {
  const v = String(value || '').toLowerCase();
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low') {
    return v;
  }
  return 'medium';
}

function clip(value, max = 300) {
  if (value === undefined || value === null || value === '') return null;
  return String(value).slice(0, max);
}

function mapAlertRow(row) {
  return {
    id: row.id,
    ruleId: row.rule_id,
    title: row.title,
    severity: row.severity,
    disposition: row.disposition,
    mitreTactic: row.mitre_tactic,
    mitreTechniqueId: row.mitre_technique_id,
    mitreTechniqueName: row.mitre_technique_name,
    affectedHost: row.affected_host,
    hostIsolated: Boolean(row.host_isolated),
    sourceIp: row.source_ip,
    destinationIp: row.destination_ip,
    destinationPort: row.destination_port,
    protocol: row.protocol,
    eventCount: row.event_count,
    hourBucket: row.hour_bucket,
    firstSeenUtc: row.first_seen_utc,
    lastSeenUtc: row.last_seen_utc,
    processName: row.process_name,
    processSha256: row.process_sha256,
    linkedIncidentId: row.linked_incident_id || undefined,
    dedupeKey: row.dedupe_key || undefined,
    rawPayload: row.raw_payload
  };
}

function mapLogRow(row) {
  return {
    id: row.id,
    timestampUtc: row.timestamp_utc,
    severity: row.severity,
    facility: row.facility,
    host: row.host,
    sourceIp: row.source_ip,
    destinationIp: row.destination_ip,
    action: row.action,
    protocol: row.protocol,
    summary: row.summary,
    rawSyslog: row.raw_syslog
  };
}

function mapIncidentRow(row) {
  return {
    id: row.id,
    title: row.title,
    severity: row.severity,
    status: row.status,
    ownerStation: row.owner_station,
    openedUtc: row.opened_utc,
    affectedAssets: JSON.parse(row.affected_assets_json || '[]'),
    linkedAlertIds: JSON.parse(row.linked_alert_ids_json || '[]'),
    summary: row.summary,
    playbook: JSON.parse(row.playbook_json || '[]'),
    notes: JSON.parse(row.notes_json || '[]')
  };
}

// Kanonisasi isi event untuk hash: urutan field tetap supaya hasil hash bisa dihitung ulang.
function canonicalEvent(e) {
  return JSON.stringify([
    e.id, e.tsMs, e.tsUtc, e.receivedUtc, e.source, e.eventType, e.userId, e.username, e.sessionId,
    e.clientIp, e.userAgent, e.deviceId, e.orderId, e.amount, e.route, e.method, e.statusCode, e.wafAction, e.extraJson
  ]);
}

function describeEvent(e) {
  const who = e.username ? `akun ${e.username}` : 'pengunjung';
  switch (e.eventType) {
    case 'AUTH_SUCCESS': return `Login berhasil oleh ${who} dari ${e.clientIp}`;
    case 'AUTH_FAIL': return `Login gagal untuk ${who} dari ${e.clientIp}`;
    case 'LOGOUT': return `Logout ${who}`;
    case 'PASSWORD_RESET_REQUEST': return `Permintaan reset kata sandi untuk ${who} dari ${e.clientIp}`;
    case 'CREDENTIAL_CHANGE': return `Kredensial ${who} diganti dari ${e.clientIp}`;
    case 'SUBSCRIPTION_ACTIVE': return `Langganan aktif ${who}`;
    case 'SUBSCRIPTION_CHANGE': return `Perubahan langganan ${who}`;
    case 'TRANSACTION': return `Transaksi ${e.orderId || ''} oleh ${who} senilai ${e.amount ?? '-'}`;
    case 'REFUND_REQUEST': return `Pengajuan refund pesanan ${e.orderId || '-'} oleh ${who}`;
    case 'WARRANTY_CLAIM': return `Klaim garansi pesanan ${e.orderId || '-'} oleh ${who}`;
    case 'ORDER_VIEW': return `Akses pesanan ${e.orderId || '-'} oleh ${who} (status ${e.statusCode})`;
    case 'HTTP_REQUEST': return `${e.method || 'GET'} ${e.route || '/'} ${e.statusCode ?? ''} dari ${e.clientIp}`;
    case 'FIREWALL_BLOCK': return `Firewall memblokir ${e.method || ''} ${e.route || ''} dari ${e.clientIp} (${e.wafAction || 'deny'})`;
    case 'RESPONSE_ACTION': return `Tindakan respons: ${e.route || ''} oleh ${e.username || 'analis'}`;
    default: return `${e.eventType} dari ${e.clientIp}`;
  }
}

// Adapter format Vercel Drains (JSON array). Field mengikuti dokumentasi Log Drains:
// source (edge/lambda/static/firewall/...), proxy.{clientIp,path,method,statusCode,userAgent,wafAction}.
export function mapVercelDrainEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const proxy = entry.proxy && typeof entry.proxy === 'object' ? entry.proxy : {};
  const src = String(entry.source || '');
  const waf = proxy.wafAction ? String(proxy.wafAction) : null;
  const blocked = src === 'firewall' || (waf && waf !== 'log' && waf !== 'bypass');
  const rawPath = String(proxy.path || entry.path || '/');
  const qIdx = rawPath.indexOf('?');
  const extra = { vercelSource: src, host: proxy.host || entry.host || null, region: proxy.region || null };
  if (qIdx >= 0) extra.query = rawPath.slice(qIdx + 1);
  if (entry.zpExtra && typeof entry.zpExtra === 'object') Object.assign(extra, entry.zpExtra);
  return {
    id: entry.id ? `vrc-${entry.id}` : undefined,
    timestampUtc: proxy.timestamp || entry.timestamp,
    eventType: blocked ? 'FIREWALL_BLOCK' : 'HTTP_REQUEST',
    clientIp: proxy.clientIp,
    userAgent: Array.isArray(proxy.userAgent) ? proxy.userAgent[0] : proxy.userAgent,
    route: qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath,
    method: proxy.method,
    statusCode: proxy.statusCode ?? entry.statusCode,
    wafAction: waf,
    extra
  };
}

export function createTelemetryStore(dbPath) {
  const db = createDatabase(dbPath);
  let updatedAt = new Date().toISOString();

  const ruleStateStmt = db.query('SELECT rule_id, enabled FROM rule_state');
  const ruleState = new Map(ruleStateStmt.all().map((r) => [r.rule_id, Boolean(r.enabled)]));
  const isEnabled = (ruleId) => (ruleState.has(ruleId) ? ruleState.get(ruleId) : true);

  const correlator = createCorrelationEngine(isEnabled);
  const zenRules = createZenprimaxRules(db, isEnabled);

  const insertLogStmt = db.query(`
    INSERT INTO logs (
      id, timestamp_utc, severity, facility, host, source_ip, destination_ip,
      action, protocol, summary, raw_syslog
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const findOpenAlertByDedupeStmt = db.query(`
    SELECT * FROM alerts WHERE dedupe_key = ? AND disposition IN ('unacknowledged', 'investigating') LIMIT 1
  `);
  const updateDedupeAlertStmt = db.query(`
    UPDATE alerts
    SET severity = ?, title = ?, event_count = ?, last_seen_utc = ?, hour_bucket = ?, raw_payload = ?
    WHERE id = ?
  `);
  const insertAlertStmt = db.query(`
    INSERT INTO alerts (
      id, rule_id, title, severity, disposition, mitre_tactic, mitre_technique_id,
      mitre_technique_name, affected_host, host_isolated, source_ip, destination_ip,
      destination_port, protocol, event_count, hour_bucket, first_seen_utc, last_seen_utc,
      process_name, process_sha256, linked_incident_id, dedupe_key, raw_payload
    ) VALUES (?, ?, ?, ?, 'unacknowledged', ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
  `);
  const lastEventHashStmt = db.query('SELECT hash FROM events ORDER BY seq DESC LIMIT 1');
  const eventExistsStmt = db.query('SELECT 1 FROM events WHERE id = ?');
  const insertEventStmt = db.query(`
    INSERT INTO events (
      id, ts_ms, ts_utc, received_utc, source, event_type, user_id, username, session_id, client_ip,
      user_agent, device_id, order_id, amount, route, method, status_code, waf_action, extra_json, prev_hash, hash
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const lastAuditHashStmt = db.query('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1');
  const insertAuditStmt = db.query(`
    INSERT INTO audit_log (ts_utc, actor, action, target, detail_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  function severitySeverityRank(s) {
    return { critical: 4, high: 3, medium: 2, low: 1 }[s] || 1;
  }

  function upsertAlert(raw) {
    const nowIso = new Date().toISOString();
    const lastSeenUtc = raw.lastSeenUtc || nowIso;
    const normalized = {
      ruleId: String(raw.ruleId || 'UNKNOWN'),
      title: String(raw.title || 'Security alert'),
      severity: sanitizeSeverity(raw.severity),
      mitreTactic: String(raw.mitreTactic || 'Unknown'),
      mitreTechniqueId: String(raw.mitreTechniqueId || '-'),
      mitreTechniqueName: String(raw.mitreTechniqueName || '-'),
      affectedHost: String(raw.affectedHost || 'unknown-host'),
      sourceIp: String(raw.sourceIp || '0.0.0.0'),
      destinationIp: String(raw.destinationIp || '-'),
      destinationPort: Number(raw.destinationPort) || 443,
      protocol: String(raw.protocol || 'HTTP'),
      eventCount: Number(raw.eventCount) || 1,
      hourBucket: formatHourBucket(lastSeenUtc),
      firstSeenUtc: raw.firstSeenUtc || nowIso,
      lastSeenUtc,
      processName: String(raw.processName || 'siem-correlator'),
      dedupeKey: raw.dedupeKey ? String(raw.dedupeKey) : null,
      rawPayload: typeof raw.rawPayload === 'string' ? raw.rawPayload : JSON.stringify(raw.rawPayload || {})
    };
    // Sidik jari isi alert (bukan hash file proses) agar alert bisa dicocokkan dengan bukti mentahnya.
    const fingerprint = sha256(`${normalized.ruleId}|${normalized.dedupeKey}|${normalized.rawPayload}`);

    if (normalized.dedupeKey) {
      const existingRow = findOpenAlertByDedupeStmt.get(normalized.dedupeKey);
      if (existingRow) {
        const nextCount = Math.max((Number(existingRow.event_count) || 1) + 1, normalized.eventCount);
        const nextSeverity =
          severitySeverityRank(normalized.severity) >= severitySeverityRank(existingRow.severity)
            ? normalized.severity
            : existingRow.severity;
        updateDedupeAlertStmt.run(
          nextSeverity, normalized.title, nextCount, normalized.lastSeenUtc, normalized.hourBucket, normalized.rawPayload, existingRow.id
        );
        return { ...mapAlertRow(existingRow), severity: nextSeverity, title: normalized.title, eventCount: nextCount, lastSeenUtc: normalized.lastSeenUtc };
      }
    }

    const id = newId('ALT');
    insertAlertStmt.run(
      id, normalized.ruleId, normalized.title, normalized.severity, normalized.mitreTactic, normalized.mitreTechniqueId,
      normalized.mitreTechniqueName, normalized.affectedHost, normalized.sourceIp, normalized.destinationIp,
      normalized.destinationPort, normalized.protocol, normalized.eventCount, normalized.hourBucket,
      normalized.firstSeenUtc, normalized.lastSeenUtc, normalized.processName, fingerprint, normalized.dedupeKey,
      normalized.rawPayload
    );
    return { id, disposition: 'unacknowledged', hostIsolated: false, processSha256: fingerprint, ...normalized };
  }

  function normalizeLog(raw) {
    const nowIso = new Date().toISOString();
    return {
      id: newId('LOG'),
      timestampUtc: clip(raw.timestampUtc, 40) || nowIso,
      severity: sanitizeSeverity(raw.severity),
      facility: String(raw.facility || 'auth').slice(0, 60),
      host: String(raw.host || 'unknown-host').slice(0, 120),
      sourceIp: String(raw.sourceIp || 'unknown').slice(0, 64),
      destinationIp: String(raw.destinationIp || '-').slice(0, 64),
      action: String(raw.action || 'CONTAINER_LOG').slice(0, 60),
      protocol: String(raw.protocol || 'HTTP').slice(0, 20),
      summary: String(raw.summary || 'Telemetry event').slice(0, 500),
      rawSyslog: String(raw.rawSyslog || raw.summary || '').slice(0, 4000)
    };
  }

  function insertLog(normalized) {
    insertLogStmt.run(
      normalized.id, normalized.timestampUtc, normalized.severity, normalized.facility, normalized.host,
      normalized.sourceIp, normalized.destinationIp, normalized.action, normalized.protocol, normalized.summary,
      normalized.rawSyslog
    );
  }

  let pruneCounter = 0;
  function pruneOldRecords() {
    pruneCounter += 1;
    if (pruneCounter % 200 !== 0) return;
    const logCutoff = new Date(Date.now() - LOG_RETENTION_DAYS * 86400_000).toISOString();
    db.query('DELETE FROM logs WHERE timestamp_utc < ?').run(logCutoff);
    db.exec(`DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY timestamp_utc DESC LIMIT ${MAX_LOGS})`);
    // Event berantai hash tidak dihapus sebagian di tengah: hanya event tertua di luar retensi.
    db.query('DELETE FROM events WHERE ts_ms < ?').run(Date.now() - EVENT_RETENTION_DAYS * 86400_000);
  }

  // Jalur lama: log mentah (container, portal use case). Alert dari pengirim DITOLAK.
  function ingest(payload) {
    const incomingLogs = [];
    let rejectedAlerts = 0;
    if (payload && (payload.alert || payload.alerts)) {
      rejectedAlerts = (payload.alerts ? payload.alerts.length : 0) + (payload.alert ? 1 : 0);
    }
    if (payload && payload.log && typeof payload.log === 'object') incomingLogs.push(payload.log);
    if (payload && Array.isArray(payload.logs)) incomingLogs.push(...payload.logs);
    if (payload && !payload.alert && !payload.alerts && !payload.log && !payload.logs &&
        (payload.summary || payload.rawSyslog || payload.action)) {
      incomingLogs.push(payload);
    }

    const processedLogs = [];
    const processedAlerts = [];
    const tx = db.transaction(() => {
      for (const rawLog of incomingLogs.slice(0, 1000)) {
        if (!rawLog || typeof rawLog !== 'object') continue;
        const normalized = normalizeLog(rawLog);
        insertLog(normalized);
        processedLogs.push(normalized);
        for (const a of correlator.evaluateLog(normalized, rawLog)) {
          processedAlerts.push(upsertAlert(a));
        }
      }
      pruneOldRecords();
    });
    tx();
    updatedAt = new Date().toISOString();
    return {
      ingestedLogs: processedLogs.length,
      ingestedAlerts: processedAlerts.length,
      rejectedAlerts,
      alerts: processedAlerts,
      logs: processedLogs
    };
  }

  function normalizeEvent(raw, source) {
    const now = Date.now();
    const receivedUtc = new Date(now).toISOString();
    let tsMs = Date.parse(raw.timestampUtc || raw.timestamp || '');
    if (typeof raw.timestamp === 'number') tsMs = raw.timestamp;
    // Waktu dari pengirim dipakai hanya jika masuk akal, untuk mencegah manipulasi jendela korelasi.
    if (!Number.isFinite(tsMs) || tsMs > now + 5 * 60_000 || tsMs < now - 7 * 86400_000) tsMs = now;
    const eventType = String(raw.eventType || '').toUpperCase();
    const extra = raw.extra && typeof raw.extra === 'object' ? raw.extra : {};
    let extraJson = JSON.stringify(extra);
    if (extraJson.length > 4000) extraJson = JSON.stringify({ truncated: true });
    const amount = Number(raw.amount);
    const statusCode = Number(raw.statusCode);
    let id = clip(raw.id, 80) || newId('EVT');
    if (eventExistsStmt.get(id)) id = newId('EVT');
    return {
      id,
      tsMs,
      tsUtc: new Date(tsMs).toISOString(),
      receivedUtc,
      source,
      eventType,
      userId: clip(raw.userId, 80),
      username: clip(raw.username ? String(raw.username).toLowerCase() : null, 160),
      sessionId: clip(raw.sessionId, 120),
      clientIp: clip(raw.clientIp, 64) || 'unknown',
      userAgent: clip(raw.userAgent, 300),
      deviceId: clip(raw.deviceId, 120),
      orderId: clip(raw.orderId, 80),
      amount: Number.isFinite(amount) ? amount : null,
      route: clip(raw.route, 300),
      method: clip(raw.method, 10),
      statusCode: Number.isFinite(statusCode) ? statusCode : null,
      wafAction: clip(raw.wafAction, 30),
      extra,
      extraJson
    };
  }

  // Jalur baru: event terstruktur (Activity Log ZenPrimax, Vercel Drains, konsol SIEM sendiri).
  function ingestEvents(source, rawEvents) {
    const list = Array.isArray(rawEvents) ? rawEvents.slice(0, 2000) : [];
    const accepted = [];
    const rejected = [];
    const alerts = [];
    let lastHttp = null;
    const tx = db.transaction(() => {
      let prevHash = (lastEventHashStmt.get() || {}).hash || GENESIS_HASH;
      for (const raw of list) {
        if (!raw || typeof raw !== 'object' || !EVENT_TYPES.has(String(raw.eventType || '').toUpperCase())) {
          rejected.push(raw && raw.eventType ? String(raw.eventType).slice(0, 40) : 'invalid');
          continue;
        }
        const e = normalizeEvent(raw, source);
        const hash = sha256(prevHash + canonicalEvent(e));
        insertEventStmt.run(
          e.id, e.tsMs, e.tsUtc, e.receivedUtc, e.source, e.eventType, e.userId, e.username, e.sessionId,
          e.clientIp, e.userAgent, e.deviceId, e.orderId, e.amount, e.route, e.method, e.statusCode, e.wafAction,
          e.extraJson, prevHash, hash
        );
        prevHash = hash;
        accepted.push(e.id);

        // Cermin ke tabel logs supaya tampil di halaman "Catatan Aktivitas" dashboard.
        // Request HTTP biasa yang sukses tidak dicerminkan agar halaman tidak dibanjiri.
        const isRoutineHttp = e.eventType === 'HTTP_REQUEST' && e.statusCode !== null && e.statusCode < 400;
        if (!isRoutineHttp) {
          insertLog({
            id: `LOG-${e.id}`,
            timestampUtc: e.tsUtc,
            severity: EVENT_SEVERITY[e.eventType] || (e.statusCode >= 400 ? 'medium' : 'low'),
            facility: source,
            host: e.route || 'zenprimax-lab',
            sourceIp: e.clientIp,
            destinationIp: e.username || '-',
            action: e.eventType,
            protocol: 'HTTPS',
            summary: describeEvent(e),
            rawSyslog: JSON.stringify({ ...e, extraJson: undefined, extra: e.extra })
          });
        }

        for (const a of zenRules.evaluate(e)) {
          alerts.push(upsertAlert(a));
        }
        if (e.eventType === 'HTTP_REQUEST' || e.eventType === 'FIREWALL_BLOCK') lastHttp = e;
      }
      for (const a of zenRules.evaluateBatchEnd(lastHttp)) {
        alerts.push(upsertAlert(a));
      }
      pruneOldRecords();
    });
    tx();
    updatedAt = new Date().toISOString();
    return { accepted: accepted.length, rejected: rejected.length, rejectedTypes: [...new Set(rejected)], alerts };
  }

  function recordAudit(actor, action, target, detail = {}) {
    const ts = new Date().toISOString();
    const prev = (lastAuditHashStmt.get() || {}).hash || GENESIS_HASH;
    const detailJson = JSON.stringify(detail);
    const hash = sha256(prev + JSON.stringify([ts, actor, action, target, detailJson]));
    insertAuditStmt.run(ts, String(actor), String(action), String(target), detailJson, prev, hash);
    updatedAt = ts;
  }

  function getAuditLog(limit = 200) {
    return db
      .query('SELECT seq, ts_utc AS tsUtc, actor, action, target, detail_json AS detailJson FROM audit_log ORDER BY seq DESC LIMIT ?')
      .all(limit)
      .map((r) => ({ ...r, detail: JSON.parse(r.detailJson || '{}'), detailJson: undefined }));
  }

  // Hitung ulang rantai hash events dan audit_log. Hasil "intact: false" berarti ada data yang diubah.
  function verifyIntegrity() {
    function check(rows, toCanonical) {
      let expectedPrev = null;
      for (const r of rows) {
        if (expectedPrev !== null && r.prev_hash !== expectedPrev) {
          return { intact: false, brokenAtSeq: r.seq, reason: 'prev_hash tidak cocok (ada baris yang dihapus atau disisipkan)' };
        }
        if (sha256(r.prev_hash + toCanonical(r)) !== r.hash) {
          return { intact: false, brokenAtSeq: r.seq, reason: 'isi baris berubah setelah dicatat' };
        }
        expectedPrev = r.hash;
      }
      return { intact: true, checked: rows.length };
    }
    const events = check(db.query('SELECT * FROM events ORDER BY seq ASC').all(), (r) =>
      canonicalEvent({
        id: r.id, tsMs: r.ts_ms, tsUtc: r.ts_utc, receivedUtc: r.received_utc, source: r.source, eventType: r.event_type,
        userId: r.user_id, username: r.username, sessionId: r.session_id, clientIp: r.client_ip, userAgent: r.user_agent,
        deviceId: r.device_id, orderId: r.order_id, amount: r.amount, route: r.route, method: r.method,
        statusCode: r.status_code, wafAction: r.waf_action, extraJson: r.extra_json
      })
    );
    const audit = check(db.query('SELECT * FROM audit_log ORDER BY seq ASC').all(), (r) =>
      JSON.stringify([r.ts_utc, r.actor, r.action, r.target, r.detail_json])
    );
    return { checkedAt: new Date().toISOString(), events, audit };
  }

  function getAlert(alertId) {
    const row = db.query('SELECT * FROM alerts WHERE id = ?').get(alertId);
    return row ? mapAlertRow(row) : null;
  }

  function updateAlert(alertId, patch = {}, actor = 'unknown') {
    const existing = db.query('SELECT * FROM alerts WHERE id = ?').get(alertId);
    if (!existing) return null;
    let nextDisposition = existing.disposition;
    if (patch.disposition !== undefined) {
      if (!ALLOWED_DISPOSITIONS.has(String(patch.disposition))) {
        throw new Error('Disposition tidak valid');
      }
      nextDisposition = String(patch.disposition);
    }
    const nextIsolated = patch.hostIsolated !== undefined ? (patch.hostIsolated ? 1 : 0) : existing.host_isolated;
    const nextLinked =
      patch.linkedIncidentId !== undefined ? String(patch.linkedIncidentId).slice(0, 40) : existing.linked_incident_id;
    db.query('UPDATE alerts SET disposition = ?, host_isolated = ?, linked_incident_id = ? WHERE id = ?').run(
      nextDisposition, nextIsolated, nextLinked, alertId
    );
    recordAudit(actor, 'alert.update', alertId, {
      from: { disposition: existing.disposition, hostIsolated: Boolean(existing.host_isolated) },
      to: { disposition: nextDisposition, hostIsolated: Boolean(nextIsolated), linkedIncidentId: nextLinked }
    });
    return mapAlertRow(db.query('SELECT * FROM alerts WHERE id = ?').get(alertId));
  }

  function saveIncident(incident, actor = 'unknown') {
    if (!incident || !incident.id) return null;
    const id = String(incident.id).slice(0, 40);
    const existed = db.query('SELECT 1 FROM incidents WHERE id = ?').get(id);
    db.query(`
      INSERT OR REPLACE INTO incidents (
        id, title, severity, status, owner_station, opened_utc,
        affected_assets_json, linked_alert_ids_json, summary, playbook_json, notes_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      String(incident.title || 'Incident').slice(0, 300),
      sanitizeSeverity(incident.severity),
      String(incident.status || 'open').slice(0, 30),
      String(incident.ownerStation || '[SOC-T1]').slice(0, 60),
      String(incident.openedUtc || new Date().toISOString()).slice(0, 40),
      JSON.stringify(incident.affectedAssets || []),
      JSON.stringify(incident.linkedAlertIds || []),
      String(incident.summary || '').slice(0, 4000),
      JSON.stringify(incident.playbook || []),
      JSON.stringify(incident.notes || [])
    );
    recordAudit(actor, existed ? 'incident.update' : 'incident.create', id, {
      status: incident.status, linkedAlertIds: incident.linkedAlertIds || []
    });
    return incident;
  }

  function setRuleEnabled(ruleId, enabled, actor) {
    if (!RULE_CATALOG.some((r) => r.id === ruleId)) return null;
    const ts = new Date().toISOString();
    db.query('INSERT OR REPLACE INTO rule_state (rule_id, enabled, updated_utc, updated_by) VALUES (?, ?, ?, ?)').run(
      ruleId, enabled ? 1 : 0, ts, actor
    );
    ruleState.set(ruleId, Boolean(enabled));
    recordAudit(actor, enabled ? 'rule.enable' : 'rule.disable', ruleId);
    return { id: ruleId, enabled: Boolean(enabled) };
  }

  function getRules() {
    const since = new Date(Date.now() - 86400_000).toISOString();
    const hits = new Map(
      db.query('SELECT rule_id, COUNT(*) AS n FROM alerts WHERE last_seen_utc >= ? GROUP BY rule_id').all(since).map((r) => [r.rule_id, r.n])
    );
    return RULE_CATALOG.map((r) => ({
      id: r.id,
      name: r.name,
      severity: r.severity,
      mitreTactic: r.mitreTactic,
      mitreTechniqueId: r.mitreTechniqueId,
      logSource: r.logSource,
      enabled: isEnabled(r.id),
      thresholdCount: r.thresholdCount,
      windowMinutes: r.windowMinutes,
      hits24h: hits.get(r.id) || 0,
      falsePositiveNote: r.falsePositiveNote,
      sigmaYaml: r.logic
    }));
  }

  function upsertDiscoveredContainers(containers = []) {
    const nowIso = new Date().toISOString();
    const stmt = db.query(`
      INSERT OR REPLACE INTO discovered_containers (
        id, name, image, state, status, streaming, last_seen_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    const tx = db.transaction(() => {
      db.exec('DELETE FROM discovered_containers');
      for (const c of containers) {
        stmt.run(
          String(c.id || ''), String(c.name || ''), String(c.image || 'unknown'), String(c.state || 'unknown'),
          String(c.status || ''), String(c.streaming || 'idle'), nowIso
        );
      }
    });
    tx();
  }

  function getDiscoveredContainers() {
    return db
      .query('SELECT id, name, image, state, status, streaming, last_seen_utc AS lastSeenUtc FROM discovered_containers ORDER BY name ASC')
      .all();
  }

  function getEventStats() {
    return db
      .query(`SELECT source, event_type AS eventType, COUNT(*) AS n FROM events WHERE ts_ms >= ? GROUP BY source, event_type ORDER BY n DESC`)
      .all(Date.now() - 86400_000);
  }

  // Data grafik aktivitas. range: '24h' (per jam, riwayat 7 hari), '60m' (per menit, riwayat 6 jam),
  // atau 'day' dengan date=YYYY-MM-DD (satu hari kalender WIB, 24 titik per jam).
  const WIB_OFFSET_MS = 7 * 3600_000;
  const activityEventsStmt = db.query(`
    SELECT CAST((ts_ms - ?1) / ?2 AS INTEGER) AS b,
           SUM(event_type IN ('HTTP_REQUEST', 'FIREWALL_BLOCK')) AS requests,
           SUM(event_type = 'FIREWALL_BLOCK') AS blocked,
           SUM(event_type = 'AUTH_FAIL') AS authFail,
           SUM(event_type = 'AUTH_SUCCESS') AS authSuccess,
           SUM(event_type IN ('REFUND_REQUEST', 'WARRANTY_CLAIM')) AS claims,
           SUM(event_type = 'CREDENTIAL_CHANGE') AS credChanges,
           COUNT(DISTINCT client_ip) AS ips
    FROM events WHERE ts_ms >= ?1 AND ts_ms < ?3 GROUP BY b
  `);
  const activityAlertsStmt = db.query(
    'SELECT severity, last_seen_utc FROM alerts WHERE last_seen_utc >= ? AND last_seen_utc < ?'
  );

  function getActivity(options = {}) {
    const now = Date.now();
    let bucketMs;
    let count;
    let start;
    let range = options.range === '60m' || options.range === 'day' ? options.range : '24h';
    // Riwayat dikirim lebih panjang dari jendela yang terlihat supaya grafik bisa digeser ke kiri:
    // mode per menit 6 jam (360 titik), mode per jam 7 hari (168 titik).
    let windowCount = 24;
    if (range === '60m') {
      bucketMs = 60_000;
      count = 360;
      windowCount = 60;
      start = Math.floor(now / bucketMs) * bucketMs - (count - 1) * bucketMs;
    } else if (range === 'day') {
      const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(options.date || ''));
      if (!m) {
        range = '24h';
      } else {
        bucketMs = 3600_000;
        count = 24;
        start = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])) - WIB_OFFSET_MS;
      }
    }
    if (range === '24h') {
      bucketMs = 3600_000;
      count = 168;
      windowCount = 24;
      start = Math.floor(now / bucketMs) * bucketMs - (count - 1) * bucketMs;
    }
    const end = start + count * bucketMs;
    const buckets = Array.from({ length: count }, (_, i) => {
      const b = start + i * bucketMs;
      return {
        startUtc: new Date(b).toISOString(),
        endUtc: new Date(b + bucketMs).toISOString(),
        hourUtc: `${String(new Date(b).getUTCHours()).padStart(2, '0')}:00`,
        requests: 0,
        blocked: 0,
        authFail: 0,
        authSuccess: 0,
        claims: 0,
        credChanges: 0,
        ips: 0,
        alerts: { critical: 0, high: 0, medium: 0, low: 0 },
        alertTotal: 0,
        isFuture: b > now
      };
    });
    for (const r of activityEventsStmt.all(start, bucketMs, end)) {
      const b = buckets[r.b];
      if (!b) continue;
      b.requests = r.requests || 0;
      b.blocked = r.blocked || 0;
      b.authFail = r.authFail || 0;
      b.authSuccess = r.authSuccess || 0;
      b.claims = r.claims || 0;
      b.credChanges = r.credChanges || 0;
      b.ips = r.ips || 0;
    }
    for (const a of activityAlertsStmt.all(new Date(start).toISOString(), new Date(end).toISOString())) {
      const idx = Math.floor((Date.parse(a.last_seen_utc) - start) / bucketMs);
      const b = buckets[idx];
      if (!b) continue;
      const sev = b.alerts[a.severity] !== undefined ? a.severity : 'low';
      b.alerts[sev] += 1;
      b.alertTotal += 1;
    }
    const totals = buckets.reduce(
      (t, b) => ({
        requests: t.requests + b.requests,
        blocked: t.blocked + b.blocked,
        authFail: t.authFail + b.authFail,
        authSuccess: t.authSuccess + b.authSuccess,
        claims: t.claims + b.claims,
        alerts: t.alerts + b.alertTotal
      }),
      { requests: 0, blocked: 0, authFail: 0, authSuccess: 0, claims: 0, alerts: 0 }
    );
    return {
      range,
      date: range === 'day' ? options.date : null,
      bucketMs,
      startUtc: new Date(start).toISOString(),
      endUtc: new Date(end).toISOString(),
      generatedAt: new Date(now).toISOString(),
      windowCount,
      buckets,
      totals
    };
  }

  // Laporan per periode.
  function getReport(fromMs, toMs, actor = 'unknown') {
    const fromIso = new Date(fromMs).toISOString();
    const toIso = new Date(toMs).toISOString();
    const spanMs = toMs - fromMs;
    const catalog = new Map(RULE_CATALOG.map((r) => [r.id, r]));

    const evCounts = db
      .query('SELECT source, event_type AS eventType, COUNT(*) AS n FROM events WHERE ts_ms >= ? AND ts_ms < ? GROUP BY source, event_type')
      .all(fromMs, toMs);
    const sumType = (types) => evCounts.filter((r) => types.includes(r.eventType)).reduce((s, r) => s + r.n, 0);
    const distinct = db
      .query(`SELECT COUNT(DISTINCT client_ip) AS ips, COUNT(DISTINCT CASE WHEN username IS NOT NULL AND username != '' THEN username END) AS users
              FROM events WHERE ts_ms >= ? AND ts_ms < ?`)
      .get(fromMs, toMs);

    const alertRows = db
      .query('SELECT * FROM alerts WHERE last_seen_utc >= ? AND first_seen_utc < ? ORDER BY last_seen_utc DESC')
      .all(fromIso, toIso)
      .map(mapAlertRow);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    const byDisposition = {};
    const byRule = new Map();
    for (const a of alertRows) {
      bySeverity[a.severity] = (bySeverity[a.severity] || 0) + 1;
      byDisposition[a.disposition] = (byDisposition[a.disposition] || 0) + 1;
      const r = byRule.get(a.ruleId) || { ruleId: a.ruleId, name: catalog.get(a.ruleId)?.name || a.mitreTechniqueName || a.ruleId, alerts: 0, events: 0, worst: 'low' };
      r.alerts += 1;
      r.events += Number(a.eventCount) || 0;
      if (severitySeverityRank(a.severity) > severitySeverityRank(r.worst)) r.worst = a.severity;
      byRule.set(a.ruleId, r);
    }

    const topIps = db
      .query(`SELECT client_ip AS ip, COUNT(*) AS events,
                     SUM(event_type IN ('HTTP_REQUEST','FIREWALL_BLOCK')) AS requests,
                     SUM(event_type = 'AUTH_FAIL') AS authFail,
                     SUM(event_type = 'FIREWALL_BLOCK') AS blocked
              FROM events WHERE ts_ms >= ? AND ts_ms < ? AND client_ip IS NOT NULL AND client_ip != 'unknown'
              GROUP BY client_ip ORDER BY authFail DESC, events DESC LIMIT 10`)
      .all(fromMs, toMs);
    const alertsPerIp = new Map();
    for (const a of alertRows) alertsPerIp.set(a.sourceIp, (alertsPerIp.get(a.sourceIp) || 0) + 1);
    for (const r of topIps) r.alerts = alertsPerIp.get(r.ip) || 0;

    const topAccounts = db
      .query(`SELECT username, SUM(event_type = 'AUTH_FAIL') AS authFail, SUM(event_type = 'AUTH_SUCCESS') AS authSuccess,
                     SUM(event_type IN ('REFUND_REQUEST','WARRANTY_CLAIM')) AS claims, COUNT(DISTINCT client_ip) AS ips
              FROM events WHERE ts_ms >= ? AND ts_ms < ? AND username IS NOT NULL AND username != '' AND source = 'zenprimax-app'
              GROUP BY username ORDER BY authFail DESC, claims DESC LIMIT 10`)
      .all(fromMs, toMs);

    // Seri waktu: per jam untuk rentang <= 48 jam, per hari (WIB) untuk rentang lebih panjang
    const bucketMs = spanMs <= 48 * 3600_000 ? 3600_000 : 86400_000;
    const offset = bucketMs === 86400_000 ? WIB_OFFSET_MS : 0;
    const seriesStart = Math.floor((fromMs + offset) / bucketMs) * bucketMs - offset;
    const seriesCount = Math.min(400, Math.ceil((toMs - seriesStart) / bucketMs));
    const series = Array.from({ length: seriesCount }, (_, i) => ({
      startUtc: new Date(seriesStart + i * bucketMs).toISOString(),
      requests: 0,
      authFail: 0,
      alerts: 0
    }));
    for (const r of activityEventsStmt.all(seriesStart, bucketMs, toMs)) {
      if (series[r.b]) {
        series[r.b].requests = r.requests || 0;
        series[r.b].authFail = r.authFail || 0;
      }
    }
    for (const a of alertRows) {
      const idx = Math.floor((Date.parse(a.lastSeenUtc) - seriesStart) / bucketMs);
      if (series[idx]) series[idx].alerts += 1;
    }

    const actions = db
      .query('SELECT ts_utc AS tsUtc, actor, action, target, detail_json AS detailJson FROM audit_log WHERE ts_utc >= ? AND ts_utc < ? ORDER BY seq ASC')
      .all(fromIso, toIso)
      .map((r) => {
        let detail = {};
        try {
          detail = JSON.parse(r.detailJson || '{}');
        } catch {
          detail = {};
        }
        return {
          tsUtc: r.tsUtc,
          actor: r.actor,
          action: r.action,
          target: r.target,
          alertId: detail.alertId || null,
          delivered: detail.result ? Boolean(detail.result.delivered) : null
        };
      })
      .filter((r) => !r.action.startsWith('report.'));

    const incidents = db
      .query('SELECT * FROM incidents WHERE opened_utc >= ? AND opened_utc < ? ORDER BY opened_utc DESC')
      .all(fromIso, toIso)
      .map(mapIncidentRow)
      .map((i) => ({ id: i.id, title: i.title, severity: i.severity, status: i.status, openedUtc: i.openedUtc, linkedAlertIds: i.linkedAlertIds }));

    const report = {
      title: 'Laporan Keamanan ZenPrimax',
      period: { fromUtc: fromIso, toUtc: toIso },
      generatedAt: new Date().toISOString(),
      generatedBy: actor,
      summary: {
        events: evCounts.reduce((s, r) => s + r.n, 0),
        requests: sumType(['HTTP_REQUEST', 'FIREWALL_BLOCK']),
        blocked: sumType(['FIREWALL_BLOCK']),
        authFail: sumType(['AUTH_FAIL']),
        authSuccess: sumType(['AUTH_SUCCESS']),
        claims: sumType(['REFUND_REQUEST', 'WARRANTY_CLAIM']),
        credChanges: sumType(['CREDENTIAL_CHANGE']),
        distinctIps: distinct.ips || 0,
        distinctUsers: distinct.users || 0,
        alerts: alertRows.length,
        bySeverity,
        byDisposition,
        responseActions: actions.filter((a) => a.action.startsWith('response.')).length,
        incidents: incidents.length
      },
      eventsBySource: evCounts,
      series: { bucketMs, points: series },
      rules: [...byRule.values()].sort((a, b) => severitySeverityRank(b.worst) - severitySeverityRank(a.worst) || b.alerts - a.alerts),
      alerts: alertRows.slice(0, 200).map((a) => ({
        id: a.id,
        ruleId: a.ruleId,
        severity: a.severity,
        title: a.title,
        sourceIp: a.sourceIp,
        eventCount: a.eventCount,
        firstSeenUtc: a.firstSeenUtc,
        lastSeenUtc: a.lastSeenUtc,
        disposition: a.disposition,
        hostIsolated: a.hostIsolated
      })),
      alertsTruncated: alertRows.length > 200,
      topIps,
      topAccounts,
      actions,
      incidents,
      integrity: verifyIntegrity()
    };
    // Sidik jari isi laporan, supaya salinan PDF bisa dicocokkan dengan data di server
    report.fingerprint = sha256(JSON.stringify({ ...report, generatedAt: undefined }));
    recordAudit(actor, 'report.generate', `${fromIso}/${toIso}`, { fingerprint: report.fingerprint, alerts: alertRows.length });
    return report;
  }

  function getFeed() {
    const alerts = db.query('SELECT * FROM alerts ORDER BY last_seen_utc DESC LIMIT ?').all(FEED_ALERT_LIMIT).map(mapAlertRow);
    const logs = db.query('SELECT * FROM logs ORDER BY timestamp_utc DESC LIMIT ?').all(FEED_LOG_LIMIT).map(mapLogRow);
    const incidents = db.query('SELECT * FROM incidents ORDER BY opened_utc DESC LIMIT 100').all().map(mapIncidentRow);
    const containers = getDiscoveredContainers();
    const totals = db.query('SELECT (SELECT COUNT(*) FROM alerts) AS alerts, (SELECT COUNT(*) FROM logs) AS logs, (SELECT COUNT(*) FROM events) AS events').get();
    return {
      alerts,
      logs,
      incidents,
      containers,
      rules: getRules(),
      updatedAt,
      counts: {
        alerts: totals.alerts,
        logs: totals.logs,
        events: totals.events,
        incidents: incidents.length,
        containers: containers.length
      }
    };
  }

  function clear(actor = 'unknown') {
    const before = db.query('SELECT (SELECT COUNT(*) FROM alerts) AS alerts, (SELECT COUNT(*) FROM logs) AS logs, (SELECT COUNT(*) FROM incidents) AS incidents').get();
    // Tabel events dan audit_log sengaja TIDAK dihapus: keduanya bukti forensik berantai hash.
    db.exec('DELETE FROM alerts; DELETE FROM logs; DELETE FROM incidents;');
    recordAudit(actor, 'telemetry.clear', 'alerts,logs,incidents', before);
    updatedAt = new Date().toISOString();
    return { ok: true, cleared: before, preserved: ['events', 'audit_log'] };
  }

  function listLogApiSources() {
    return db
      .query('SELECT id, name, url, created_utc FROM log_api_sources ORDER BY created_utc DESC')
      .all();
  }

  function saveLogApiSource({ name, url }) {
    const cleanUrl = String(url || '').trim();
    const cleanName = String(name || '').trim() || new URL(cleanUrl).host;
    const existing = db.query('SELECT id FROM log_api_sources WHERE url = ?').get(cleanUrl);
    if (existing) {
      db.query('UPDATE log_api_sources SET name = ? WHERE id = ?').run(cleanName, existing.id);
      return listLogApiSources();
    }
    const id = `SRC-${randomUUID().slice(0, 8).toUpperCase()}`;
    db.query('INSERT INTO log_api_sources (id, name, url, created_utc) VALUES (?, ?, ?, ?)').run(
      id,
      cleanName,
      cleanUrl,
      new Date().toISOString()
    );
    return listLogApiSources();
  }

  function deleteLogApiSource(id) {
    const info = db.query('DELETE FROM log_api_sources WHERE id = ?').run(String(id || ''));
    return { deleted: info.changes > 0, sources: listLogApiSources() };
  }

  return {
    db,
    ingest,
    ingestEvents,
    updateAlert,
    getAlert,
    saveIncident,
    setRuleEnabled,
    getRules,
    recordAudit,
    getAuditLog,
    verifyIntegrity,
    getEventStats,
    getActivity,
    getReport,
    upsertDiscoveredContainers,
    getDiscoveredContainers,
    getFeed,
    clear,
    listLogApiSources,
    saveLogApiSource,
    deleteLogApiSource
  };
}
