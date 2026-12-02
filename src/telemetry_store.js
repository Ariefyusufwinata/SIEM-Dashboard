import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { createCorrelationEngine } from './correlation_engine.js';

const DEFAULT_STORE_PATH = join(import.meta.dir, 'data', 'live-telemetry.json');
const MAX_ALERTS = 200;
const MAX_LOGS = 500;

function formatHourBucket(isoString) {
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) {
    return '00:00';
  }
  const hh = String(d.getUTCHours()).padStart(2, '0');
  return `${hh}:00`;
}

function sanitizeSeverity(value) {
  const v = String(value || '').toLowerCase();
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low') {
    return v;
  }
  return 'medium';
}

export function createTelemetryStore(storePath = DEFAULT_STORE_PATH) {
  const correlator = createCorrelationEngine();
  let state = {
    alerts: [],
    logs: [],
    updatedAt: new Date().toISOString()
  };

  function loadFromDisk() {
    try {
      if (!existsSync(storePath)) {
        return;
      }
      const raw = readFileSync(storePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.alerts) && Array.isArray(parsed.logs)) {
        state = {
          alerts: parsed.alerts.slice(0, MAX_ALERTS),
          logs: parsed.logs.slice(0, MAX_LOGS),
          updatedAt: parsed.updatedAt || new Date().toISOString()
        };
      }
    } catch {
      // Ignore corrupt cache and start clean
    }
  }

  function saveToDisk() {
    try {
      mkdirSync(dirname(storePath), { recursive: true });
      writeFileSync(storePath, JSON.stringify(state, null, 2), 'utf8');
    } catch {
      // Non-fatal in read-only environments
    }
  }

  loadFromDisk();

  function normalizeAlert(raw) {
    const nowIso = new Date().toISOString();
    const firstSeenUtc = raw.firstSeenUtc || nowIso;
    const lastSeenUtc = raw.lastSeenUtc || nowIso;
    const id =
      String(raw.id || '').trim() ||
      `ALT-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`;

    return {
      id,
      ruleId: String(raw.ruleId || 'RUL-109'),
      title: String(raw.title || 'Security alert from external use case'),
      severity: sanitizeSeverity(raw.severity),
      disposition: String(raw.disposition || 'unacknowledged'),
      mitreTactic: String(raw.mitreTactic || 'Credential Access'),
      mitreTechniqueId: String(raw.mitreTechniqueId || 'T1110.001'),
      mitreTechniqueName: String(raw.mitreTechniqueName || 'Brute Force'),
      affectedHost: String(raw.affectedHost || 'usecase-auth-portal.local'),
      hostIsolated: Boolean(raw.hostIsolated),
      sourceIp: String(raw.sourceIp || '0.0.0.0'),
      destinationIp: String(raw.destinationIp || '127.0.0.1'),
      destinationPort: Number(raw.destinationPort) || 4300,
      protocol: String(raw.protocol || 'HTTP'),
      eventCount: Number(raw.eventCount) || 1,
      hourBucket: String(raw.hourBucket || formatHourBucket(lastSeenUtc)),
      firstSeenUtc,
      lastSeenUtc,
      processName: String(raw.processName || 'siem-use-case/auth-gateway'),
      processSha256: String(
        raw.processSha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      ),
      dedupeKey: raw.dedupeKey ? String(raw.dedupeKey) : undefined,
      rawPayload:
        typeof raw.rawPayload === 'string'
          ? raw.rawPayload
          : JSON.stringify(raw.rawPayload || {})
    };
  }

  function normalizeLog(raw) {
    const nowIso = new Date().toISOString();
    const timestampUtc = raw.timestampUtc || nowIso;
    const id =
      String(raw.id || '').trim() ||
      `LOG-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`;

    return {
      id,
      timestampUtc,
      severity: sanitizeSeverity(raw.severity),
      facility: String(raw.facility || 'auth'),
      host: String(raw.host || 'usecase-auth-portal.local'),
      sourceIp: String(raw.sourceIp || '0.0.0.0'),
      destinationIp: String(raw.destinationIp || '127.0.0.1'),
      action: String(raw.action || 'AUTH_FAIL'),
      protocol: String(raw.protocol || 'HTTP'),
      summary: String(raw.summary || 'Authentication telemetry event'),
      rawSyslog: String(raw.rawSyslog || raw.summary || '')
    };
  }

  function ingest(payload) {
    const incomingAlerts = [];
    const incomingLogs = [];

    if (payload && payload.alert && typeof payload.alert === 'object') {
      incomingAlerts.push(payload.alert);
    }
    if (payload && Array.isArray(payload.alerts)) {
      incomingAlerts.push(...payload.alerts);
    }
    if (payload && payload.log && typeof payload.log === 'object') {
      incomingLogs.push(payload.log);
    }
    if (payload && Array.isArray(payload.logs)) {
      incomingLogs.push(...payload.logs);
    }
    // Also allow sending a plain log object directly without wrapping in { log: ... }
    if (
      payload &&
      !payload.alert &&
      !payload.alerts &&
      !payload.log &&
      !payload.logs &&
      (payload.summary || payload.rawSyslog || payload.action)
    ) {
      incomingLogs.push(payload);
    }

    const processedLogs = [];
    for (const rawLog of incomingLogs) {
      const normalized = normalizeLog(rawLog);
      state.logs.unshift(normalized);
      processedLogs.push(normalized);

      const correlatedAlerts = correlator.evaluateLog(normalized, rawLog);
      if (correlatedAlerts.length > 0) {
        incomingAlerts.push(...correlatedAlerts);
      }
    }

    const processedAlerts = [];
    for (const rawAlert of incomingAlerts) {
      const normalized = normalizeAlert(rawAlert);
      if (normalized.dedupeKey) {
        const existingIdx = state.alerts.findIndex(
          (a) => a.dedupeKey === normalized.dedupeKey && a.disposition === 'unacknowledged'
        );
        if (existingIdx >= 0) {
          const prev = state.alerts[existingIdx];
          const updated = {
            ...prev,
            severity: normalized.severity,
            title: normalized.title,
            eventCount: Math.max((Number(prev.eventCount) || 1) + 1, Number(normalized.eventCount) || 1),
            lastSeenUtc: normalized.lastSeenUtc,
            hourBucket: normalized.hourBucket,
            rawPayload: normalized.rawPayload
          };
          state.alerts.splice(existingIdx, 1);
          state.alerts.unshift(updated);
          processedAlerts.push(updated);
          continue;
        }
      }
      state.alerts.unshift(normalized);
      processedAlerts.push(normalized);
    }

    state.alerts = state.alerts.slice(0, MAX_ALERTS);
    state.logs = state.logs.slice(0, MAX_LOGS);
    state.updatedAt = new Date().toISOString();
    saveToDisk();

    return {
      ingestedAlerts: processedAlerts.length,
      ingestedLogs: processedLogs.length,
      alerts: processedAlerts,
      logs: processedLogs
    };
  }

  function getFeed() {
    return {
      alerts: state.alerts,
      logs: state.logs,
      updatedAt: state.updatedAt,
      counts: {
        alerts: state.alerts.length,
        logs: state.logs.length
      }
    };
  }

  function clear() {
    state = {
      alerts: [],
      logs: [],
      updatedAt: new Date().toISOString()
    };
    saveToDisk();
    return { ok: true };
  }

  return {
    ingest,
    getFeed,
    clear
  };
}
