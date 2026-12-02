import { createCorrelationEngine } from './correlation_engine.js';
import { createDatabase } from './db.js';

const MAX_ALERTS = 500;
const MAX_LOGS = 2000;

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

export function createTelemetryStore(dbPath) {
  const db = createDatabase(dbPath);
  const correlator = createCorrelationEngine();
  let updatedAt = new Date().toISOString();

  const insertLogStmt = db.query(`
    INSERT OR REPLACE INTO logs (
      id, timestamp_utc, severity, facility, host, source_ip, destination_ip,
      action, protocol, summary, raw_syslog
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const findOpenAlertByDedupeStmt = db.query(`
    SELECT * FROM alerts WHERE dedupe_key = ? AND disposition = 'unacknowledged' LIMIT 1
  `);

  const updateDedupeAlertStmt = db.query(`
    UPDATE alerts
    SET severity = ?, title = ?, event_count = ?, last_seen_utc = ?, hour_bucket = ?, raw_payload = ?
    WHERE id = ?
  `);

  const insertAlertStmt = db.query(`
    INSERT OR REPLACE INTO alerts (
      id, rule_id, title, severity, disposition, mitre_tactic, mitre_technique_id,
      mitre_technique_name, affected_host, host_isolated, source_ip, destination_ip,
      destination_port, protocol, event_count, hour_bucket, first_seen_utc, last_seen_utc,
      process_name, process_sha256, linked_incident_id, dedupe_key, raw_payload
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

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
      title: String(raw.title || 'Security alert from telemetry'),
      severity: sanitizeSeverity(raw.severity),
      disposition: String(raw.disposition || 'unacknowledged'),
      mitreTactic: String(raw.mitreTactic || 'Credential Access'),
      mitreTechniqueId: String(raw.mitreTechniqueId || 'T1110.001'),
      mitreTechniqueName: String(raw.mitreTechniqueName || 'Brute Force'),
      affectedHost: String(raw.affectedHost || 'unknown-host'),
      hostIsolated: Boolean(raw.hostIsolated),
      sourceIp: String(raw.sourceIp || '0.0.0.0'),
      destinationIp: String(raw.destinationIp || '127.0.0.1'),
      destinationPort: Number(raw.destinationPort) || 443,
      protocol: String(raw.protocol || 'HTTP'),
      eventCount: Number(raw.eventCount) || 1,
      hourBucket: String(raw.hourBucket || formatHourBucket(lastSeenUtc)),
      firstSeenUtc,
      lastSeenUtc,
      processName: String(raw.processName || 'siem-collector'),
      processSha256: String(
        raw.processSha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      ),
      linkedIncidentId: raw.linkedIncidentId ? String(raw.linkedIncidentId) : null,
      dedupeKey: raw.dedupeKey ? String(raw.dedupeKey) : null,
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
      host: String(raw.host || 'unknown-host'),
      sourceIp: String(raw.sourceIp || '0.0.0.0'),
      destinationIp: String(raw.destinationIp || '127.0.0.1'),
      action: String(raw.action || 'CONTAINER_LOG'),
      protocol: String(raw.protocol || 'HTTP'),
      summary: String(raw.summary || 'Telemetry event'),
      rawSyslog: String(raw.rawSyslog || raw.summary || '')
    };
  }

  function pruneOldRecords() {
    db.exec(`
      DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY timestamp_utc DESC LIMIT ${MAX_LOGS});
      DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY last_seen_utc DESC LIMIT ${MAX_ALERTS});
    `);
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
    const processedAlerts = [];

    const tx = db.transaction(() => {
      for (const rawLog of incomingLogs) {
        const normalized = normalizeLog(rawLog);
        insertLogStmt.run(
          normalized.id,
          normalized.timestampUtc,
          normalized.severity,
          normalized.facility,
          normalized.host,
          normalized.sourceIp,
          normalized.destinationIp,
          normalized.action,
          normalized.protocol,
          normalized.summary,
          normalized.rawSyslog
        );
        processedLogs.push(normalized);

        const correlatedAlerts = correlator.evaluateLog(normalized, rawLog);
        if (correlatedAlerts.length > 0) {
          incomingAlerts.push(...correlatedAlerts);
        }
      }

      for (const rawAlert of incomingAlerts) {
        const normalized = normalizeAlert(rawAlert);
        if (normalized.dedupeKey) {
          const existingRow = findOpenAlertByDedupeStmt.get(normalized.dedupeKey);
          if (existingRow) {
            const nextCount = Math.max((Number(existingRow.event_count) || 1) + 1, Number(normalized.eventCount) || 1);
            updateDedupeAlertStmt.run(
              normalized.severity,
              normalized.title,
              nextCount,
              normalized.lastSeenUtc,
              normalized.hourBucket,
              normalized.rawPayload,
              existingRow.id
            );
            processedAlerts.push({
              ...mapAlertRow(existingRow),
              severity: normalized.severity,
              title: normalized.title,
              eventCount: nextCount,
              lastSeenUtc: normalized.lastSeenUtc,
              hourBucket: normalized.hourBucket,
              rawPayload: normalized.rawPayload
            });
            continue;
          }
        }

        insertAlertStmt.run(
          normalized.id,
          normalized.ruleId,
          normalized.title,
          normalized.severity,
          normalized.disposition,
          normalized.mitreTactic,
          normalized.mitreTechniqueId,
          normalized.mitreTechniqueName,
          normalized.affectedHost,
          normalized.hostIsolated ? 1 : 0,
          normalized.sourceIp,
          normalized.destinationIp,
          normalized.destinationPort,
          normalized.protocol,
          normalized.eventCount,
          normalized.hourBucket,
          normalized.firstSeenUtc,
          normalized.lastSeenUtc,
          normalized.processName,
          normalized.processSha256,
          normalized.linkedIncidentId,
          normalized.dedupeKey,
          normalized.rawPayload
        );
        processedAlerts.push(normalized);
      }

      pruneOldRecords();
    });

    tx();
    updatedAt = new Date().toISOString();

    return {
      ingestedAlerts: processedAlerts.length,
      ingestedLogs: processedLogs.length,
      alerts: processedAlerts,
      logs: processedLogs
    };
  }

  function updateAlert(alertId, patch = {}) {
    const existing = db.query('SELECT * FROM alerts WHERE id = ?').get(alertId);
    if (!existing) return null;
    const nextDisposition = patch.disposition !== undefined ? String(patch.disposition) : existing.disposition;
    const nextIsolated = patch.hostIsolated !== undefined ? (patch.hostIsolated ? 1 : 0) : existing.host_isolated;
    const nextLinked = patch.linkedIncidentId !== undefined ? String(patch.linkedIncidentId) : existing.linked_incident_id;

    db.query('UPDATE alerts SET disposition = ?, host_isolated = ?, linked_incident_id = ? WHERE id = ?').run(
      nextDisposition,
      nextIsolated,
      nextLinked,
      alertId
    );
    updatedAt = new Date().toISOString();
    return mapAlertRow(db.query('SELECT * FROM alerts WHERE id = ?').get(alertId));
  }

  function saveIncident(incident) {
    if (!incident || !incident.id) return null;
    db.query(`
      INSERT OR REPLACE INTO incidents (
        id, title, severity, status, owner_station, opened_utc,
        affected_assets_json, linked_alert_ids_json, summary, playbook_json, notes_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(incident.id),
      String(incident.title || 'Incident'),
      sanitizeSeverity(incident.severity),
      String(incident.status || 'open'),
      String(incident.ownerStation || '[SOC-T1]'),
      String(incident.openedUtc || new Date().toISOString()),
      JSON.stringify(incident.affectedAssets || []),
      JSON.stringify(incident.linkedAlertIds || []),
      String(incident.summary || ''),
      JSON.stringify(incident.playbook || []),
      JSON.stringify(incident.notes || [])
    );
    updatedAt = new Date().toISOString();
    return incident;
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
          String(c.id || ''),
          String(c.name || ''),
          String(c.image || 'unknown'),
          String(c.state || 'unknown'),
          String(c.status || ''),
          String(c.streaming || 'idle'),
          nowIso
        );
      }
    });
    tx();
    updatedAt = nowIso;
  }

  function getDiscoveredContainers() {
    return db
      .query('SELECT id, name, image, state, status, streaming, last_seen_utc AS lastSeenUtc FROM discovered_containers ORDER BY name ASC')
      .all();
  }

  function getFeed() {
    const alerts = db.query('SELECT * FROM alerts ORDER BY last_seen_utc DESC LIMIT 200').all().map(mapAlertRow);
    const logs = db.query('SELECT * FROM logs ORDER BY timestamp_utc DESC LIMIT 500').all().map(mapLogRow);
    const incidents = db.query('SELECT * FROM incidents ORDER BY opened_utc DESC LIMIT 100').all().map(mapIncidentRow);
    const containers = getDiscoveredContainers();
    return {
      alerts,
      logs,
      incidents,
      containers,
      updatedAt,
      counts: {
        alerts: alerts.length,
        logs: logs.length,
        incidents: incidents.length,
        containers: containers.length
      }
    };
  }

  function clear() {
    db.exec('DELETE FROM alerts; DELETE FROM logs; DELETE FROM incidents;');
    updatedAt = new Date().toISOString();
    return { ok: true };
  }

  return {
    ingest,
    updateAlert,
    saveIncident,
    upsertDiscoveredContainers,
    getDiscoveredContainers,
    getFeed,
    clear
  };
}
