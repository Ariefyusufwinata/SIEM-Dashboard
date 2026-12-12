import { Database } from 'bun:sqlite';
import { mkdirSync } from 'fs';
import { dirname, join } from 'path';

const DEFAULT_DB_PATH = join(import.meta.dir, 'data', 'warden.db');

export function createDatabase(dbPath = DEFAULT_DB_PATH) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }

  const db = new Database(dbPath, { create: true });
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = NORMAL;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      disposition TEXT NOT NULL,
      mitre_tactic TEXT NOT NULL,
      mitre_technique_id TEXT NOT NULL,
      mitre_technique_name TEXT NOT NULL,
      affected_host TEXT NOT NULL,
      host_isolated INTEGER NOT NULL DEFAULT 0,
      source_ip TEXT NOT NULL,
      destination_ip TEXT NOT NULL,
      destination_port INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      event_count INTEGER NOT NULL DEFAULT 1,
      hour_bucket TEXT NOT NULL,
      first_seen_utc TEXT NOT NULL,
      last_seen_utc TEXT NOT NULL,
      process_name TEXT NOT NULL,
      process_sha256 TEXT NOT NULL,
      linked_incident_id TEXT,
      dedupe_key TEXT,
      raw_payload TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen_utc DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key);

    CREATE TABLE IF NOT EXISTS logs (
      id TEXT PRIMARY KEY,
      timestamp_utc TEXT NOT NULL,
      severity TEXT NOT NULL,
      facility TEXT NOT NULL,
      host TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      destination_ip TEXT NOT NULL,
      action TEXT NOT NULL,
      protocol TEXT NOT NULL,
      summary TEXT NOT NULL,
      raw_syslog TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(timestamp_utc DESC);

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      owner_station TEXT NOT NULL,
      opened_utc TEXT NOT NULL,
      affected_assets_json TEXT NOT NULL,
      linked_alert_ids_json TEXT NOT NULL,
      summary TEXT NOT NULL,
      playbook_json TEXT NOT NULL,
      notes_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_incidents_opened ON incidents(opened_utc DESC);

    -- Event terstruktur dari aplikasi target (Activity Log) dan traffic (format Vercel Drains).
    -- seq + prev_hash + hash membentuk rantai hash agar perubahan data dapat dideteksi.
    CREATE TABLE IF NOT EXISTS events (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL UNIQUE,
      ts_ms INTEGER NOT NULL,
      ts_utc TEXT NOT NULL,
      received_utc TEXT NOT NULL,
      source TEXT NOT NULL,
      event_type TEXT NOT NULL,
      user_id TEXT,
      username TEXT,
      session_id TEXT,
      client_ip TEXT,
      user_agent TEXT,
      device_id TEXT,
      order_id TEXT,
      amount REAL,
      route TEXT,
      method TEXT,
      status_code INTEGER,
      waf_action TEXT,
      extra_json TEXT NOT NULL DEFAULT '{}',
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(event_type, ts_ms);
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_ms);
    CREATE INDEX IF NOT EXISTS idx_events_user_ts ON events(username, ts_ms);
    CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(client_ip, ts_ms);
    CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events(device_id, ts_ms);

    -- Jejak audit seluruh tindakan analis (siapa, kapan, apa), juga berantai hash.
    CREATE TABLE IF NOT EXISTS audit_log (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      ts_utc TEXT NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      detail_json TEXT NOT NULL DEFAULT '{}',
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );

    -- Status aktif/nonaktif aturan deteksi yang diubah analis dari dashboard.
    CREATE TABLE IF NOT EXISTS rule_state (
      rule_id TEXT PRIMARY KEY,
      enabled INTEGER NOT NULL,
      updated_utc TEXT NOT NULL,
      updated_by TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovered_containers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      image TEXT NOT NULL,
      state TEXT NOT NULL,
      status TEXT NOT NULL,
      streaming TEXT NOT NULL,
      last_seen_utc TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS log_api_sources (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL UNIQUE,
      created_utc TEXT NOT NULL
    );
  `);

  return db;
}
