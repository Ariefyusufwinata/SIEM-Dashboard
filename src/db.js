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

    CREATE TABLE IF NOT EXISTS discovered_containers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      image TEXT NOT NULL,
      state TEXT NOT NULL,
      status TEXT NOT NULL,
      streaming TEXT NOT NULL,
      last_seen_utc TEXT NOT NULL
    );
  `);

  return db;
}
