import { existsSync } from 'fs';

function stripDockerFrameHeaders(chunk) {
  // Docker multiplexed stream frames have an 8-byte header: [streamType, 0, 0, 0, size(4 bytes BE)]
  const lines = [];
  let offset = 0;

  while (offset < chunk.length) {
    if (
      offset + 8 <= chunk.length &&
      (chunk[offset] === 1 || chunk[offset] === 2) &&
      chunk[offset + 1] === 0 &&
      chunk[offset + 2] === 0 &&
      chunk[offset + 3] === 0
    ) {
      const size =
        (chunk[offset + 4] << 24) |
        (chunk[offset + 5] << 16) |
        (chunk[offset + 6] << 8) |
        chunk[offset + 7];
      offset += 8;
      if (size > 0 && offset + size <= chunk.length) {
        const text = new TextDecoder().decode(chunk.subarray(offset, offset + size));
        lines.push(...text.split(/\r?\n/));
        offset += size;
        continue;
      }
    }
    const rest = new TextDecoder().decode(chunk.subarray(offset));
    lines.push(...rest.split(/\r?\n/));
    break;
  }

  return lines.map((l) => l.trim()).filter(Boolean);
}

function inferSeverityFromLine(line) {
  const lower = line.toLowerCase();
  if (/(fatal|panic|critical|segfault|sql injection|union select|bruteforce|brute_force)/i.test(lower)) {
    return 'critical';
  }
  if (/(error|err\b|exception|failed|unauthorized|401\b|403\b|500\b|502\b|503\b)/i.test(lower)) {
    return 'high';
  }
  if (/(warn|warning|timeout|retry|404\b|429\b)/i.test(lower)) {
    return 'medium';
  }
  return 'low';
}

function extractSourceIpFromLine(line) {
  const match = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  return match ? match[1] : '127.0.0.1';
}

export function startDockerLogCollector(telemetryStore, options = {}) {
  const socketPath = String(options.socketPath || '/var/run/docker.sock').trim();
  const enabled = String(options.enabled ?? 'auto').toLowerCase();

  if (enabled === 'false' || !existsSync(socketPath)) {
    return { active: false, getDiscoveredContainers: () => [], stop: () => {} };
  }

  const activeStreams = new Map();
  let discoveredContainers = [];
  let stopped = false;

  async function streamContainerLogs(containerId, containerName) {
    const controller = new AbortController();
    activeStreams.set(containerId, controller);

    try {
      const res = await fetch(
        `http://localhost/containers/${containerId}/logs?follow=1&stdout=1&stderr=1&timestamps=1&tail=15`,
        { unix: socketPath, signal: controller.signal }
      );
      if (!res.ok || !res.body) {
        return;
      }

      const reader = res.body.getReader();
      while (!stopped) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;

        const lines = stripDockerFrameHeaders(value);
        for (const rawWithAnsi of lines) {
          const rawLine = rawWithAnsi.replace(/\x1b\[[0-9;]*m/g, '').trim();
          if (!rawLine) continue;
          const spaceIdx = rawLine.indexOf(' ');
          let timestampUtc = new Date().toISOString();
          let message = rawLine;
          if (spaceIdx > 0 && /^\d{4}-\d{2}-\d{2}T/.test(rawLine.slice(0, spaceIdx))) {
            timestampUtc = rawLine.slice(0, spaceIdx);
            message = rawLine.slice(spaceIdx + 1).trim();
          }

          if (!message) continue;

          telemetryStore.ingest({
            log: {
              timestampUtc,
              severity: inferSeverityFromLine(message),
              facility: 'docker',
              host: containerName,
              sourceIp: extractSourceIpFromLine(message),
              destinationIp: '127.0.0.1',
              action: 'CONTAINER_LOG',
              protocol: 'DOCKER',
              summary: `[${containerName}] ${message.slice(0, 260)}`,
              rawSyslog: rawLine
            }
          });
        }
      }
    } catch {
      // Container stopped or socket closed
    } finally {
      activeStreams.delete(containerId);
    }
  }

  async function syncContainers() {
    if (stopped) return;
    try {
      const res = await fetch('http://localhost/containers/json?all=1', { unix: socketPath });
      if (!res.ok) return;
      const containers = await res.json();
      if (!Array.isArray(containers)) return;

      const nextList = [];
      for (const c of containers) {
        const id = c.Id;
        const rawName = Array.isArray(c.Names) && c.Names[0] ? c.Names[0].replace(/^\/+/, '') : id.slice(0, 12);
        const isSelf = /warden-siem|siem-dashboard/i.test(rawName);
        const isRunning = String(c.State || '').toLowerCase() === 'running';

        if (!isSelf && isRunning && !activeStreams.has(id)) {
          streamContainerLogs(id, rawName);
        }

        nextList.push({
          id: id.slice(0, 12),
          name: rawName,
          image: String(c.Image || 'unknown'),
          state: String(c.State || 'unknown'),
          status: String(c.Status || ''),
          streaming: isSelf ? 'self' : activeStreams.has(id) || isRunning ? 'active' : 'idle'
        });
      }
      discoveredContainers = nextList;
      if (typeof telemetryStore.upsertDiscoveredContainers === 'function') {
        telemetryStore.upsertDiscoveredContainers(nextList);
      }
    } catch {
      // Ignore transient socket errors
    }
  }

  syncContainers();
  const timer = setInterval(syncContainers, 15_000);

  return {
    active: true,
    getDiscoveredContainers() {
      return discoveredContainers;
    },
    stop() {
      stopped = true;
      clearInterval(timer);
      for (const ctrl of activeStreams.values()) {
        ctrl.abort();
      }
      activeStreams.clear();
    }
  };
}
