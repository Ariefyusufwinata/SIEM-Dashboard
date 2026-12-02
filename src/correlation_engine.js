const AUTH_FAIL_WINDOW_MS = 120_000;
const BRUTE_FORCE_THRESHOLD = 5;

export function createCorrelationEngine() {
  // Map<sourceIp, { timestamps: number[], usernames: Set<string> }>
  const authFailWindows = new Map();

  function trackAuthFailure(ip, username, nowMs) {
    if (!authFailWindows.has(ip)) {
      authFailWindows.set(ip, { timestamps: [], usernames: new Set() });
    }
    const entry = authFailWindows.get(ip);
    const cutoff = nowMs - AUTH_FAIL_WINDOW_MS;
    entry.timestamps = entry.timestamps.filter((t) => t >= cutoff);
    entry.timestamps.push(nowMs);
    if (username) {
      entry.usernames.add(String(username).toLowerCase());
    }
    return {
      count: entry.timestamps.length,
      distinctUsers: entry.usernames.size
    };
  }

  function evaluateLog(log, rawInput = {}) {
    const generatedAlerts = [];
    const nowIso = log.timestampUtc || new Date().toISOString();
    const nowMs = Date.parse(nowIso) || Date.now();
    const action = String(log.action || '').toUpperCase();
    const textBlob = `${log.summary || ''} ${log.rawSyslog || ''}`;

    const isVpn =
      Boolean(rawInput.vpnDetected) ||
      action === 'AUTH_SUCCESS_VPN' ||
      /vpn="true"/i.test(log.rawSyslog || '');

    const isAuthFail =
      action === 'AUTH_FAIL' ||
      action === 'BRUTE_FORCE_BLOCKED' ||
      Number(rawInput.status) === 401 ||
      Number(rawInput.status) === 429;

    // 1. Brute Force / Password Spray detection (RUL-109 / RUL-101)
    let bruteForceTriggered = action === 'BRUTE_FORCE_BLOCKED';
    if (isAuthFail) {
      const stats = trackAuthFailure(log.sourceIp, rawInput.username, nowMs);
      if (stats.count >= BRUTE_FORCE_THRESHOLD || (stats.distinctUsers >= 3 && stats.count >= 4)) {
        bruteForceTriggered = true;
      }
      if (bruteForceTriggered) {
        const isSpray = stats.distinctUsers >= 3;
        generatedAlerts.push({
          ruleId: isSpray ? 'RUL-101' : 'RUL-109',
          title: isSpray
            ? `Password spray terdeteksi dari ${log.sourceIp} (${stats.distinctUsers} akun)`
            : `Brute force / percobaan paksa login dari ${log.sourceIp} (${stats.count}x gagal)`,
          severity: isVpn ? 'critical' : 'high',
          mitreTactic: 'Credential Access',
          mitreTechniqueId: isSpray ? 'T1110.004' : 'T1110.001',
          mitreTechniqueName: isSpray
            ? 'Brute Force: Password Spraying'
            : 'Brute Force: Password Guessing',
          affectedHost: log.host,
          sourceIp: log.sourceIp,
          destinationIp: log.destinationIp,
          destinationPort: Number(rawInput.destinationPort) || 443,
          protocol: log.protocol,
          eventCount: stats.count,
          firstSeenUtc: nowIso,
          lastSeenUtc: nowIso,
          processName: `${log.facility}/${log.host}`,
          dedupeKey: `bf-${log.sourceIp}`,
          rawPayload: JSON.stringify({
            correlatedFromLogId: log.id,
            action,
            username: rawInput.username || null,
            attemptsInWindow: stats.count,
            distinctUsers: stats.distinctUsers,
            vpnDetected: isVpn
          })
        });
      }
    }

    // 2. VPN / Proxy / Tor Login detection (RUL-125)
    if (isVpn) {
      const provider = String(rawInput.vpnProvider || 'VPN / Proxy Anonim');
      generatedAlerts.push({
        ruleId: 'RUL-125',
        title: `Koneksi VPN / Proxy terdeteksi saat login (${provider} - ${log.sourceIp})`,
        severity: bruteForceTriggered ? 'critical' : 'high',
        mitreTactic: 'Command and Control',
        mitreTechniqueId: 'T1090.003',
        mitreTechniqueName: 'Proxy: Multi-hop Proxy / VPN Anonymizer',
        affectedHost: log.host,
        sourceIp: log.sourceIp,
        destinationIp: log.destinationIp,
        destinationPort: Number(rawInput.destinationPort) || 443,
        protocol: log.protocol,
        eventCount: 1,
        firstSeenUtc: nowIso,
        lastSeenUtc: nowIso,
        processName: `${log.facility}/${log.host}`,
        dedupeKey: `vpn-${log.sourceIp}`,
        rawPayload: JSON.stringify({
          correlatedFromLogId: log.id,
          provider,
          asn: rawInput.vpnAsn || null,
          country: rawInput.vpnCountry || null,
          username: rawInput.username || null
        })
      });
    }

    // 3. Web Injection pattern in generic container logs (RUL-110)
    if (/(\bunion\s+select\b|'\s*or\s*1=1|;\s*cat\s+\/etc\/passwd)/i.test(textBlob)) {
      generatedAlerts.push({
        ruleId: 'RUL-110',
        title: `Indikasi SQL/Command Injection pada ${log.host} dari ${log.sourceIp}`,
        severity: 'critical',
        mitreTactic: 'Initial Access',
        mitreTechniqueId: 'T1190',
        mitreTechniqueName: 'Exploit Public-Facing Application',
        affectedHost: log.host,
        sourceIp: log.sourceIp,
        destinationIp: log.destinationIp,
        destinationPort: Number(rawInput.destinationPort) || 80,
        protocol: log.protocol,
        eventCount: 1,
        firstSeenUtc: nowIso,
        lastSeenUtc: nowIso,
        processName: `${log.facility}/${log.host}`,
        dedupeKey: `sqli-${log.sourceIp}-${log.host}`,
        rawPayload: JSON.stringify({ correlatedFromLogId: log.id, summary: log.summary })
      });
    }

    // 4. Docker container TLS/ACME or critical/high service errors (SYS-TLS / SYS-ERR)
    if (generatedAlerts.length === 0 && log.facility === 'docker') {
      if (/(acme|certificate|tls|ssl)/i.test(textBlob) && /(unable|error|failed|cannot)/i.test(textBlob)) {
        generatedAlerts.push({
          ruleId: 'SYS-TLS',
          title: `Gangguan sertifikat TLS / ACME pada ${log.host}`,
          severity: 'high',
          mitreTactic: 'Impact',
          mitreTechniqueId: 'T1498',
          mitreTechniqueName: 'Network Denial of Service',
          affectedHost: log.host,
          sourceIp: log.sourceIp,
          destinationIp: log.destinationIp,
          destinationPort: 443,
          protocol: 'TLS',
          eventCount: 1,
          firstSeenUtc: nowIso,
          lastSeenUtc: nowIso,
          processName: `docker/${log.host}`,
          dedupeKey: `sys-tls-${log.host}`,
          rawPayload: JSON.stringify({ correlatedFromLogId: log.id, summary: log.summary })
        });
      } else if (log.severity === 'critical' || log.severity === 'high') {
        generatedAlerts.push({
          ruleId: 'SYS-ERR',
          title: `Error layanan terdeteksi pada container ${log.host}`,
          severity: log.severity,
          mitreTactic: 'Impact',
          mitreTechniqueId: 'T1499',
          mitreTechniqueName: 'Endpoint Denial of Service',
          affectedHost: log.host,
          sourceIp: log.sourceIp,
          destinationIp: log.destinationIp,
          destinationPort: 80,
          protocol: log.protocol || 'DOCKER',
          eventCount: 1,
          firstSeenUtc: nowIso,
          lastSeenUtc: nowIso,
          processName: `docker/${log.host}`,
          dedupeKey: `sys-err-${log.host}-${log.severity}`,
          rawPayload: JSON.stringify({ correlatedFromLogId: log.id, summary: log.summary })
        });
      }
    }

    return generatedAlerts;
  }

  return {
    evaluateLog
  };
}
