(function () {
  'use strict';

  window.WARDEN_INITIAL_DATA = {
    alerts: [
      {
        id: 'ALT-9408',
        ruleId: 'RUL-104',
        title: 'LSASS memory read attempt from non-system binary',
        severity: 'critical',
        disposition: 'unacknowledged',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1003.001',
        mitreTechniqueName: 'OS Credential Dumping: LSASS Memory',
        affectedHost: 'win-fin-ws14.internal',
        hostIsolated: false,
        sourceIp: '198.51.100.42',
        destinationIp: '192.0.2.14',
        destinationPort: 445,
        protocol: 'SMB',
        eventCount: 14,
        hourBucket: '19:00',
        firstSeenUtc: '2026-11-29T19:11:04Z',
        lastSeenUtc: '2026-11-29T19:14:29Z',
        processName: 'C:\\ProgramData\\diag_sync.exe',
        processSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
        rawPayload:
          '{"event_id":10,"provider":"Sysmon","host":"win-fin-ws14.internal","source_image":"C:\\\\ProgramData\\\\diag_sync.exe","target_image":"C:\\\\Windows\\\\System32\\\\lsass.exe","granted_access":"0x1fffff","sample_telemetry":true}'
      },
      {
        id: 'ALT-9407',
        ruleId: 'RUL-101',
        title: 'Distributed password spray against OIDC token endpoint',
        severity: 'critical',
        disposition: 'unacknowledged',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1110.004',
        mitreTechniqueName: 'Brute Force: Credential Stuffing',
        affectedHost: 'prod-auth-gw-01.internal',
        hostIsolated: false,
        sourceIp: '203.0.113.88',
        destinationIp: '192.0.2.10',
        destinationPort: 443,
        protocol: 'HTTPS',
        eventCount: 412,
        hourBucket: '19:00',
        firstSeenUtc: '2026-11-29T19:02:18Z',
        lastSeenUtc: '2026-11-29T19:18:51Z',
        processName: '/usr/sbin/envoy',
        processSha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
        rawPayload:
          '{"service":"oidc-gateway","status":401,"reason":"invalid_grant","distinct_accounts":68,"src_ip":"203.0.113.88","asn":"TEST-NET-3","sample_telemetry":true}'
      },
      {
        id: 'ALT-9405',
        ruleId: 'RUL-102',
        title: 'Encoded PowerShell download cradle spawned by task scheduler',
        severity: 'high',
        disposition: 'investigating',
        mitreTactic: 'Execution',
        mitreTechniqueId: 'T1059.001',
        mitreTechniqueName: 'Command and Scripting Interpreter: PowerShell',
        affectedHost: 'win-fin-ws14.internal',
        hostIsolated: false,
        sourceIp: '192.0.2.14',
        destinationIp: '198.51.100.42',
        destinationPort: 8443,
        protocol: 'TLSv1.3',
        eventCount: 6,
        hourBucket: '18:00',
        firstSeenUtc: '2026-11-29T18:42:10Z',
        lastSeenUtc: '2026-11-29T18:49:03Z',
        processName: 'powershell.exe -nop -w hidden -enc SQBFAFgA...',
        processSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        linkedIncidentId: 'INC-310',
        rawPayload:
          '{"event_id":4104,"host":"win-fin-ws14.internal","parent":"svchost.exe","cmdline":"powershell.exe -nop -w hidden -enc SQBFAFgA","egress":"198.51.100.42:8443","sample_telemetry":true}'
      },
      {
        id: 'ALT-9402',
        ruleId: 'RUL-105',
        title: 'High-entropy TXT queries indicating potential DNS tunneling',
        severity: 'high',
        disposition: 'unacknowledged',
        mitreTactic: 'Command and Control',
        mitreTechniqueId: 'T1071.004',
        mitreTechniqueName: 'Application Layer Protocol: DNS',
        affectedHost: 'db-ledger-02.internal',
        hostIsolated: false,
        sourceIp: '192.0.2.55',
        destinationIp: '203.0.113.19',
        destinationPort: 53,
        protocol: 'DNS',
        eventCount: 189,
        hourBucket: '18:00',
        firstSeenUtc: '2026-11-29T18:09:44Z',
        lastSeenUtc: '2026-11-29T18:55:12Z',
        processName: '/opt/sync-worker/agentd',
        processSha256: '7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451',
        rawPayload:
          '{"qtype":"TXT","qname":"a8f91c0d993b7e2f44a.telemetry-check.example","entropy":4.82,"queries_per_min":38,"host":"db-ledger-02.internal","sample_telemetry":true}'
      },
      {
        id: 'ALT-9398',
        ruleId: 'RUL-106',
        title: 'Kubernetes cluster-admin role binding created outside GitOps pipeline',
        severity: 'high',
        disposition: 'escalated',
        mitreTactic: 'Privilege Escalation',
        mitreTechniqueId: 'T1078',
        mitreTechniqueName: 'Valid Accounts',
        affectedHost: 'k8s-worker-04.internal',
        hostIsolated: false,
        sourceIp: '198.51.100.77',
        destinationIp: '192.0.2.90',
        destinationPort: 6443,
        protocol: 'HTTPS',
        eventCount: 2,
        hourBucket: '17:00',
        firstSeenUtc: '2026-11-29T17:19:02Z',
        lastSeenUtc: '2026-11-29T17:19:45Z',
        processName: 'kube-apiserver',
        processSha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
        linkedIncidentId: 'INC-309',
        rawPayload:
          '{"verb":"create","resource":"clusterrolebindings","subject":"system:serviceaccount:staging:debug-runner","roleRef":"cluster-admin","userAgent":"kubectl/v1.31.0","sample_telemetry":true}'
      },
      {
        id: 'ALT-9394',
        ruleId: 'RUL-103',
        title: 'Lateral SMB administrative share mount across VLAN boundary',
        severity: 'medium',
        disposition: 'unacknowledged',
        mitreTactic: 'Lateral Movement',
        mitreTechniqueId: 'T1021.002',
        mitreTechniqueName: 'Remote Services: SMB/Windows Admin Shares',
        affectedHost: 'filesrv-ops-01.internal',
        hostIsolated: false,
        sourceIp: '192.0.2.14',
        destinationIp: '192.0.2.31',
        destinationPort: 445,
        protocol: 'SMB',
        eventCount: 9,
        hourBucket: '16:00',
        firstSeenUtc: '2026-11-29T16:30:11Z',
        lastSeenUtc: '2026-11-29T16:33:00Z',
        processName: 'System',
        processSha256: 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d',
        rawPayload:
          '{"event_id":5140,"share_name":"\\\\\\\\*\\\\ADMIN$","src_ip":"192.0.2.14","dst_host":"filesrv-ops-01.internal","logon_type":3,"sample_telemetry":true}'
      },
      {
        id: 'ALT-9389',
        ruleId: 'RUL-107',
        title: 'Unscheduled outbound archive transfer exceeding 250 MB threshold',
        severity: 'medium',
        disposition: 'suppressed',
        mitreTactic: 'Exfiltration',
        mitreTechniqueId: 'T1567.002',
        mitreTechniqueName: 'Exfiltration Over Web Service: Cloud Storage',
        affectedHost: 'ci-artifact-03.internal',
        hostIsolated: false,
        sourceIp: '192.0.2.72',
        destinationIp: '198.51.100.120',
        destinationPort: 443,
        protocol: 'HTTPS',
        eventCount: 1,
        hourBucket: '14:00',
        firstSeenUtc: '2026-11-29T14:15:39Z',
        lastSeenUtc: '2026-11-29T14:16:04Z',
        processName: '/usr/bin/rclone',
        processSha256: '4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce',
        rawPayload:
          '{"bytes_out":314572800,"dst_ip":"198.51.100.120","sni":"backup-mirror.example","host":"ci-artifact-03.internal","note":"Verified CI mirror sync","sample_telemetry":true}'
      },
      {
        id: 'ALT-9381',
        ruleId: 'RUL-108',
        title: 'Repeated SSH key negotiation failure from internal jump subnet',
        severity: 'low',
        disposition: 'unacknowledged',
        mitreTactic: 'Initial Access',
        mitreTechniqueId: 'T1078',
        mitreTechniqueName: 'Valid Accounts',
        affectedHost: 'bastion-ap-01.internal',
        hostIsolated: false,
        sourceIp: '192.0.2.201',
        destinationIp: '192.0.2.5',
        destinationPort: 22,
        protocol: 'SSH',
        eventCount: 17,
        hourBucket: '12:00',
        firstSeenUtc: '2026-11-29T12:04:19Z',
        lastSeenUtc: '2026-11-29T12:08:52Z',
        processName: '/usr/sbin/sshd',
        processSha256: '6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b',
        rawPayload:
          '{"facility":"authpriv","msg":"userauth_pubkey: key type ssh-rsa not in PubkeyAcceptedAlgorithms","src_ip":"192.0.2.201","sample_telemetry":true}'
      }
    ],

    hourlyBuckets: [
      { hourUtc: '09:00', authAlerts: 6, endpointAlerts: 4, networkAlerts: 3, baselineLimit: 24 },
      { hourUtc: '10:00', authAlerts: 8, endpointAlerts: 5, networkAlerts: 4, baselineLimit: 24 },
      { hourUtc: '11:00', authAlerts: 7, endpointAlerts: 6, networkAlerts: 5, baselineLimit: 24 },
      { hourUtc: '12:00', authAlerts: 11, endpointAlerts: 4, networkAlerts: 6, baselineLimit: 24 },
      { hourUtc: '13:00', authAlerts: 9, endpointAlerts: 5, networkAlerts: 4, baselineLimit: 24 },
      { hourUtc: '14:00', authAlerts: 7, endpointAlerts: 6, networkAlerts: 8, baselineLimit: 24 },
      { hourUtc: '15:00', authAlerts: 10, endpointAlerts: 7, networkAlerts: 5, baselineLimit: 24 },
      { hourUtc: '16:00', authAlerts: 12, endpointAlerts: 8, networkAlerts: 9, baselineLimit: 24 },
      { hourUtc: '17:00', authAlerts: 14, endpointAlerts: 11, networkAlerts: 7, baselineLimit: 24 },
      { hourUtc: '18:00', authAlerts: 16, endpointAlerts: 19, networkAlerts: 18, baselineLimit: 24 },
      { hourUtc: '19:00', authAlerts: 34, endpointAlerts: 22, networkAlerts: 11, baselineLimit: 24 },
      { hourUtc: '20:00', authAlerts: 15, endpointAlerts: 9, networkAlerts: 6, baselineLimit: 24 }
    ],

    logs: [
      {
        id: 'LOG-88210',
        timestampUtc: '2026-11-29T19:18:51.402Z',
        severity: 'critical',
        facility: 'auth',
        host: 'prod-auth-gw-01.internal',
        sourceIp: '203.0.113.88',
        destinationIp: '192.0.2.10',
        action: 'AUTH_FAIL',
        protocol: 'HTTPS',
        summary: 'POST /oauth2/token returned 401 invalid_grant (spray burst #412)',
        rawSyslog:
          '<34>1 2026-11-29T19:18:51.402Z prod-auth-gw-01.internal envoy 1842 - [sample="true"] status=401 path="/oauth2/token" src=203.0.113.88 ua="python-httpx/0.27"'
      },
      {
        id: 'LOG-88209',
        timestampUtc: '2026-11-29T19:14:29.118Z',
        severity: 'critical',
        facility: 'edr',
        host: 'win-fin-ws14.internal',
        sourceIp: '198.51.100.42',
        destinationIp: '192.0.2.14',
        action: 'EXEC',
        protocol: 'SMB',
        summary: 'Sysmon EventID 10 OpenProcess(0x1FFFFF) on lsass.exe by diag_sync.exe',
        rawSyslog:
          '<130>1 2026-11-29T19:14:29.118Z win-fin-ws14.internal sysmon 4012 - [sample="true"] EventID=10 SourceImage="C:\\ProgramData\\diag_sync.exe" TargetImage="C:\\Windows\\System32\\lsass.exe" GrantedAccess=0x1FFFFF'
      },
      {
        id: 'LOG-88205',
        timestampUtc: '2026-11-29T18:55:12.009Z',
        severity: 'high',
        facility: 'dns',
        host: 'db-ledger-02.internal',
        sourceIp: '192.0.2.55',
        destinationIp: '203.0.113.19',
        action: 'QUERY',
        protocol: 'DNS',
        summary: 'TXT query a8f91c0d993b7e2f44a.telemetry-check.example (Shannon entropy 4.82)',
        rawSyslog:
          '<132>1 2026-11-29T18:55:12.009Z db-ledger-02.internal unbound 914 - [sample="true"] qname="a8f91c0d993b7e2f44a.telemetry-check.example" qtype=TXT rcode=NOERROR bytes=248'
      },
      {
        id: 'LOG-88201',
        timestampUtc: '2026-11-29T18:49:03.774Z',
        severity: 'high',
        facility: 'edr',
        host: 'win-fin-ws14.internal',
        sourceIp: '192.0.2.14',
        destinationIp: '198.51.100.42',
        action: 'EXEC',
        protocol: 'TLSv1.3',
        summary: 'ScriptBlockLogging EventID 4104 encoded WebClient payload execution',
        rawSyslog:
          '<131>1 2026-11-29T18:49:03.774Z win-fin-ws14.internal powershell 6720 - [sample="true"] EventID=4104 Parent="svchost.exe" Remote="198.51.100.42:8443"'
      },
      {
        id: 'LOG-88196',
        timestampUtc: '2026-11-29T17:19:45.310Z',
        severity: 'high',
        facility: 'k8s-audit',
        host: 'k8s-worker-04.internal',
        sourceIp: '198.51.100.77',
        destinationIp: '192.0.2.90',
        action: 'ALLOW',
        protocol: 'HTTPS',
        summary: 'ClusterRoleBinding cluster-admin granted to serviceaccount staging:debug-runner',
        rawSyslog:
          '<133>1 2026-11-29T17:19:45.310Z k8s-worker-04.internal kube-apiserver 1 - [sample="true"] auditID="77b1-90ef" verb="create" objectRef="clusterrolebindings/temp-admin-bind" code=201'
      },
      {
        id: 'LOG-88190',
        timestampUtc: '2026-11-29T16:33:00.512Z',
        severity: 'medium',
        facility: 'firewall',
        host: 'fw-core-east-01.internal',
        sourceIp: '192.0.2.14',
        destinationIp: '192.0.2.31',
        action: 'DENY',
        protocol: 'SMB',
        summary: 'East-West policy blocked TCP/445 session retry after initial ADMIN$ mount',
        rawSyslog:
          '<134>1 2026-11-29T16:33:00.512Z fw-core-east-01.internal nftables 502 - [sample="true"] action=DROP in=vlan20 out=vlan40 src=192.0.2.14 dst=192.0.2.31 dpt=445'
      },
      {
        id: 'LOG-88184',
        timestampUtc: '2026-11-29T12:08:52.190Z',
        severity: 'low',
        facility: 'auth',
        host: 'bastion-ap-01.internal',
        sourceIp: '192.0.2.201',
        destinationIp: '192.0.2.5',
        action: 'AUTH_FAIL',
        protocol: 'SSH',
        summary: 'Rejected deprecated ssh-rsa public key algorithm from jump host client',
        rawSyslog:
          '<38>1 2026-11-29T12:08:52.190Z bastion-ap-01.internal sshd 11209 - [sample="true"] Disconnecting authenticating user ops-deploy 192.0.2.201 port 53912: ssh-rsa disabled'
      }
    ],

    rules: [
      {
        id: 'RUL-101',
        name: 'OIDC Distributed Credential Spray',
        severity: 'critical',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1110.004',
        logSource: 'envoy / oidc-gateway',
        enabled: true,
        thresholdCount: 50,
        windowMinutes: 10,
        hits24h: 3,
        falsePositiveNote: 'Exclude load-testing CIDR 198.51.100.240/28 during scheduled drills.',
        sigmaYaml:
          "title: OIDC Distributed Credential Spray\nlogsource:\n  service: oidc-gateway\ndetection:\n  selection:\n    path: '/oauth2/token'\n    status: 401\n  condition: selection | count(distinct_account) by src_ip > 50"
      },
      {
        id: 'RUL-102',
        name: 'Encoded PowerShell Spawned by Service Host',
        severity: 'high',
        mitreTactic: 'Execution',
        mitreTechniqueId: 'T1059.001',
        logSource: 'windows / sysmon-powershell',
        enabled: true,
        thresholdCount: 1,
        windowMinutes: 5,
        hits24h: 6,
        falsePositiveNote: 'Verify SCCM maintenance scripts signed by internal PKI.',
        sigmaYaml:
          "title: Encoded PowerShell Spawned by Service Host\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    ParentImage|endswith: '\\svchost.exe'\n    CommandLine|contains: ' -enc '\n  condition: selection"
      },
      {
        id: 'RUL-103',
        name: 'Cross-VLAN Administrative Share Mount',
        severity: 'medium',
        mitreTactic: 'Lateral Movement',
        mitreTechniqueId: 'T1021.002',
        logSource: 'windows / security-auditing',
        enabled: true,
        thresholdCount: 3,
        windowMinutes: 15,
        hits24h: 9,
        falsePositiveNote: 'Permit backup collector subnet 192.0.2.240/29.',
        sigmaYaml:
          "title: Cross-VLAN Administrative Share Mount\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    EventID: 5140\n    ShareName: ['\\\\*\\ADMIN$', '\\\\*\\C$']\n  condition: selection"
      },
      {
        id: 'RUL-104',
        name: 'LSASS Full-Access Handle Request',
        severity: 'critical',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1003.001',
        logSource: 'windows / sysmon',
        enabled: true,
        thresholdCount: 1,
        windowMinutes: 1,
        hits24h: 2,
        falsePositiveNote: 'Signed EDR sensor binaries are excluded in collector allowlist.',
        sigmaYaml:
          "title: LSASS Full-Access Handle Request\nlogsource:\n  product: windows\n  category: process_access\ndetection:\n  selection:\n    TargetImage|endswith: '\\lsass.exe'\n    GrantedAccess: '0x1fffff'\n  condition: selection"
      },
      {
        id: 'RUL-105',
        name: 'High-Entropy Outbound DNS TXT Burst',
        severity: 'high',
        mitreTactic: 'Command and Control',
        mitreTechniqueId: 'T1071.004',
        logSource: 'dns / unbound',
        enabled: true,
        thresholdCount: 30,
        windowMinutes: 5,
        hits24h: 4,
        falsePositiveNote: 'DKIM verification lookups have lower query frequency per subdomain.',
        sigmaYaml:
          "title: High-Entropy Outbound DNS TXT Burst\nlogsource:\n  category: dns\ndetection:\n  selection:\n    qtype: 'TXT'\n    shannon_entropy|gt: 4.5\n  condition: selection | count() by host > 30"
      },
      {
        id: 'RUL-106',
        name: 'Out-of-Band Kubernetes ClusterAdmin Binding',
        severity: 'high',
        mitreTactic: 'Privilege Escalation',
        mitreTechniqueId: 'T1078',
        logSource: 'kubernetes / audit',
        enabled: true,
        thresholdCount: 1,
        windowMinutes: 5,
        hits24h: 1,
        falsePositiveNote: 'FluxCD controller service account is explicitly exempted.',
        sigmaYaml:
          "title: Out-of-Band Kubernetes ClusterAdmin Binding\nlogsource:\n  product: kubernetes\n  service: audit\ndetection:\n  selection:\n    objectRef.resource: 'clusterrolebindings'\n    verb: 'create'\n    roleRef.name: 'cluster-admin'\n  condition: selection"
      },
      {
        id: 'RUL-107',
        name: 'Large Unscheduled Cloud Storage Upload',
        severity: 'medium',
        mitreTactic: 'Exfiltration',
        mitreTechniqueId: 'T1567.002',
        logSource: 'egress-proxy / netflow',
        enabled: false,
        thresholdCount: 250,
        windowMinutes: 10,
        hits24h: 1,
        falsePositiveNote: 'Temporarily paused tuning for CI artifact mirror sync jobs.',
        sigmaYaml:
          "title: Large Unscheduled Cloud Storage Upload\nlogsource:\n  category: proxy\ndetection:\n  selection:\n    bytes_out|gt: 262144000\n  condition: selection"
      },
      {
        id: 'RUL-109',
        name: 'Portal Login Brute Force & Forced Auth Burst',
        severity: 'high',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1110.001',
        logSource: 'siem-use-case / auth-portal',
        enabled: true,
        thresholdCount: 5,
        windowMinutes: 2,
        hits24h: 0,
        falsePositiveNote: 'Corporate SSO password reset testing from QA subnet.',
        sigmaYaml:
          "title: Portal Login Brute Force\nlogsource:\n  product: webapp\n  service: auth\ndetection:\n  selection:\n    action: 'AUTH_FAIL'\n    status: 401\n  condition: selection | count() by src_ip >= 5"
      },
      {
        id: 'RUL-125',
        name: 'VPN / Anonymous Proxy Login Attempt',
        severity: 'high',
        mitreTactic: 'Command and Control',
        mitreTechniqueId: 'T1090.003',
        logSource: 'siem-use-case / vpn-intel',
        enabled: true,
        thresholdCount: 1,
        windowMinutes: 5,
        hits24h: 0,
        falsePositiveNote: 'Approved corporate WireGuard gateway IPs should be allowlisted.',
        sigmaYaml:
          "title: VPN / Anonymous Proxy Login Attempt\nlogsource:\n  product: webapp\n  service: auth\ndetection:\n  selection:\n    vpn_detected: true\n  condition: selection"
      }
    ],

    incidents: [
      {
        id: 'INC-310',
        title: 'Workstation win-fin-ws14 PowerShell staging and credential access',
        severity: 'critical',
        status: 'containment',
        ownerStation: '[IR-LEAD]',
        openedUtc: '2026-11-29T18:52:00Z',
        affectedAssets: ['win-fin-ws14.internal', 'filesrv-ops-01.internal'],
        linkedAlertIds: ['ALT-9405', 'ALT-9408'],
        summary:
          'Scheduled task executed encoded PowerShell cradle followed by unauthorized handle request against lsass.exe and lateral SMB probe [SAMPLE TELEMETRY].',
        playbook: [
          { id: 'PB-1', label: 'Verify parent process tree in Sysmon EventID 1 and 4104 logs', completed: true },
          { id: 'PB-2', label: 'Isolate win-fin-ws14.internal at EDR network filter layer', completed: false },
          { id: 'PB-3', label: 'Revoke Kerberos TGTs and rotate local service credentials', completed: false },
          { id: 'PB-4', label: 'Block egress destination 198.51.100.42:8443 on perimeter firewall', completed: false }
        ],
        notes: [
          {
            id: 'NT-1',
            timestampUtc: '2026-11-29T18:56:14Z',
            authorStation: '[SOC-T2]',
            body: 'Confirmed diag_sync.exe binary is unsigned and dropped 90 seconds after encoded script block.'
          }
        ]
      },
      {
        id: 'INC-309',
        title: 'Unauthorized cluster-admin binding in k8s-worker-04 staging namespace',
        severity: 'high',
        status: 'open',
        ownerStation: '[SOC-T2]',
        openedUtc: '2026-11-29T17:24:10Z',
        affectedAssets: ['k8s-worker-04.internal'],
        linkedAlertIds: ['ALT-9398'],
        summary:
          'Direct kubectl API call bound debug-runner service account to cluster-admin bypassing GitOps controller [SAMPLE TELEMETRY].',
        playbook: [
          { id: 'PB-5', label: 'Inspect kube-apiserver audit trail for caller client certificate', completed: true },
          { id: 'PB-6', label: 'Delete unauthorized ClusterRoleBinding temp-admin-bind', completed: true },
          { id: 'PB-7', label: 'Rotate kubeconfig tokens on jump subnet 198.51.100.0/24', completed: false }
        ],
        notes: [
          {
            id: 'NT-2',
            timestampUtc: '2026-11-29T17:31:05Z',
            authorStation: '[SOC-T1]',
            body: 'Binding deleted; auditing subsequent pod exec requests from source 198.51.100.77.'
          }
        ]
      }
    ],

    syntheticTemplates: [
      {
        severity: 'medium',
        facility: 'firewall',
        host: 'fw-core-east-01.internal',
        sourceIp: '198.51.100.42',
        destinationIp: '192.0.2.31',
        action: 'DENY',
        protocol: 'SMB',
        summary: 'Blocked outbound lateral TCP/445 SYN from quarantined segment',
        rawSyslog:
          '<134>1 fw-core-east-01.internal nftables 502 - [sample="true"] action=DROP src=198.51.100.42 dst=192.0.2.31 dpt=445'
      },
      {
        severity: 'high',
        facility: 'auth',
        host: 'prod-auth-gw-01.internal',
        sourceIp: '203.0.113.88',
        destinationIp: '192.0.2.10',
        action: 'AUTH_FAIL',
        protocol: 'HTTPS',
        summary: 'Rate limiter throttled OIDC token request from TEST-NET-3 source',
        rawSyslog:
          '<34>1 prod-auth-gw-01.internal envoy 1842 - [sample="true"] status=429 path="/oauth2/token" src=203.0.113.88'
      },
      {
        severity: 'low',
        facility: 'k8s-audit',
        host: 'k8s-worker-04.internal',
        sourceIp: '192.0.2.90',
        destinationIp: '192.0.2.90',
        action: 'ALLOW',
        protocol: 'HTTPS',
        summary: 'GitOps controller reconciled NetworkPolicy in namespace production',
        rawSyslog:
          '<133>1 k8s-worker-04.internal kube-apiserver 1 - [sample="true"] verb="patch" resource="networkpolicies" code=200'
      }
    ]
  };
})();
