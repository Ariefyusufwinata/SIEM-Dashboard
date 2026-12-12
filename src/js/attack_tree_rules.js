(function () {
  'use strict';

  /**
   * Rule base untuk analisa Attack Tree.
   * Memetakan setiap aturan deteksi (sistem & log aplikasi) ke tahapan serangan,
   * penjelasan bahasa awam, ID MITRE ATT&CK, dan tingkat keparahannya.
   */
  var RULE_NODES = {
    Z01: { ruleId: 'Z01', stage: 'Monetisasi Akun', relation: 'OR', plainTitle: 'Satu akun premium dipakai bersama dari banyak IP/perangkat', plainDetail: 'Akun yang sama login dari 3 atau lebih IP atau perangkat berbeda dalam 30 menit.', mitreTactic: 'Defense Evasion', mitreTechniqueId: 'T1078', severity: 'high', thresholdText: '>= 3 IP/perangkat dalam 30 menit' },
    Z02: { ruleId: 'Z02', stage: 'Pencurian Akun', relation: 'OR', plainTitle: 'Credential stuffing memakai daftar kata sandi bocoran', plainDetail: 'Banyak akun berbeda dicoba dari banyak IP, masing-masing hanya 1 sampai 3 kali.', mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.004', severity: 'critical', thresholdText: '>= 20 akun dari >= 5 IP dalam 10 menit' },
    Z03: { ruleId: 'Z03', stage: 'Pencurian Akun', relation: 'OR', plainTitle: 'Brute force ke satu akun atau dari satu IP', plainDetail: 'Login gagal berulang ke akun yang sama (dari IP mana pun) atau dari IP yang sama.', mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110.001', severity: 'high', thresholdText: '>= 8 gagal per akun atau >= 10 per IP dalam 10 menit' },
    Z04: { ruleId: 'Z04', stage: 'Ambil Alih Akun', relation: 'AND', plainTitle: 'Login berhasil setelah banyak gagal, lalu kredensial diganti', plainDetail: 'Penyerang berhasil menebak kata sandi lalu menggantinya agar pemilik asli terkunci.', mitreTactic: 'Persistence', mitreTechniqueId: 'T1098', severity: 'critical', thresholdText: '>= 5 gagal sebelum login, ganti kredensial <= 60 menit' },
    Z05: { ruleId: 'Z05', stage: 'Monetisasi Akun', relation: 'OR', plainTitle: 'Penyalahgunaan klaim refund atau garansi', plainDetail: 'Klaim berulang, satu perangkat dipakai banyak akun, atau klaim tak lama setelah kredensial diganti.', mitreTactic: 'Impact', mitreTechniqueId: 'T1657', severity: 'high', thresholdText: '>= 3 klaim per akun dalam 30 hari' },
    Z06: { ruleId: 'Z06', stage: 'Eksploitasi Celah', relation: 'OR', plainTitle: 'Probe dan eksploitasi aplikasi Next.js', plainDetail: 'Header bypass middleware, probe Server Action, pola injeksi, atau pemindaian endpoint API.', mitreTactic: 'Initial Access', mitreTechniqueId: 'T1190', severity: 'high', thresholdText: '>= 1 pola eksploitasi atau >= 20 respons 404' },
    Z07: { ruleId: 'Z07', stage: 'Gangguan Layanan', relation: 'OR', plainTitle: 'Lonjakan traffic yang dikorelasikan dengan aktivitas akun', plainDetail: 'Membedakan lonjakan bot terkonsentrasi dari lonjakan pengguna sah yang tersebar.', mitreTactic: 'Impact', mitreTechniqueId: 'T1499.002', severity: 'high', thresholdText: '>= 150 req/menit dan >= 3x rata-rata' },
    Z08: { ruleId: 'Z08', stage: 'Mengintip Data', relation: 'OR', plainTitle: 'Enumerasi pesanan milik pelanggan lain (IDOR)', plainDetail: 'Satu akun mencoba membuka banyak ID pesanan yang bukan miliknya.', mitreTactic: 'Collection', mitreTechniqueId: 'T1530', severity: 'high', thresholdText: '>= 10 pesanan ditolak dalam 2 menit' },
    'DB-AUTH': { ruleId: 'DB-AUTH', stage: 'Pencurian Akun', relation: 'OR', plainTitle: 'Brute force ke database dari log mentah', plainDetail: 'Database mencatat banyak login gagal. Bisa berarti port database terbuka ke internet.', mitreTactic: 'Credential Access', mitreTechniqueId: 'T1110', severity: 'high', thresholdText: '>= 5 gagal dalam 10 menit' },
    'RUL-101': {
      ruleId: 'RUL-101',
      stage: 'Pencurian Akun',
      relation: 'OR',
      plainTitle: 'Percobaan tebak kata sandi massal ke halaman login',
      plainDetail: 'Satu alamat IP mencoba login ke banyak akun berbeda secara berulang (401/invalid_grant).',
      mitreTactic: 'Credential Access',
      mitreTechniqueId: 'T1110.004',
      severity: 'critical',
      thresholdText: '>= 50 akun dalam 10 menit'
    },
    'RUL-102': {
      ruleId: 'RUL-102',
      stage: 'Menjalankan Program',
      relation: 'STEP',
      plainTitle: 'Skrip tersembunyi dijalankan oleh penjadwal tugas',
      plainDetail: 'PowerShell dijalankan dalam mode tersembunyi/terenkode untuk mengunduh file dari luar.',
      mitreTactic: 'Execution',
      mitreTechniqueId: 'T1059.001',
      severity: 'high',
      thresholdText: '>= 1 kejadian dalam 5 menit'
    },
    'RUL-103': {
      ruleId: 'RUL-103',
      stage: 'Menyebar ke Perangkat Lain',
      relation: 'AND',
      plainTitle: 'Akses folder admin antar segmen jaringan',
      plainDetail: 'Kredensial yang didapat dipakai untuk mencoba masuk ke folder admin (ADMIN$/C$) di server lain.',
      mitreTactic: 'Lateral Movement',
      mitreTechniqueId: 'T1021.002',
      severity: 'medium',
      thresholdText: '>= 3 kejadian dalam 15 menit'
    },
    'RUL-104': {
      ruleId: 'RUL-104',
      stage: 'Pencurian Akun',
      relation: 'AND',
      plainTitle: 'Program asing membaca memori kata sandi Windows',
      plainDetail: 'Aplikasi tidak dikenal mengakses proses lsass.exe untuk mengambil kata sandi yang tersimpan.',
      mitreTactic: 'Credential Access',
      mitreTechniqueId: 'T1003.001',
      severity: 'critical',
      thresholdText: '>= 1 kejadian dalam 1 menit'
    },
    'RUL-105': {
      ruleId: 'RUL-105',
      stage: 'Kendali Jarak Jauh',
      relation: 'OR',
      plainTitle: 'Pengiriman data mencurigakan lewat jalur DNS',
      plainDetail: 'Banyak permintaan DNS TXT dengan nama acak berentropi tinggi menuju server luar.',
      mitreTactic: 'Command and Control',
      mitreTechniqueId: 'T1071.004',
      severity: 'high',
      thresholdText: '>= 30 query dalam 5 menit'
    },
    'RUL-106': {
      ruleId: 'RUL-106',
      stage: 'Naik Hak Akses',
      relation: 'AND',
      plainTitle: 'Pemberian hak admin penuh di luar prosedur resmi',
      plainDetail: 'Akun sistem mendapat hak tertinggi (cluster-admin) secara manual tanpa lewat GitOps.',
      mitreTactic: 'Privilege Escalation',
      mitreTechniqueId: 'T1078',
      severity: 'high',
      thresholdText: '>= 1 kejadian dalam 5 menit'
    },
    'RUL-107': {
      ruleId: 'RUL-107',
      stage: 'Pencurian Data Keluar',
      relation: 'OR',
      plainTitle: 'Pengiriman arsip data besar ke luar jaringan (> 250 MB)',
      plainDetail: 'Transfer file berukuran besar keluar dari server internal di luar jadwal rutin.',
      mitreTactic: 'Exfiltration',
      mitreTechniqueId: 'T1567.002',
      severity: 'medium',
      thresholdText: '> 250 MB dalam 10 menit'
    },
    'RUL-108': {
      ruleId: 'RUL-108',
      stage: 'Akses Awal',
      relation: 'OR',
      plainTitle: 'Percobaan kunci SSH gagal berulang kali',
      plainDetail: 'Perangkat internal gagal menegosiasikan kunci SSH lama ke server bastion berulang kali.',
      mitreTactic: 'Initial Access',
      mitreTechniqueId: 'T1078',
      severity: 'low',
      thresholdText: '>= 10 kegagalan SSH dalam 5 menit'
    },
    'RUL-109': {
      ruleId: 'RUL-109',
      stage: 'Pencurian Akun',
      relation: 'OR',
      plainTitle: 'Brute force login ke halaman admin aplikasi',
      plainDetail: 'Gagal login berulang kali (401) ke /api/login atau /admin dari IP yang sama.',
      mitreTactic: 'Credential Access',
      mitreTechniqueId: 'T1110.001',
      severity: 'high',
      thresholdText: '>= 5 gagal login dalam 2 menit'
    },
    'RUL-110': {
      ruleId: 'RUL-110',
      stage: 'Eksploitasi Celah',
      relation: 'OR',
      plainTitle: 'Percobaan SQL Injection atau Command Injection',
      plainDetail: "Input mengandung pola serangan seperti ' OR 1=1, UNION SELECT, atau perintah shell (; ls).",
      mitreTactic: 'Initial Access',
      mitreTechniqueId: 'T1190',
      severity: 'critical',
      thresholdText: '>= 1 pola injeksi terdeteksi'
    },
    'RUL-111': {
      ruleId: 'RUL-111',
      stage: 'Eksploitasi Celah',
      relation: 'OR',
      plainTitle: 'Percobaan baca file sistem (Path Traversal)',
      plainDetail: 'Parameter URL mencoba keluar folder aplikasi menggunakan pola ../ atau /etc/passwd.',
      mitreTactic: 'Discovery',
      mitreTechniqueId: 'T1083',
      severity: 'high',
      thresholdText: '>= 1 pola traversal terdeteksi'
    },
    'RUL-112': {
      ruleId: 'RUL-112',
      stage: 'Eksploitasi Celah',
      relation: 'OR',
      plainTitle: 'Percobaan sisip skrip berbahaya (XSS)',
      plainDetail: 'Input form atau komentar mengandung tag <script> atau atribut onerror=.',
      mitreTactic: 'Initial Access',
      mitreTechniqueId: 'T1190',
      severity: 'medium',
      thresholdText: '>= 3 percobaan dalam 5 menit'
    },
    'RUL-113': {
      ruleId: 'RUL-113',
      stage: 'Bertahan di Sistem',
      relation: 'AND',
      plainTitle: 'Upload file berbahaya / Web Shell (.php, .jsp, .sh, .exe)',
      plainDetail: 'Penyerang mencoba mengunggah file program agar bisa menjalankan perintah di server.',
      mitreTactic: 'Persistence',
      mitreTechniqueId: 'T1505.003',
      severity: 'critical',
      thresholdText: '>= 1 file eksekusi diunggah'
    },
    'RUL-114': {
      ruleId: 'RUL-114',
      stage: 'Pengintaian Awal',
      relation: 'OR',
      plainTitle: 'Lonjakan Error 500 akibat pengujian acak (Fuzzing)',
      plainDetail: 'Endpoint aplikasi mengalami banyak error 500 berturut-turut dari satu sumber IP.',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1499',
      severity: 'medium',
      thresholdText: '>= 15 error 500 dalam 3 menit'
    },
    'RUL-115': {
      ruleId: 'RUL-115',
      stage: 'Naik Hak Akses',
      relation: 'OR',
      plainTitle: 'Percobaan paksa membuka menu admin (403 Forbidden)',
      plainDetail: 'Akun pengguna biasa mencoba mengakses /api/admin/* berulang kali.',
      mitreTactic: 'Privilege Escalation',
      mitreTechniqueId: 'T1078',
      severity: 'high',
      thresholdText: '>= 5 status 403 dalam 5 menit'
    },
    'RUL-116': {
      ruleId: 'RUL-116',
      stage: 'Mengintip Data',
      relation: 'OR',
      plainTitle: 'Percobaan melihat data milik pengguna lain (IDOR)',
      plainDetail: 'Mengakses ID berurutan (/orders/101, 102, 103) yang bukan miliknya.',
      mitreTactic: 'Collection',
      mitreTechniqueId: 'T1530',
      severity: 'high',
      thresholdText: '>= 10 akses ID berbeda dalam 2 menit'
    },
    'RUL-117': {
      ruleId: 'RUL-117',
      stage: 'Penyalahgunaan Sesi',
      relation: 'AND',
      plainTitle: 'Login dari dua lokasi/IP berbeda dalam waktu singkat',
      plainDetail: 'Satu akun atau token sesi dipakai bersamaan dari IP yang berjauhan.',
      mitreTactic: 'Defense Evasion',
      mitreTechniqueId: 'T1550.001',
      severity: 'high',
      thresholdText: '>= 2 IP berbeda dalam 10 menit'
    },
    'RUL-118': {
      ruleId: 'RUL-118',
      stage: 'Gangguan Layanan',
      relation: 'OR',
      plainTitle: 'Permintaan API berlebihan / Scraping massal (429)',
      plainDetail: 'Traffic dari satu IP melebihi batas wajar hingga dibatasi sistem (rate limit).',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1498',
      severity: 'medium',
      thresholdText: '>= 20 status 429 dalam 1 menit'
    },
    'RUL-119': {
      ruleId: 'RUL-119',
      stage: 'Pencurian Data Keluar',
      relation: 'AND',
      plainTitle: 'Unduh / export data dalam jumlah besar di luar jam kerja',
      plainDetail: 'Pengunduhan file CSV/JSON berukuran besar (> 100 MB) di luar jam operasional.',
      mitreTactic: 'Exfiltration',
      mitreTechniqueId: 'T1567',
      severity: 'high',
      thresholdText: '> 100 MB di luar jam kerja'
    },
    'RUL-120': {
      ruleId: 'RUL-120',
      stage: 'Gangguan Layanan',
      relation: 'OR',
      plainTitle: 'Permintaan reset kata sandi secara massal',
      plainDetail: 'Satu IP mengirim permintaan lupa kata sandi ke banyak email sekaligus.',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1499.002',
      severity: 'medium',
      thresholdText: '>= 10 email berbeda dalam 5 menit'
    },
    'RUL-121': {
      ruleId: 'RUL-121',
      stage: 'Pengintaian Awal',
      relation: 'OR',
      plainTitle: 'Pemindaian halaman atau endpoint yang tidak ada (404)',
      plainDetail: 'Satu IP mencoba banyak alamat URL secara cepat untuk mencari celah aplikasi web.',
      mitreTactic: 'Reconnaissance',
      mitreTechniqueId: 'T1595.003',
      severity: 'low',
      thresholdText: '>= 30 status 404 dalam 2 menit'
    },
    'RUL-122': {
      ruleId: 'RUL-122',
      stage: 'Pengintaian Awal',
      relation: 'OR',
      plainTitle: 'Pemindaian port jaringan secara berurutan (Port Scan)',
      plainDetail: 'Satu IP mencoba menghubungi banyak port berbeda (22, 80, 443, 3389) dalam waktu singkat.',
      mitreTactic: 'Discovery',
      mitreTechniqueId: 'T1046',
      severity: 'medium',
      thresholdText: '>= 15 port berbeda dalam 1 menit'
    },
    'RUL-123': {
      ruleId: 'RUL-123',
      stage: 'Dampak & Pemerasan',
      relation: 'AND',
      plainTitle: 'Indikasi Ransomware (hapus backup & enkripsi file massal)',
      plainDetail: 'Perintah menghapus shadow copy (vssadmin) atau modifikasi ratusan file secara cepat.',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1490',
      severity: 'critical',
      thresholdText: '>= 1 perintah hapus backup atau > 100 file/menit'
    },
    'RUL-124': {
      ruleId: 'RUL-124',
      stage: 'Naik Hak Akses',
      relation: 'OR',
      plainTitle: 'Akses langsung pod produksi atau container berhak penuh',
      plainDetail: 'Eksekusi kubectl exec ke pod produksi atau pembuatan privileged container.',
      mitreTactic: 'Privilege Escalation',
      mitreTechniqueId: 'T1611',
      severity: 'high',
      thresholdText: '>= 1 kejadian di namespace produksi'
    },
    'RUL-125': {
      ruleId: 'RUL-125',
      stage: 'Akses Awal',
      relation: 'OR',
      plainTitle: 'Percobaan login melalui VPN, Proxy Anonim, atau Exit Node',
      plainDetail: 'Pengguna mencoba masuk ke portal login menggunakan IP exit node VPN, proxy berlapis, atau jaringan anonim.',
      mitreTactic: 'Command and Control',
      mitreTechniqueId: 'T1090.003',
      severity: 'high',
      thresholdText: '>= 1 koneksi VPN/Proxy terdeteksi saat login'
    },
    'SYS-TLS': {
      ruleId: 'SYS-TLS',
      stage: 'Gangguan Layanan',
      relation: 'OR',
      plainTitle: 'Gangguan sertifikat TLS / ACME pada reverse proxy',
      plainDetail: 'Traefik atau reverse proxy gagal memvalidasi/memperbarui sertifikat SSL/TLS sehingga berisiko downgrade atau downtime HTTPS.',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1498',
      severity: 'high',
      thresholdText: '>= 1 kegagalan ACME/TLS pada proxy'
    },
    'SYS-ERR': {
      ruleId: 'SYS-ERR',
      stage: 'Gangguan Layanan',
      relation: 'OR',
      plainTitle: 'Error aplikasi atau kegagalan layanan container',
      plainDetail: 'Container mencatat error 5xx, exception, atau kegagalan koneksi layanan yang berpotensi mengganggu ketersediaan sistem.',
      mitreTactic: 'Impact',
      mitreTechniqueId: 'T1499',
      severity: 'high',
      thresholdText: '>= 1 error kritis/tinggi pada log container'
    }
  };

  var TREE_TEMPLATES = [
    {
      id: 'ZP-ACCOUNT',
      category: 'application',
      title: 'ZenPrimax: Pengambilalihan dan Penyalahgunaan Akun Pelanggan',
      goal: 'Menguasai akun pelanggan lalu mengambil keuntungan (berbagi akun premium atau klaim refund/garansi palsu).',
      ruleChain: ['Z02', 'Z03', 'Z04', 'Z01', 'Z05'],
      hierarchy: {
        label: 'Untung dari Akun Pelanggan',
        gate: 'OR',
        children: [
          {
            label: 'Ambil Alih Akun',
            gate: 'AND',
            children: [
              { label: 'Tebak Kata Sandi', gate: 'OR', children: [{ label: 'Credential Stuffing', ruleId: 'Z02' }, { label: 'Brute Force', ruleId: 'Z03' }] },
              { label: 'Login & Ganti Kredensial', ruleId: 'Z04' }
            ]
          },
          {
            label: 'Monetisasi',
            gate: 'OR',
            children: [
              { label: 'Account Sharing', ruleId: 'Z01' },
              { label: 'Klaim Refund/Garansi', ruleId: 'Z05' }
            ]
          }
        ]
      }
    },
    {
      id: 'ZP-APP',
      category: 'application',
      title: 'ZenPrimax: Serangan Aplikasi Next.js dan Ketersediaan Layanan',
      goal: 'Mencari celah aplikasi, mengintip data pelanggan lain, atau membuat layanan lambat dan mati.',
      ruleChain: ['Z06', 'Z08', 'Z07', 'DB-AUTH'],
      hierarchy: {
        label: 'Ganggu atau Bobol Aplikasi',
        gate: 'OR',
        children: [
          { label: 'Probe/Eksploitasi Next.js', ruleId: 'Z06' },
          { label: 'Intip Pesanan Orang Lain', ruleId: 'Z08' },
          { label: 'Banjiri Traffic', ruleId: 'Z07' },
          { label: 'Bobol Database', ruleId: 'DB-AUTH' }
        ]
      }
    },
    {
      id: 'INC-310',
      category: 'incident',
      title: 'Pengambilalihan Workstation & Penyebaran Jaringan (win-fin-ws14)',
      goal: 'Menguasai komputer staf keuangan, mencuri kata sandi Windows, lalu menyebar ke server file.',
      ruleChain: ['RUL-102', 'RUL-104', 'RUL-103'],
      hierarchy: {
        label: 'Kuasai Jaringan Kantor',
        gate: 'OR',
        children: [
          {
            label: 'Bobol Komputer Staf',
            gate: 'AND',
            children: [
              { label: 'Skrip PowerShell Tersembunyi', ruleId: 'RUL-102' },
              { label: 'Baca Memori Password', ruleId: 'RUL-104' }
            ]
          },
          {
            label: 'Sebar ke Server Lain',
            gate: 'OR',
            children: [
              { label: 'Buka Folder Admin SMB', ruleId: 'RUL-103' },
              { label: 'Tebak Password Login', ruleId: 'RUL-101' }
            ]
          },
          {
            label: 'Kendali Jarak Jauh',
            gate: 'OR',
            children: [
              { label: 'Jalur Rahasia DNS', ruleId: 'RUL-105' }
            ]
          }
        ]
      }
    },
    {
      id: 'INC-309',
      category: 'incident',
      title: 'Eskalasi Hak Akses Penuh di Cluster Kubernetes (k8s-worker-04)',
      goal: 'Mendapatkan hak kontrol tertinggi (cluster-admin) tanpa melewati prosedur persetujuan resmi.',
      ruleChain: ['RUL-106'],
      hierarchy: {
        label: 'Kontrol Penuh Cluster',
        gate: 'OR',
        children: [
          {
            label: 'Bypass Jalur Resmi',
            gate: 'AND',
            children: [
              { label: 'Akses IP Jump Subnet', forceStatus: 'T' },
              { label: 'Buat Hak Cluster Admin', ruleId: 'RUL-106' }
            ]
          },
          { label: 'Upload Web Shell', ruleId: 'RUL-113' },
          { label: 'Curi Data Keluar', ruleId: 'RUL-107' }
        ]
      }
    },
    {
      id: 'CASE-AUTH',
      category: 'incident',
      title: 'Pembobolan Akun via Serangan Login (prod-auth-gw & bastion)',
      goal: 'Masuk ke sistem dengan menebak kata sandi secara massal atau mencoba kunci akses lama.',
      ruleChain: ['RUL-101', 'RUL-108', 'RUL-109'],
      hierarchy: {
        label: 'Masuk Tanpa Izin',
        gate: 'OR',
        children: [
          { label: 'Password Spray OIDC', ruleId: 'RUL-101' },
          { label: 'Gagal Kunci SSH', ruleId: 'RUL-108' },
          { label: 'Brute Force Admin', ruleId: 'RUL-109' },
          {
            label: 'Ambil Alih Sesi',
            gate: 'AND',
            children: [
              { label: 'Reset Password Massal', ruleId: 'RUL-120' },
              { label: 'Login Lokasi Berbeda', ruleId: 'RUL-117' }
            ]
          }
        ]
      }
    },
    {
      id: 'CASE-EXFIL',
      category: 'incident',
      title: 'Jalur Rahasia DNS & Pengiriman Data Besar Keluar',
      goal: 'Menyelundupkan data keluar jaringan atau menerima perintah jarak jauh tanpa terdeteksi firewall.',
      ruleChain: ['RUL-105', 'RUL-107'],
      hierarchy: {
        label: 'Kirim Data Keluar',
        gate: 'OR',
        children: [
          { label: 'DNS Tunneling', ruleId: 'RUL-105' },
          { label: 'Upload Arsip > 250MB', ruleId: 'RUL-107' },
          { label: 'Export Data Tak Terjadwal', ruleId: 'RUL-119' }
        ]
      }
    },
    {
      id: 'APP-ATO',
      category: 'application',
      title: 'Log Aplikasi: Pengambilalihan Akun (Account Takeover)',
      goal: 'Mengambil alih akun pengguna atau admin aplikasi web untuk menyalahgunakan fitur sistem.',
      ruleChain: ['RUL-109', 'RUL-120', 'RUL-117', 'RUL-125'],
      hierarchy: {
        label: 'Ambil Alih Akun',
        gate: 'AND',
        children: [
          {
            label: 'Cari Celah Masuk',
            gate: 'OR',
            children: [
              { label: 'Brute Force Login', ruleId: 'RUL-109' },
              { label: 'Reset Password Massal', ruleId: 'RUL-120' }
            ]
          },
          {
            label: 'Anomali Jaringan',
            gate: 'OR',
            children: [
              { label: 'Login Lokasi Berbeda', ruleId: 'RUL-117' },
              { label: 'Login via VPN / Proxy', ruleId: 'RUL-125' }
            ]
          }
        ]
      }
    },
    {
      id: 'APP-WEB',
      category: 'application',
      title: 'Log Aplikasi: Eksploitasi Celah Web hingga Web Shell',
      goal: 'Menemukan celah input aplikasi web lalu menanam file berbahaya untuk menguasai server.',
      ruleChain: ['RUL-121', 'RUL-114', 'RUL-110', 'RUL-111', 'RUL-112', 'RUL-113'],
      hierarchy: {
        label: 'Kuasai Server Web',
        gate: 'AND',
        children: [
          {
            label: 'Pengintaian',
            gate: 'OR',
            children: [
              { label: 'Scan URL 404', ruleId: 'RUL-121' },
              { label: 'Fuzzing Error 500', ruleId: 'RUL-114' }
            ]
          },
          {
            label: 'Eksploitasi Input',
            gate: 'OR',
            children: [
              { label: 'SQL / Cmd Injection', ruleId: 'RUL-110' },
              { label: 'Path Traversal', ruleId: 'RUL-111' },
              { label: 'XSS Probe', ruleId: 'RUL-112' }
            ]
          },
          { label: 'Upload Web Shell', ruleId: 'RUL-113' }
        ]
      }
    },
    {
      id: 'APP-DATA',
      category: 'application',
      title: 'Log Aplikasi: Akses Ilegal & Pencurian Data',
      goal: 'Melewati batas hak akses aplikasi untuk mengintip data user lain atau mengunduh data massal.',
      ruleChain: ['RUL-115', 'RUL-116', 'RUL-119', 'RUL-118'],
      hierarchy: {
        label: 'Curi Data Aplikasi',
        gate: 'OR',
        children: [
          {
            label: 'Akses & Unduh Data',
            gate: 'AND',
            children: [
              { label: 'Akses Menu Admin 403', ruleId: 'RUL-115' },
              { label: 'Intip Data IDOR', ruleId: 'RUL-116' },
              { label: 'Export Data Besar', ruleId: 'RUL-119' }
            ]
          },
          { label: 'Scraping Flood 429', ruleId: 'RUL-118' }
        ]
      }
    },
    {
      id: 'GEN-SERVER',
      category: 'application',
      title: 'Alur Serangan & Gangguan Umum Infrastruktur Container Server',
      goal: 'Memetakan tahapan serangan umum pada server container (Scan -> Brute Force/VPN -> Eksploitasi Web -> Gangguan Layanan/TLS -> Dampak).',
      ruleChain: ['RUL-121', 'RUL-109', 'RUL-125', 'RUL-110', 'RUL-111', 'SYS-TLS', 'SYS-ERR', 'RUL-118', 'RUL-124'],
      hierarchy: {
        label: 'Kompromi / Gangguan Server',
        gate: 'OR',
        children: [
          {
            label: '1. Pengintaian & Akses Awal',
            gate: 'OR',
            children: [
              { label: 'Scan Endpoint 404', ruleId: 'RUL-121' },
              { label: 'Brute Force Login', ruleId: 'RUL-109' },
              { label: 'Login via VPN / Proxy', ruleId: 'RUL-125' }
            ]
          },
          {
            label: '2. Eksploitasi Aplikasi',
            gate: 'OR',
            children: [
              { label: 'SQL / Cmd Injection', ruleId: 'RUL-110' },
              { label: 'Path Traversal', ruleId: 'RUL-111' }
            ]
          },
          {
            label: '3. Gangguan Layanan & TLS',
            gate: 'OR',
            children: [
              { label: 'Error TLS / ACME Proxy', ruleId: 'SYS-TLS' },
              { label: 'Error Layanan Container', ruleId: 'SYS-ERR' },
              { label: 'Scraping Flood 429', ruleId: 'RUL-118' }
            ]
          },
          {
            label: '4. Eskalasi Container',
            gate: 'AND',
            children: [
              { label: 'Akses Pod / Container Penuh', ruleId: 'RUL-124' }
            ]
          }
        ]
      }
    }
  ];

  var SEVERITY_RANK = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1
  };

  function maxSeverity(a, b) {
    var ra = SEVERITY_RANK[a] || 1;
    var rb = SEVERITY_RANK[b] || 1;
    return ra >= rb ? a : b;
  }

  var TACTIC_TO_TEMPLATE = {
    'Credential Access': 'CASE-AUTH',
    'Initial Access': 'APP-WEB',
    Execution: 'INC-310',
    'Privilege Escalation': 'INC-309',
    'Lateral Movement': 'INC-310',
    'Command and Control': 'CASE-EXFIL',
    Exfiltration: 'CASE-EXFIL',
    Impact: 'APP-ATO',
    Collection: 'APP-DATA',
    Discovery: 'APP-WEB',
    Reconnaissance: 'APP-WEB',
    Persistence: 'APP-WEB',
    'Defense Evasion': 'APP-ATO'
  };

  function findTemplateForTarget(targetId, alerts) {
    var direct = TREE_TEMPLATES.find(function (t) {
      return t.id === targetId;
    });
    if (direct) return direct;

    if (alerts && alerts.length > 0) {
      var ruleIds = alerts.map(function (a) { return a.ruleId; });
      var byRule = TREE_TEMPLATES.find(function (t) {
        return ruleIds.some(function (rid) {
          return t.ruleChain.indexOf(rid) !== -1;
        });
      });
      if (byRule) return byRule;

      for (var i = 0; i < alerts.length; i += 1) {
        var tac = alerts[i] && alerts[i].mitreTactic;
        var mappedId = tac ? TACTIC_TO_TEMPLATE[tac] : null;
        if (mappedId) {
          var byTactic = TREE_TEMPLATES.find(function (t) {
            return t.id === mappedId;
          });
          if (byTactic) return byTactic;
        }
      }
    }
    return TREE_TEMPLATES.find(function (t) { return t.id === 'GEN-SERVER'; }) || null;
  }

  /**
   * Menganalisa Attack Tree berdasarkan rule base di atas.
   * Mengembalikan struktur pohon lengkap dengan status kecocokan aturan dan keparahan tertinggi.
   */
  function analyzeAttackTree(options) {
    var opts = options || {};
    var targetId = opts.targetId || '';
    var title = opts.title || '';
    var alerts = Array.isArray(opts.alerts) ? opts.alerts : [];
    var allRules = Array.isArray(opts.rules) ? opts.rules : [];

    var matchedRuleIds = {};
    alerts.forEach(function (a) {
      if (a && a.ruleId) {
        matchedRuleIds[a.ruleId] = a.id;
      }
    });

    var template = findTemplateForTarget(targetId, alerts);
    var chain = template ? template.ruleChain.slice() : [];

    if (chain.length === 0) {
      alerts.forEach(function (a) {
        if (a && a.ruleId && chain.indexOf(a.ruleId) === -1) {
          chain.push(a.ruleId);
        }
      });
      if (chain.length === 0 && opts.fallbackRuleId) {
        chain.push(opts.fallbackRuleId);
      }
    }

    var overallSeverity = 'low';
    var matchedCount = 0;

    var steps = chain.map(function (rid, idx) {
      var baseNode = RULE_NODES[rid];
      var liveRule = allRules.find(function (r) { return r.id === rid; });
      var isMatched = Boolean(matchedRuleIds[rid]);
      if (isMatched) matchedCount += 1;

      var sev = baseNode
        ? baseNode.severity
        : (liveRule ? liveRule.severity : 'medium');
      overallSeverity = maxSeverity(overallSeverity, sev);

      return {
        order: idx + 1,
        ruleId: rid,
        stage: baseNode ? baseNode.stage : (liveRule ? liveRule.mitreTactic : 'Deteksi Sistem'),
        relation: idx === 0 ? 'STEP' : (baseNode ? baseNode.relation : 'AND'),
        title: baseNode ? baseNode.plainTitle : (liveRule ? liveRule.name : 'Aturan ' + rid),
        detail: baseNode
          ? baseNode.plainDetail
          : (liveRule ? liveRule.falsePositiveNote : 'Pola terdeteksi oleh aturan ' + rid + '.'),
        mitreId: baseNode ? baseNode.mitreTechniqueId : (liveRule ? liveRule.mitreTechniqueId : '-'),
        thresholdText: baseNode
          ? baseNode.thresholdText
          : (liveRule ? '>= ' + liveRule.thresholdCount + ' dalam ' + liveRule.windowMinutes + ' menit' : '-'),
        severity: sev,
        matchedAlertId: matchedRuleIds[rid] || null,
        ruleEnabled: liveRule ? Boolean(liveRule.enabled) : true
      };
    });

    // Korelasi multi-tahap (RUL-901 / RUL-902): jika >= 2 aturan berbeda terpenuhi, naikkan ke critical
    var correlationNote = '';
    if (matchedCount >= 2) {
      overallSeverity = 'critical';
      correlationNote = 'Korelasi multi-tahap aktif: ' + matchedCount + ' aturan terpenuhi pada rantai serangan ini.';
    }

    var anyIsolated = alerts.some(function (a) { return Boolean(a && a.hostIsolated); });
    var anySuppressed = alerts.some(function (a) { return a && a.disposition === 'suppressed'; });

    function buildHierarchy(node) {
      var children = Array.isArray(node.children) ? node.children.map(buildHierarchy) : [];
      var statusCode = '';
      var nodeSeverity = 'low';
      if (children.length === 0) {
        if (node.forceStatus) {
          statusCode = node.forceStatus;
        } else if (node.ruleId && matchedRuleIds[node.ruleId]) {
          statusCode = anySuppressed ? 'B' : 'T';
        } else if (anyIsolated) {
          statusCode = 'B';
        } else {
          statusCode = 'P';
        }
        if (node.ruleId && RULE_NODES[node.ruleId]) {
          nodeSeverity = RULE_NODES[node.ruleId].severity;
        } else if (node.severity) {
          nodeSeverity = node.severity;
        } else if (statusCode === 'T') {
          nodeSeverity = 'medium';
        }
      } else {
        children.forEach(function (c) {
          nodeSeverity = maxSeverity(nodeSeverity, c.severity);
        });
      }
      return {
        label: node.label,
        gate: node.gate || 'OR',
        ruleId: node.ruleId || null,
        statusCode: statusCode,
        severity: nodeSeverity,
        children: children
      };
    }

    var rootNode = template && template.hierarchy
      ? buildHierarchy(template.hierarchy)
      : buildHierarchy({
        label: title || 'Tujuan Penyerang',
        gate: 'OR',
        children: steps.map(function (s) {
          return { label: s.stage, ruleId: s.ruleId };
        })
      });

    return {
      id: template ? template.id : (targetId || 'CUSTOM'),
      category: template ? template.category : 'incident',
      title: template ? template.title : (title || 'Analisa Alur Serangan'),
      goal: template
        ? template.goal
        : 'Mengidentifikasi tahapan serangan dan potensi langkah lanjutan berdasarkan aturan yang cocok.',
      severity: overallSeverity,
      matchedCount: matchedCount,
      correlationNote: correlationNote,
      rootNode: rootNode,
      steps: steps
    };
  }

  window.WARDEN_ATTACK_TREE_RULES = {
    ruleNodes: RULE_NODES,
    treeTemplates: TREE_TEMPLATES,
    analyze: analyzeAttackTree
  };
})();
