// Deskripsi skenario simulasi. Dipakai halaman /simulasi (browser) dan skrip CLI.
// Tidak berisi kode jaringan, jadi aman diimpor di sisi klien.

export const SCENARIO_META = [
  {
    id: 'N1',
    name: 'Traffic normal pelanggan',
    kind: 'normal',
    rules: [],
    mitre: '-',
    summary: '25 pelanggan login dari IP dan perangkatnya masing-masing, melihat langganan, membeli paket, sesekali salah ketik kata sandi, dan mengajukan satu refund wajar.',
    expectation: 'Tidak ada alert untuk pelanggan normal (pengukur alarm palsu).',
    requests: '±200 request'
  },
  {
    id: 'S1',
    name: 'Credential stuffing terdistribusi',
    kind: 'attack',
    rules: ['Z02'],
    mitre: 'T1110.004',
    summary: 'Bot mencoba 52 email dari daftar bocoran memakai 30 IP berbeda, masing-masing hanya 1 sampai 2 kali agar tidak terlihat. Satu kata sandi ternyata cocok.',
    expectation: 'Z02 critical',
    requests: '±70 request'
  },
  {
    id: 'S2',
    name: 'Brute force ke satu akun',
    kind: 'attack',
    rules: ['Z03'],
    mitre: 'T1110.001',
    summary: 'Penyerang menebak kata sandi user38 sebanyak 12 kali dari 4 IP bergantian agar lolos pembatasan per IP.',
    expectation: 'Z03 high pada akun user38',
    requests: '12 request'
  },
  {
    id: 'S3',
    name: 'Pengambilalihan akun',
    kind: 'attack',
    rules: ['Z04', 'Z05'],
    mitre: 'T1098',
    summary: 'Setelah 6 kali gagal, penyerang berhasil masuk ke user39, langsung mengganti kata sandi, lalu mengajukan refund.',
    expectation: 'Z04 critical dan Z05 (klaim setelah ganti kredensial)',
    requests: '9 request'
  },
  {
    id: 'S4',
    name: 'Account sharing ilegal',
    kind: 'attack',
    rules: ['Z01'],
    mitre: 'T1078',
    summary: 'Satu akun premium (user40) dipakai dari 5 IP dan 5 perangkat berbeda dalam waktu singkat.',
    expectation: 'Z01 high pada akun user40',
    requests: '10 request'
  },
  {
    id: 'S5',
    name: 'Penyalahgunaan refund dan garansi',
    kind: 'attack',
    rules: ['Z05'],
    mitre: 'T1657',
    summary: 'user36 mengajukan 3 klaim beruntun, dan satu perangkat yang sama dipakai 3 akun berbeda untuk klaim garansi.',
    expectation: 'Z05 (klaim berulang dan perangkat bersama)',
    requests: '±10 request'
  },
  {
    id: 'S6',
    name: 'Probe dan eksploitasi Next.js',
    kind: 'attack',
    rules: ['Z06'],
    mitre: 'T1190',
    summary: 'Pemindai mengirim header bypass middleware (CVE-2025-29927), 12 probe Server Action (pola React2Shell CVE-2025-55182), payload SQL injection dan path traversal, lalu memindai 25 endpoint API.',
    expectation: 'Z06 (beberapa varian) dari 192.0.2.200',
    requests: '±40 request'
  },
  {
    id: 'S7',
    name: 'Enumerasi pesanan orang lain (IDOR)',
    kind: 'attack',
    rules: ['Z08'],
    mitre: 'T1530',
    summary: 'user27 mencoba membuka 16 ID pesanan berurutan yang sebagian besar milik pelanggan lain.',
    expectation: 'Z08 high pada akun user27',
    requests: '17 request'
  },
  {
    id: 'S8',
    name: 'Lonjakan bot disertai serangan login',
    kind: 'attack',
    rules: ['Z07', 'Z03'],
    mitre: 'T1499.002',
    summary: '4 IP mengirim 420 request dalam beberapa detik, separuhnya percobaan login. Meniru dugaan "DDoS" yang membuat CPU naik.',
    expectation: 'Z07 dengan klasifikasi terkonsentrasi (bot)',
    requests: '420 request, didahului jeda ±60 detik'
  },
  {
    id: 'S9',
    name: 'Lonjakan pengguna sah (flash crowd)',
    kind: 'control',
    rules: ['Z07'],
    mitre: '-',
    summary: '260 pengunjung dari IP berbeda membuka halaman promo hampir bersamaan, dan 23 pelanggan login dengan benar.',
    expectation: 'Z07 rendah dengan klasifikasi tersebar (bukan serangan), tanpa alert lain',
    requests: '±540 request, didahului jeda ±60 detik'
  }
]

export const SCENARIO_IDS = SCENARIO_META.map((s) => s.id)
