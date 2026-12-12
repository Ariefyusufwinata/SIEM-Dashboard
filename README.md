# WARDEN, SIEM untuk ZenPrimax

WARDEN adalah SIEM berbasis web untuk ZenPrimax. Aplikasi ini mengumpulkan **aktivitas akun** (Activity Log aplikasi) dan **traffic** (format Vercel Log Drains), lalu mengorelasikannya untuk mendeteksi ancaman seperti credential stuffing, pengambilalihan akun, penyalahgunaan refund, probe Next.js, lonjakan traffic, dan IDOR.

Folder `lab/zenprimax-lab` berisi aplikasi tiruan ZenPrimax (Next.js) beserta skenario simulasi serangan. Lab ini dipakai untuk menguji deteksi tanpa menyentuh website asli.

## Kebutuhan

- [Bun](https://bun.sh) 1.1 atau lebih baru (untuk SIEM)
- Node.js 20 atau lebih baru (untuk aplikasi lab)
- Opsional: Docker dan Docker Compose

## Menjalankan di komputer lokal

```bash
# 1. Buat kunci rahasia dan akun admin dashboard (sekali saja)
bun run setup-lab admin@warden.local "KataSandiKuat#2026"

# 2. Terminal pertama: SIEM di http://localhost:4200
bun run start

# 3. Terminal kedua: aplikasi lab di http://localhost:3000
cd lab/zenprimax-lab
npm install
npm run build
npm start
```

Di Windows PowerShell, jika muncul error `npm.ps1 cannot be loaded`, pakai `npm.cmd` sebagai ganti `npm`.

`setup-lab` menulis kunci yang sama ke `.env` (SIEM) dan `lab/zenprimax-lab/.env.local` (aplikasi lab). Menjalankan `setup-lab` dengan email dan kata sandi akan **mengganti** daftar akun dashboard dengan satu akun admin tersebut.

### Simulasi serangan

- Dari browser: buka http://localhost:3000/simulasi. Kode aksesnya adalah nilai `LAB_ADMIN_TOKEN` di `lab/zenprimax-lab/.env.local`. Tersedia 10 skenario: N1 traffic normal, S1 sampai S8 serangan, dan S9 lonjakan pengguna sah.
- Dari terminal: `npm run simulate` atau `npm run simulate:respond` di folder `lab/zenprimax-lab`. Hasilnya tersimpan di `lab/zenprimax-lab/results/` dalam format `.md` dan `.json`.

Untuk hasil pengukuran yang bersih, hentikan SIEM lalu hapus folder `src/data/` agar database dimulai dari kosong.

## Menjalankan dengan Docker

```bash
# SIEM saja
docker compose up -d --build

# SIEM dan aplikasi lab
bun run setup-lab admin@warden.local "KataSandiKuat#2026"
docker compose -f docker-compose.lab.yml up -d --build
```

Compose lab menolak berjalan jika `LAB_INGEST_KEY`, `LAB_CONSOLE_TOKEN`, `LAB_WEBHOOK_SECRET`, atau `LAB_ADMIN_TOKEN` belum terisi di `.env`.

## Konfigurasi

Semua pengaturan ada di `.env`. Daftar lengkapnya beserta penjelasan ada di `.env.example`. Yang wajib diisi untuk pemakaian nyata:

| Variabel | Fungsi |
|---|---|
| `SIEM_INGEST_API_KEY` | Kunci yang harus dikirim aplikasi saat mengirim event ke SIEM |
| `DASHBOARD_AUTH_KEY`, `DASHBOARD_USERS_ENCRYPTED` | Akun login dashboard, dibuat dengan `bun run encrypt-creds` |
| `RESPONSE_WEBHOOK_URL`, `RESPONSE_WEBHOOK_SECRET` | Alamat aplikasi yang menerima tindakan respons (blokir IP, kunci akun, tahan refund) |

Ambang setiap aturan deteksi juga bisa diubah lewat variabel lingkungan, misalnya `Z01_DISTINCT`, `Z02_DISTINCT_USERS`, dan `Z07_MIN_REQ_PER_MIN`. Daftarnya ada di bagian atas `src/zenprimax_rules.js`.

## Struktur folder

```text
├── src/
│   ├── server.js              Server HTTP: ingest, login, API dashboard, tindakan respons
│   ├── telemetry_store.js     Penyimpanan SQLite: event berantai hash, alert, audit log, laporan
│   ├── zenprimax_rules.js     Aturan korelasi Z01 sampai Z08
│   ├── correlation_engine.js  Aturan untuk log mentah container, termasuk DB-AUTH
│   ├── docker_collector.js    Opsional: membaca log container Docker
│   ├── auth.js                Login dashboard (argon2id) dan sesi bertanda tangan HMAC
│   ├── db.js                  Skema database
│   ├── config/env.js          Membaca .env dan header keamanan
│   ├── index.html, login.html
│   ├── js/
│   │   ├── core/              Format, state, kerangka halaman, komunikasi dengan server
│   │   ├── pages/             Satu file per halaman dashboard
│   │   ├── events.js          Event listener
│   │   └── main.js            Titik awal aplikasi
│   ├── css/
│   │   ├── tokens.css         Palet, huruf, jarak, radius, dan efek kaca
│   │   ├── base.css, components.css, layout.css
│   │   ├── pages/             Satu file per halaman dashboard
│   │   ├── login.css, print.css
│   ├── fonts/                 Plus Jakarta Sans dan JetBrains Mono (lisensi OFL)
│   └── tests/siem.test.js     Test otomatis
├── lab/zenprimax-lab/         Aplikasi tiruan ZenPrimax dan skrip simulasi
├── scripts/setup-lab.js       Membuat semua kunci rahasia lab sekaligus
├── docker-compose.yml         SIEM saja
└── docker-compose.lab.yml     SIEM dan aplikasi lab
```

Urutan file JavaScript dan CSS di `index.html` penting. Jika menambah file baru, daftarkan juga di `APP_SCRIPTS` atau `APP_STYLES` di `src/server.js`. Server hanya melayani file yang terdaftar.

## Halaman dashboard

| Halaman | Isi |
|---|---|
| Peringatan | Ringkasan peringatan yang belum dicek, grafik aktivitas yang bisa digeser (riwayat 7 hari per jam atau 6 jam per menit), antrean peringatan, dan panel detail dengan tombol tindakan respons |
| Catatan aktivitas | Tabel semua event yang masuk, dengan filter sumber, jenis kejadian, tingkat bahaya, dan pencarian IP atau akun |
| Aturan deteksi | Daftar aturan beserta logika dan jumlah pemicu 24 jam terakhir |
| Kasus | Kasus yang dibuat dari peringatan, langkah penanganan, dan catatan tim |
| Laporan | Ringkasan per periode (24 jam, 7 hari, 30 hari, atau tanggal tertentu) yang bisa disimpan sebagai PDF, lengkap dengan sidik jari SHA-256 |

## Sumber data

| Endpoint | Isi | Autentikasi |
|---|---|---|
| `POST /api/ingest/app` | Event Activity Log: `AUTH_SUCCESS`, `AUTH_FAIL`, `CREDENTIAL_CHANGE`, `REFUND_REQUEST`, `WARRANTY_CLAIM`, `ORDER_VIEW`, `TRANSACTION`, dan lainnya | Header `X-API-Key` |
| `POST /api/ingest/vercel` | Array log format Vercel Drains (`source`, `proxy.clientIp`, `proxy.path`, `proxy.statusCode`, `proxy.wafAction`) | `X-API-Key` atau tanda tangan `x-vercel-signature` |
| `POST /api/telemetry/ingest` | Format lama (log mentah). Alert dari pengirim selalu ditolak | `X-API-Key` |

Vercel Log Drains hanya tersedia di paket Pro dan Enterprise. Jika memakai paket lain, kirim log traffic dari aplikasi dengan format yang sama.

## Aturan deteksi

| ID | Ancaman | Logika ringkas |
|---|---|---|
| Z01 | Account sharing | 1 akun login dari 3 IP atau perangkat atau lebih dalam 30 menit |
| Z02 | Credential stuffing | 20 akun atau lebih dari 5 IP atau lebih dalam 10 menit, rata-rata paling banyak 3 percobaan per akun |
| Z03 | Brute force | 8 kali gagal ke 1 akun, atau 10 kali gagal dari 1 IP, dalam 10 menit |
| Z04 | Pengambilalihan akun | Login berhasil setelah 5 kali gagal atau lebih (tinggi), lalu ganti kredensial dalam 60 menit (kritis) |
| Z05 | Penyalahgunaan refund dan garansi | 3 klaim per akun dalam 30 hari, 1 perangkat dipakai 3 akun, atau klaim kurang dari 24 jam setelah ganti kredensial |
| Z06 | Probe dan eksploitasi Next.js | Header `x-middleware-subrequest` (CVE-2025-29927), probe Server Action (CVE-2025-55182), pola injeksi, 20 respons 404 atau lebih ke `/api/*` |
| Z07 | Lonjakan traffic | Request per menit paling sedikit 3 kali rata-rata 30 menit dan minimal 150. Dibedakan antara terkonsentrasi (bot atau DDoS L7), terkonsentrasi disertai serangan login, dan tersebar (mirip pengguna sah) |
| Z08 | IDOR | 10 ID pesanan berbeda atau lebih ditolak (403) dalam 2 menit |
| DB-AUTH | Brute force database | 5 pesan login gagal PostgreSQL atau MySQL di log container dalam 10 menit |

## Keamanan SIEM

- Ingest wajib API key. Jika key belum diisi, ingest ditolak (HTTP 503).
- Alert hanya dibuat oleh mesin korelasi. Pengirim data tidak bisa membuat atau menimpa alert.
- Event dan audit log disimpan berantai hash SHA-256. `GET /api/integrity` menghitung ulang rantai dan menunjukkan baris yang berubah.
- Setiap tindakan analis tercatat di `GET /api/audit`: ubah status alert, aktif atau nonaktif aturan, buat kasus, hapus data, tindakan respons, dan pembuatan laporan.
- Hanya role SOC Admin yang boleh menghapus data. Tabel event dan audit log tidak ikut terhapus.
- Kata sandi di-hash dengan argon2id. Login dibatasi 5 kali gagal per 15 menit per IP dan per akun. Login ke konsol sendiri ikut dipantau.
- Cookie sesi `HttpOnly`, `SameSite=Lax`, dan `Secure` saat lewat HTTPS. Logout mencabut token.
- Perubahan data lewat API wajib `Content-Type: application/json` sebagai perlindungan CSRF.
- Content Security Policy hanya mengizinkan sumber dari server sendiri. Container berjalan sebagai user non-root dengan filesystem read-only.

## Tindakan respons

Dari panel peringatan, analis bisa menjalankan **Blokir IP**, **Kunci akun**, atau **Tahan refund**. SIEM meneruskannya ke `RESPONSE_WEBHOOK_URL` dengan tanda tangan HMAC-SHA256 di header `x-warden-signature`. Aplikasi target memeriksa tanda tangan, lalu menerapkan tindakan: IP diblokir (403), akun dikunci dan semua sesinya diputus (423), atau klaim ditahan (409).

## Keterbatasan

- Skenario simulasi dan aturan deteksi disusun oleh pihak yang sama. Hasil simulasi yang sempurna belum membuktikan performa pada traffic nyata. Sebaiknya uji juga dengan skenario dari pihak lain atau log historis yang sudah disamarkan.
- Serangan bot bervolume tinggi dapat menghasilkan banyak alert Z03 per akun target. Alert belum digabung per kampanye serangan.
- Deteksi VPN pada format log lama (RUL-125) memakai sinyal dari klien sehingga mudah dipalsukan.
- Aturan kustom yang dibuat dari dashboard baru tersimpan di browser dan belum dijalankan oleh server.

## Test

```bash
bun run test
```

## Catatan serah terima

File berikut berisi rahasia atau data lokal. Jangan ikut dikirim, dan buat baru di server tujuan:

- `.env` dan `lab/zenprimax-lab/.env.local` (kunci API, akun dashboard, secret webhook)
- `src/data/` (database SIEM)
- `lab/zenprimax-lab/data/state.json` (data lab)
- `node_modules/` dan `lab/zenprimax-lab/.next/` (dibuat ulang saat `npm install` dan `npm run build`)
