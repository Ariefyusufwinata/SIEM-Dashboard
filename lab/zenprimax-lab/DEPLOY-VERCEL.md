# Deploy ZenPrimax Lab ke Vercel

Panduan ini memasang ZenPrimax Lab di Vercel (serverless, paket Hobby) dan menyambungkannya ke WARDEN yang berjalan di VPS. Tujuannya meniru kondisi ZenPrimax asli: aplikasi Next.js di Vercel tanpa Log Drains, dan log dikirim dari kode aplikasi.

Lab ini lingkungan uji. Tampilannya memakai banner "Lingkungan uji capstone, bukan situs resmi", semua datanya rekaan, dan halamannya tidak diindeks mesin pencari.

## Gambaran sambungan

```
Laptop (npm run simulate)
        |  serangan tiruan (HTTPS)
        v
ZenPrimax Lab di Vercel  --- log aktivitas + traffic (X-API-Key) --->  WARDEN di VPS
        ^                                                                 |
        |------------- webhook tindakan respons (HMAC) -------------------|
        |
Upstash Redis (data akun, pesanan, sesi, blokir)
```

## Yang berubah dibanding versi Docker

| Bagian | Docker / lokal | Vercel |
|---|---|---|
| Data lab | Memori + `data/state.json` | Upstash Redis (otomatis aktif jika variabel Upstash ada) |
| Pengiriman log ke WARDEN | Timer tiap 1 detik | `after()` dari `next/server`, dikirim setelah respons |
| Tombol "Jalankan skenario" | Dijalankan di server lab | Dijalankan dari laptop: `npm run simulate` |
| IP tiruan | Header `X-Forwarded-For` | Header `x-lab-sim-ip` + kode akses lab (Vercel menimpa `X-Forwarded-For`) |

Tanpa variabel Upstash, lab tetap berjalan seperti versi Docker.

## Langkah 1: WARDEN di VPS

1. Pasang Docker di VPS, salin repo ini, lalu isi `.env` WARDEN (lihat README utama).
2. Pasang reverse proxy dengan HTTPS (misalnya Caddy atau Nginx + Let's Encrypt) untuk domain WARDEN, misalnya `https://siem.domain-anda.id`.
3. Di `.env` WARDEN isi:
   - `TRUST_PROXY=true` (WARDEN berada di belakang reverse proxy)
   - `RESPONSE_WEBHOOK_URL=https://NAMA-LAB.vercel.app/api/siem/action` (diisi setelah Langkah 2 selesai)
   - `RESPONSE_WEBHOOK_SECRET`, `SIEM_INGEST_API_KEY`, `CONSOLE_ACCESS_TOKEN`: string acak panjang, misalnya dari `openssl rand -hex 32`
4. Jalankan WARDEN, lalu pastikan `https://siem.domain-anda.id/login` bisa dibuka dari internet.

## Langkah 2: Import ke Vercel

1. Masuk ke vercel.com, pilih **Add New > Project**, lalu import repo `SIEM-Dashboard-main`.
2. **Root Directory**: `lab/zenprimax-lab`. Framework terdeteksi sebagai Next.js.
3. Jangan deploy dulu sebelum variabel di Langkah 4 diisi. Jika sudah terlanjur, deploy ulang setelah Langkah 4.

## Langkah 3: Upstash Redis

1. Di project Vercel, buka **Storage** (atau Marketplace), pilih **Upstash for Redis**, buat database paket gratis, lalu hubungkan ke project ini.
2. Vercel otomatis menambahkan variabel `KV_REST_API_URL` dan `KV_REST_API_TOKEN` (atau `UPSTASH_REDIS_REST_URL` dan `UPSTASH_REDIS_REST_TOKEN`). Lab mengenali keduanya.

## Langkah 4: Environment Variables di Vercel

| Variabel | Isi |
|---|---|
| `SIEM_URL` | `https://siem.domain-anda.id` |
| `SIEM_INGEST_API_KEY` | Sama persis dengan `SIEM_INGEST_API_KEY` di `.env` WARDEN |
| `RESPONSE_WEBHOOK_SECRET` | Sama persis dengan `RESPONSE_WEBHOOK_SECRET` di `.env` WARDEN |
| `LAB_ADMIN_TOKEN` | String acak panjang, kode akses halaman `/simulasi` |
| `SIEM_TOKEN` | Sama dengan `CONSOLE_ACCESS_TOKEN` WARDEN (untuk membaca hasil deteksi) |
| `TRUST_PROXY` | `true` |

Setelah diisi, buka tab **Deployments** dan pilih **Redeploy**. Lalu isi `RESPONSE_WEBHOOK_URL` di WARDEN dengan alamat produksi lab (`https://NAMA-LAB.vercel.app/api/siem/action`) dan restart WARDEN.

Pakai alamat produksi, bukan alamat preview. Deployment preview bisa dilindungi login Vercel sehingga webhook dari WARDEN ditolak.

## Langkah 5: Jalankan simulasi dari laptop

Di folder `lab/zenprimax-lab` pada laptop, buat `.env.local`:

```
LAB_URL=https://NAMA-LAB.vercel.app
SIEM_URL=https://siem.domain-anda.id
SIEM_TOKEN=<CONSOLE_ACCESS_TOKEN WARDEN>
LAB_ADMIN_TOKEN=<sama dengan di Vercel>
```

Lalu jalankan:

```
npm install
npm run simulate             # semua skenario
npm run simulate:respond     # semua skenario + uji blokir IP, kunci akun, tahan refund
```

Selama simulasi berjalan, buka `https://NAMA-LAB.vercel.app/simulasi`, masukkan kode akses lab, dan lihat status skenario serta hasil deteksi WARDEN. Laporan lengkap tersimpan di folder `results/`.

Untuk hasil yang bersih, pakai database WARDEN yang masih kosong.

## Cek cepat jika ada yang tidak jalan

| Gejala | Kemungkinan penyebab |
|---|---|
| Halaman `/simulasi` menulis "SIEM tidak terhubung" | `SIEM_URL` salah, WARDEN tidak bisa diakses dari internet, atau `SIEM_TOKEN` tidak cocok |
| "Pengiriman log gagal: SIEM ... HTTP 401" | `SIEM_INGEST_API_KEY` di Vercel tidak sama dengan di WARDEN |
| Error 500 dan log Vercel menyebut Redis | Upstash belum terhubung ke project, atau belum redeploy setelah menghubungkan |
| Semua serangan terlihat dari satu IP | `LAB_ADMIN_TOKEN` di `.env.local` laptop tidak sama dengan di Vercel |
| Tombol blokir di WARDEN gagal | `RESPONSE_WEBHOOK_URL` masih alamat lama, atau `RESPONSE_WEBHOOK_SECRET` tidak sama |

## Batasan yang perlu dicatat di laporan

- Header `x-lab-sim-ip` hanya ada di lab, agar satu laptop bisa meniru serangan dari banyak IP. Header ini hanya diterima jika request membawa kode akses lab. Aplikasi produksi tidak boleh memakai mekanisme ini.
- Log traffic dikirim dari kode aplikasi (proxy Next.js dan pembungkus route), bukan dari Vercel Log Drains. Request yang diblokir firewall Vercel sebelum sampai ke aplikasi tidak tercatat.
- Data lab di Redis bisa bertabrakan kecil jika banyak request menulis data yang sama pada saat bersamaan. Untuk keperluan uji ini dampaknya bisa diabaikan.
