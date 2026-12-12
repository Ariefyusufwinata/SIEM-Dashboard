'use client'
import { useCallback, useEffect, useRef, useState } from 'react'
import { SCENARIO_META } from '@/lib/sim-meta.mjs'

const TOKEN_KEY = 'zp_lab_token'

const KIND_LABEL = { normal: 'Normal', attack: 'Serangan', control: 'Pembanding' }
const EVENT_LABEL = {
  AUTH_SUCCESS: 'Login berhasil',
  AUTH_FAIL: 'Login gagal',
  LOGOUT: 'Logout',
  PASSWORD_RESET_REQUEST: 'Reset sandi',
  CREDENTIAL_CHANGE: 'Ganti kredensial',
  SUBSCRIPTION_ACTIVE: 'Langganan aktif',
  TRANSACTION: 'Transaksi',
  REFUND_REQUEST: 'Refund',
  WARRANTY_CLAIM: 'Klaim garansi',
  ORDER_VIEW: 'Lihat pesanan',
  HTTP_REQUEST: 'Request',
  FIREWALL_BLOCK: 'Diblokir firewall',
  RESPONSE_ACTION: 'Tindakan SIEM'
}

function tone(ev) {
  if (ev.eventType === 'FIREWALL_BLOCK' || ev.eventType === 'RESPONSE_ACTION') return 'danger'
  if (ev.eventType === 'AUTH_FAIL' || ev.eventType === 'CREDENTIAL_CHANGE' || (ev.statusCode && ev.statusCode >= 400)) return 'warn'
  if (ev.eventType === 'REFUND_REQUEST' || ev.eventType === 'WARRANTY_CLAIM') return 'info'
  return 'ok'
}

function sevClass(sev) {
  return `sev sev-${sev || 'low'}`
}

function timeOf(iso) {
  try {
    return new Date(iso).toLocaleTimeString('id-ID', { hour12: false })
  } catch {
    return '-'
  }
}

export default function SimulasiPage() {
  const [token, setToken] = useState('')
  const [tokenInput, setTokenInput] = useState('')
  const [authError, setAuthError] = useState('')
  const [runner, setRunner] = useState(null)
  const [feed, setFeed] = useState(null)
  const [det, setDet] = useState(null)
  const [notice, setNotice] = useState(null)
  const [siemLink, setSiemLink] = useState('http://localhost:4200')
  const tick = useRef(0)

  useEffect(() => {
    try {
      const saved = sessionStorage.getItem(TOKEN_KEY)
      if (saved) setToken(saved)
    } catch {
      // sessionStorage tidak tersedia
    }
  }, [])

  const api = useCallback(
    async (path, opts = {}) => {
      const res = await fetch(path, { ...opts, headers: { 'x-lab-token': token, 'Content-Type': 'application/json', ...(opts.headers || {}) }, cache: 'no-store' })
      const data = await res.json().catch(() => ({}))
      if (res.status === 401 || res.status === 503) {
        setAuthError(data.error || 'Kode akses ditolak.')
        setToken('')
        try {
          sessionStorage.removeItem(TOKEN_KEY)
        } catch {
          // abaikan
        }
        throw new Error('unauthorized')
      }
      return { status: res.status, data }
    },
    [token]
  )

  const refresh = useCallback(async () => {
    if (!token) return
    try {
      tick.current += 1
      const [r, f] = await Promise.all([api('/api/lab/simulate'), api('/api/lab/feed')])
      setRunner(r.data)
      setFeed(f.data)
      if (f.data.siem && f.data.siem.siemUrl) {
        const u = f.data.siem.siemUrl.replace(/\/\/(warden-siem|127\.0\.0\.1|localhost)(?=[:/]|$)/, `//${window.location.hostname}`)
        setSiemLink(u)
      }
      if (tick.current % 2 === 1) {
        const d = await api('/api/lab/detections')
        setDet(d.data)
      }
    } catch {
      // ditangani di api()
    }
  }, [api, token])

  useEffect(() => {
    if (!token) return undefined
    refresh()
    const t = setInterval(refresh, 2000)
    return () => clearInterval(t)
  }, [token, refresh])

  async function saveToken(e) {
    e.preventDefault()
    setAuthError('')
    const res = await fetch('/api/lab/simulate', { headers: { 'x-lab-token': tokenInput } })
    if (res.ok) {
      setToken(tokenInput)
      try {
        sessionStorage.setItem(TOKEN_KEY, tokenInput)
      } catch {
        // abaikan
      }
    } else {
      const data = await res.json().catch(() => ({}))
      setAuthError(data.error || 'Kode akses ditolak.')
    }
  }

  async function run(id) {
    try {
      const r = await api('/api/lab/simulate', { method: 'POST', body: JSON.stringify({ scenario: id }) })
      setNotice(r.status === 202 ? { ok: true, text: id === 'ALL' ? 'Semua skenario masuk antrean. Total sekitar 4 sampai 5 menit.' : `Skenario ${id} dijalankan.` } : { ok: false, text: r.data.error })
      refresh()
    } catch {
      // ditangani di api()
    }
  }

  async function resetLab() {
    try {
      const r = await api('/api/lab/reset', { method: 'POST' })
      setNotice({ ok: r.status === 200, text: r.data.message || r.data.error })
      setDet(null)
      refresh()
    } catch {
      // ditangani di api()
    }
  }

  function lockOut() {
    setToken('')
    try {
      sessionStorage.removeItem(TOKEN_KEY)
    } catch {
      // abaikan
    }
  }

  if (!token) {
    return (
      <main>
        <h1>Simulasi &amp; Inspeksi Ancaman</h1>
        <p className="sub">Halaman ini memicu serangan tiruan ke ZenPrimax Lab dan menampilkan apa yang dideteksi SIEM WARDEN. Karena itu aksesnya dibatasi.</p>
        <form className="card narrow" onSubmit={saveToken}>
          <h2>Masukkan kode akses lab</h2>
          <p className="sub" style={{ margin: 0 }}>
            Kode ini adalah nilai <code>LAB_ADMIN_TOKEN</code>. Untuk lab di Vercel, nilainya ada di Environment Variables project Vercel. Untuk lab di laptop atau Docker, nilainya ada di <code>lab/zenprimax-lab/.env.local</code>.
          </p>
          <label htmlFor="tok">Kode akses</label>
          <input id="tok" type="password" autoComplete="off" value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} required />
          <button type="submit">Buka panel simulasi</button>
          {authError && <p className="msg err">{authError}</p>}
        </form>
      </main>
    )
  }

  const siem = feed && feed.siem
  const siemOk = Boolean(siem && siem.keyConfigured && !siem.lastError) && !(det && det.siemReachable === false)
  const runs = (runner && runner.runs) || {}
  const per = (det && det.perScenario) || {}
  const events = (feed && feed.events) || []
  const mit = feed && feed.mitigation
  const busy = Boolean(runner && (runner.running || runner.queue.length))
  const external = Boolean(runner && runner.external)
  const attackDone = SCENARIO_META.filter((s) => s.kind === 'attack' && runs[s.id] && runs[s.id].status === 'done')
  const attackDetected = attackDone.filter((s) => per[s.id] && per[s.id].detected)

  return (
    <main className="wide">
      <div className="topbar">
        <div>
          <h1>Simulasi &amp; Inspeksi Ancaman</h1>
          <p className="sub" style={{ margin: 0 }}>Jalankan skenario ancaman ZenPrimax, lalu lihat log yang terkirim dan hasil deteksi SIEM secara langsung.</p>
        </div>
        <div className="row">
          <span className={`pill ${siemOk ? 'pill-ok' : 'pill-bad'}`}>{siemOk ? 'WARDEN SIEM terhubung' : 'SIEM tidak terhubung'}</span>
          <a className="btn-link" href={siemLink} target="_blank" rel="noreferrer">Buka dashboard SIEM</a>
          <button className="secondary small" onClick={lockOut}>Kunci panel</button>
        </div>
      </div>

      {!siemOk && (
        <p className="msg err">
          {det && det.error ? `Deteksi tidak bisa dibaca: ${det.error}. ` : ''}
          {siem && siem.lastError ? `Pengiriman log gagal: ${siem.lastError}. ` : ''}
          {external
            ? <>Pastikan WARDEN bisa diakses dari internet, <code>SIEM_URL</code> di Vercel berisi alamatnya, dan kunci di Vercel sama dengan di <code>.env</code> WARDEN.</>
            : <>Pastikan SIEM berjalan (<code>bun run start</code>) dan kunci di kedua file .env sama (<code>bun run setup-lab</code>).</>}
        </p>
      )}

      <div className="summary-strip">
        <div className="stat"><span className="stat-num">{attackDetected.length}/{attackDone.length}</span><span className="stat-label">serangan yang dijalankan sudah terdeteksi</span></div>
        <div className="stat"><span className="stat-num">{det && det.falsePositives ? det.falsePositives.length : 0}</span><span className="stat-label">alarm palsu ke pelanggan normal</span></div>
        <div className="stat"><span className="stat-num">{siem ? siem.sent : 0}</span><span className="stat-label">log terkirim ke SIEM{siem && siem.queued ? ` (${siem.queued} antre)` : ''}</span></div>
        <div className="stat-actions">
          {!external && <button onClick={() => run('ALL')} disabled={busy}>Jalankan semua skenario</button>}
          <button className="secondary" onClick={resetLab} disabled={busy}>Reset data lab</button>
        </div>
      </div>
      {notice && <p className={`msg ${notice.ok ? 'ok' : 'err'}`}>{notice.text}</p>}
      {external && (
        <p className="msg">
          Lab ini berjalan di Vercel (serverless), jadi skenario dijalankan dari laptop, bukan dari tombol.
          Di folder lab, jalankan <code>npm run simulate</code> dengan <code>LAB_URL</code> berisi alamat lab ini.
          Status dan hasil deteksi tiap skenario akan muncul di halaman ini.
        </p>
      )}

      <div className="sim-grid">
        <section>
          <h2 className="section-title">Skenario</h2>
          {SCENARIO_META.map((s) => {
            const r = runs[s.id]
            const d = per[s.id]
            const status = !r ? 'Belum dijalankan' : r.status === 'queued' ? 'Dalam antrean' : r.status === 'running' ? 'Sedang berjalan...' : r.status === 'error' ? `Gagal: ${r.error}` : `Selesai (${r.requests} request)`
            return (
              <article key={s.id} className={`card scenario ${r && r.status === 'running' ? 'is-running' : ''}`}>
                <div className="scenario-head">
                  <span className="sid">{s.id}</span>
                  <h3>{s.name}</h3>
                  <span className={`kind kind-${s.kind}`}>{KIND_LABEL[s.kind]}</span>
                </div>
                <p className="scenario-text">{s.summary}</p>
                <div className="scenario-meta">
                  {s.rules.map((rule) => <span key={rule} className="chip">{rule}</span>)}
                  {s.mitre !== '-' && <span className="chip chip-muted">MITRE {s.mitre}</span>}
                  <span className="chip chip-muted">{s.requests}</span>
                </div>
                <p className="scenario-expect"><strong>Harapan:</strong> {s.expectation}</p>
                <div className="scenario-foot">
                  {!external && <button className="small" onClick={() => run(s.id)} disabled={busy}>Jalankan</button>}
                  <span className="run-status">{status}</span>
                  {r && r.status === 'done' && s.id !== 'N1' && (
                    d && d.detected ? (
                      <span className="det det-yes">
                        {s.kind === 'control' ? 'Dikenali sebagai pengguna sah' : 'Terdeteksi'}: {d.alerts.map((a) => `${a.ruleId} ${a.severity}`).join(', ')}
                      </span>
                    ) : (
                      <span className="det det-wait">Menunggu deteksi SIEM...</span>
                    )
                  )}
                  {r && r.status === 'done' && s.id === 'N1' && (
                    <span className={`det ${det && det.falsePositives && det.falsePositives.length ? 'det-no' : 'det-yes'}`}>
                      {det && det.falsePositives && det.falsePositives.length ? `${det.falsePositives.length} alarm palsu` : 'Tidak ada alarm palsu'}
                    </span>
                  )}
                </div>
                {d && d.detected && d.alerts[0] && <p className="det-title">{d.alerts[0].title}</p>}
              </article>
            )
          })}
        </section>

        <aside>
          <div className="card">
            <div className="feed-head">
              <h2>Log ancaman terkirim ke SIEM</h2>
              <span className="chip chip-muted">{events.length} event</span>
            </div>
            <div className="feed">
              {events.length === 0 && <p className="sub">Belum ada aktivitas. Jalankan skenario atau coba login salah di halaman utama.</p>}
              {events.map((ev) => (
                <div key={ev.id} className={`feed-item tone-${tone(ev)}`}>
                  <div className="feed-top">
                    <span className="badge">{EVENT_LABEL[ev.eventType] || ev.eventType}</span>
                    {ev.statusCode ? <span className="mono">{ev.statusCode}</span> : null}
                    {ev.flags && ev.flags.length > 0 && <span className="badge badge-alert">{ev.flags.join(', ')}</span>}
                    <span className="feed-time mono">{timeOf(ev.timestampUtc)}</span>
                  </div>
                  <div className="feed-meta mono">
                    {ev.route || '-'} · IP {ev.ip || '-'}{ev.username ? ` · ${ev.username}` : ''}{ev.orderId ? ` · ${ev.orderId}` : ''}
                  </div>
                  <div className={`feed-delivery ${ev.delivered ? 'ok' : ev.error ? 'err' : ''}`}>{ev.delivered ? 'Terkirim ke SIEM' : ev.error ? `Gagal kirim: ${ev.error}` : 'Dalam antrean'}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h2>Alert terbaru dari SIEM</h2>
            {!det || !det.latestAlerts || det.latestAlerts.length === 0 ? (
              <p className="sub">Belum ada alert sejak skenario pertama dijalankan.</p>
            ) : (
              <ul className="alert-list">
                {det.latestAlerts.map((a) => (
                  <li key={a.id}>
                    <span className={sevClass(a.severity)}>{a.severity}</span>
                    <span className="mono">{a.ruleId}</span>
                    <span className="alert-title">{a.title}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h2>Status mitigasi di aplikasi</h2>
            <p className="sub" style={{ marginBottom: 8 }}>Berubah saat analis menekan tombol Blokir IP, Kunci Akun, atau Tahan Refund di dashboard SIEM.</p>
            <dl className="mit">
              <dt>IP diblokir</dt><dd className="mono">{mit && mit.blockedIps.length ? mit.blockedIps.join(', ') : '-'}</dd>
              <dt>Akun dikunci</dt><dd className="mono">{mit && mit.lockedAccounts.length ? mit.lockedAccounts.join(', ') : '-'}</dd>
              <dt>Refund ditahan</dt><dd className="mono">{mit && mit.refundsHeld.length ? mit.refundsHeld.join(', ') : '-'}</dd>
            </dl>
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h2>Aktivitas simulasi</h2>
            <ul className="runlog mono">
              {runner && runner.log.length ? runner.log.slice(0, 15).map((l, i) => <li key={i}>{timeOf(l.t)} {l.m}</li>) : <li>Belum ada.</li>}
            </ul>
          </div>
        </aside>
      </div>
    </main>
  )
}
