'use client'
import { useEffect, useState } from 'react'

const rupiah = (n) => `Rp${Number(n || 0).toLocaleString('id-ID')}`

export default function Dashboard() {
  const [me, setMe] = useState(null)
  const [orders, setOrders] = useState([])
  const [plans, setPlans] = useState([])
  const [msg, setMsg] = useState(null)
  const [pw, setPw] = useState({ currentPassword: '', newPassword: '' })

  async function load() {
    const r = await fetch('/api/me')
    if (r.status === 401) {
      window.location.href = '/'
      return
    }
    setMe(await r.json())
    setOrders((await (await fetch('/api/orders')).json()).orders || [])
    setPlans((await (await fetch('/api/plans')).json()).plans || [])
  }

  useEffect(() => {
    load()
  }, [])

  async function call(url, body, okText) {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    const data = await res.json().catch(() => ({}))
    setMsg({ err: !res.ok, text: res.ok ? okText : data.error || 'Gagal.' })
    if (res.ok) load()
  }

  async function logout() {
    await fetch('/api/auth/logout', { method: 'POST' })
    window.location.href = '/'
  }

  if (!me) return <main><p>Memuat...</p></main>

  return (
    <main>
      <div className="topbar">
        <div>
          <h1>Halo, {me.name}</h1>
          <p className="sub" style={{ margin: 0 }}>{me.email}</p>
        </div>
        <button className="secondary" onClick={logout}>Keluar</button>
      </div>
      {msg && <p className={`msg ${msg.err ? 'err' : 'ok'}`}>{msg.text}</p>}
      <div className="grid">
        <div className="card">
          <h2>Langganan</h2>
          <p>{me.plan ? me.plan.name : '-'} aktif sampai {new Date(me.subscriptionUntil).toLocaleDateString('id-ID')}</p>
          {me.refundsHeld && <p className="msg err">Refund dan garansi akun ini sedang ditahan untuk verifikasi.</p>}
          <ul className="plans">
            {plans.map((p) => (
              <li key={p.id} className="row">
                <span style={{ flex: 1 }}>{p.name} ({rupiah(p.price)})</span>
                <button onClick={() => call('/api/orders', { planId: p.id }, `Pembelian ${p.name} berhasil.`)}>Beli</button>
              </li>
            ))}
          </ul>
        </div>
        <div className="card">
          <h2>Ganti kata sandi</h2>
          <label htmlFor="cur">Kata sandi lama</label>
          <input id="cur" type="password" value={pw.currentPassword} onChange={(e) => setPw({ ...pw, currentPassword: e.target.value })} />
          <label htmlFor="new">Kata sandi baru</label>
          <input id="new" type="password" value={pw.newPassword} onChange={(e) => setPw({ ...pw, newPassword: e.target.value })} />
          <button onClick={() => call('/api/account/password', pw, 'Kata sandi berhasil diganti.')}>Simpan</button>
        </div>
      </div>
      <div className="card" style={{ marginTop: 16 }}>
        <h2>Riwayat transaksi</h2>
        <table>
          <thead><tr><th>ID</th><th>Paket</th><th>Nilai</th><th>Tanggal</th><th>Aksi</th></tr></thead>
          <tbody>
            {orders.map((o) => (
              <tr key={o.id}>
                <td>{o.id}</td>
                <td>{o.planId}</td>
                <td>{rupiah(o.amount)}</td>
                <td>{new Date(o.createdAt).toLocaleDateString('id-ID')}</td>
                <td className="row">
                  <button className="secondary" onClick={() => call('/api/refund', { orderId: o.id, reason: 'Tidak sesuai' }, 'Pengajuan refund terkirim.')}>Refund</button>
                  <button className="secondary" onClick={() => call('/api/warranty', { orderId: o.id, issue: 'Akun tidak bisa dipakai' }, 'Klaim garansi terkirim.')}>Garansi</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </main>
  )
}
