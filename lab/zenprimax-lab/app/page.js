'use client'
import { useState } from 'react'

export default function LoginPage() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setMsg(null)
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      })
      const data = await res.json()
      if (res.ok) window.location.href = '/dashboard'
      else setMsg({ err: true, text: data.error || 'Login gagal.' })
    } catch {
      setMsg({ err: true, text: 'Server tidak dapat dihubungi.' })
    } finally {
      setBusy(false)
    }
  }

  async function reset() {
    if (!email) return setMsg({ err: true, text: 'Isi email terlebih dahulu.' })
    const res = await fetch('/api/auth/reset', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email }) })
    const data = await res.json()
    setMsg({ err: !res.ok, text: data.message || data.error })
  }

  return (
    <main>
      <h1>ZenPrimax Lab</h1>
      <p className="sub">Masuk untuk mengelola langganan premium, transaksi, refund, dan klaim garansi.</p>
      <div className="nav-links">
        <a className="btn-link" href="/simulasi">Simulasi &amp; Inspeksi Ancaman</a>
      </div>
      <div className="grid">
        <form className="card" onSubmit={submit}>
          <h2>Masuk</h2>
          <label htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
          <label htmlFor="password">Kata sandi</label>
          <input id="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          <div className="row" style={{ marginTop: 14 }}>
            <button type="submit" disabled={busy}>{busy ? 'Memproses...' : 'Masuk'}</button>
            <button type="button" className="secondary" onClick={reset}>Lupa kata sandi</button>
          </div>
          {msg && <p className={`msg ${msg.err ? 'err' : 'ok'}`}>{msg.text}</p>}
        </form>
        <div className="card">
          <h2>Akun uji</h2>
          <p className="sub" style={{ margin: 0 }}>
            Tersedia 40 akun <code>user01@zenprimax.test</code> sampai <code>user40@zenprimax.test</code>.
            Kata sandi mengikuti pola <code>Lab#NN-zen</code>, misalnya <code>Lab#01-zen</code> untuk user01.
          </p>
        </div>
      </div>
    </main>
  )
}
