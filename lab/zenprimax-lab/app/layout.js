import './globals.css'

export const metadata = {
  title: 'ZenPrimax Lab',
  description: 'Aplikasi target tiruan untuk pengujian SIEM. Bukan situs resmi.',
  // Lab uji: jangan diindeks mesin pencari agar tidak tertukar dengan situs asli
  robots: { index: false, follow: false }
}

export default function RootLayout({ children }) {
  return (
    <html lang="id">
      <body>
        <div className="lab-banner">Lingkungan uji capstone. Bukan situs resmi, semua data adalah data rekaan.</div>
        {children}
      </body>
    </html>
  )
}
