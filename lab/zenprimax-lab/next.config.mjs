/** @type {import('next').NextConfig} */
const nextConfig = {
  // standalone hanya untuk image Docker. Di Vercel, output diatur oleh Vercel sendiri.
  ...(process.env.VERCEL ? {} : { output: 'standalone' }),
  poweredByHeader: false
}
export default nextConfig
