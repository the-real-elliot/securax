import type { Metadata } from 'next';
import { Archivo, IBM_Plex_Mono } from 'next/font/google';
import './globals.css';

const inter = Archivo({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-inter',
  display: 'swap',
});

const jetbrainsMono = IBM_Plex_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-jetbrains-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'SECURAX — Autonomous AI Security Analyst',
  description:
    'Autonomous AI Security Infrastructure API: inline HTTP reverse proxy, multi-domain detection engine, 24/7 SSRF-guarded vulnerability scanner, virtual patching, and verified remediation.',
  icons: {
    icon: '/brand/securax-icon.png',
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`dark ${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen bg-[#07090c] text-[#edf0f4] antialiased selection:bg-[#b94a55]/30 selection:text-white">
        {children}
      </body>
    </html>
  );
}
