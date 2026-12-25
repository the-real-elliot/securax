import type { Metadata } from 'next';
import { Inter, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const inter = Inter({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-inter',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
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
      <body className="min-h-screen bg-[#050507] text-[#f4f5f7] antialiased selection:bg-[#dc2626]/30 selection:text-white">
        {children}
      </body>
    </html>
  );
}
