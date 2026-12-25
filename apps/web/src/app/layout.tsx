import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'SECURAX™ // Autonomous AI Security Analyst',
  description:
    '24/7 Autonomous AI Security Infrastructure API: inline reverse proxy, multi-domain vulnerability scanner, virtual patching, log verification, and automated spreadsheet & owner escalation.',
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
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#060709] text-[#eceff4] antialiased">
        {children}
      </body>
    </html>
  );
}
