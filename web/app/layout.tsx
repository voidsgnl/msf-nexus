import type { Metadata } from 'next';
import { Instrument_Sans, Red_Hat_Display, Red_Hat_Mono } from 'next/font/google';
import './globals.css';
import { NexusProvider } from '@/lib/nexus-store';

const instrumentSans = Instrument_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-instrument-sans',
});

const redHatDisplay = Red_Hat_Display({
  subsets: ['latin'],
  weight: ['600', '700'],
  variable: '--font-red-hat-display',
});

const redHatMono = Red_Hat_Mono({
  subsets: ['latin'],
  weight: ['400', '500'],
  variable: '--font-red-hat-mono',
});

export const metadata: Metadata = {
  title: 'Metasploit Nexus — Security Operations Workbench',
  description:
    'Unified penetration testing and security operations workbench for target topology mapping, module configuration, interactive sessions, credentials vault, recon scanning, and task orchestration.',
  openGraph: {
    title: 'Metasploit Nexus — Security Operations Workbench',
    description:
      'Unified penetration testing and security operations workbench for target topology mapping, module configuration, interactive sessions, credentials vault, recon scanning, and task orchestration.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Metasploit Nexus — Security Operations Workbench',
    description:
      'Unified penetration testing and security operations workbench for target topology mapping, module configuration, interactive sessions, credentials vault, recon scanning, and task orchestration.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`dark ${instrumentSans.variable} ${redHatDisplay.variable} ${redHatMono.variable}`}
    >
      <body
        suppressHydrationWarning
        className="bg-dark-background text-dark-on-surface font-body antialiased selection:bg-dark-primary-container selection:text-dark-on-primary-container"
      >
        <NexusProvider>{children}</NexusProvider>
      </body>
    </html>
  );
}
