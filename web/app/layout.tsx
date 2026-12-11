import type { Metadata } from 'next';
import { Inter } from 'next/font/google';
import './globals.css';
import { NexusProvider } from '@/lib/nexus-store';

const inter = Inter({ subsets: ['latin'], variable: '--font-inter', display: 'swap' });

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
      className={`dark ${inter.variable}`}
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
