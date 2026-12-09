'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { Eye, EyeOff, Moon, ShieldCheck, Sun } from 'lucide-react';
import { motion } from 'motion/react';
import { useNexus } from '@/lib/nexus-store';

export function LoginView() {
  const router = useRouter();
  const { themeMode, setThemeMode } = useNexus();

  const [operatorId, setOperatorId] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [keepSession, setKeepSession] = useState(true);
  const [feedback, setFeedback] = useState<{ message: string; tone: 'error' | 'success' } | null>(
    null
  );
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!operatorId.trim() || !password) {
      setFeedback({
        message: 'Enter your Metasploit RPC username and password.',
        tone: 'error',
      });
      return;
    }

    setSubmitting(true);
    setFeedback(null);
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: operatorId.trim(), password, keepSession }),
      });
      const result = (await response.json()) as { error?: string };
      if (!response.ok) {
        setFeedback({
          message: result.error ?? 'Metasploit RPC authentication failed.',
          tone: 'error',
        });
        return;
      }
      setFeedback({ message: 'Authenticated. Loading available workspaces...', tone: 'success' });
      router.push('/workspaces');
    } catch {
      setFeedback({
        message: 'Unable to reach the login service. Check the application server and try again.',
        tone: 'error',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col justify-between bg-dark-background text-dark-on-surface px-gutter-md py-gutter-lg">
      {/* Minimal Top Status Bar */}
      <header className="w-full max-w-5xl mx-auto flex items-center justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-sm">
          <div className="w-7 h-7 rounded bg-dark-primary-container text-dark-on-primary-container flex items-center justify-center shrink-0">
            <ShieldCheck className="w-4 h-4 stroke-[2.2]" aria-hidden="true" />
          </div>
          <div className="flex flex-col leading-none">
            <span className="font-headline text-title-md text-dark-on-surface tracking-wide uppercase">
              METASPLOIT NEXUS
            </span>
            <span className="font-mono text-mono-sm text-dark-on-surface-variant">
              MSF-UI v3.0
            </span>
          </div>
        </div>

        <div className="flex items-center gap-gutter-sm">
          <div className="inline-flex items-center gap-gutter-xs px-gutter-sm py-1 rounded-sm bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant font-label text-label-sm">
            <span>Metasploit RPC</span>
          </div>

          <button
            type="button"
            aria-label={
              themeMode === 'dark'
                ? 'Current mode: Dark. Switch to Light mode'
                : 'Current mode: Light. Switch to Dark mode'
            }
            title={
              themeMode === 'dark'
                ? 'Dark mode — click to switch to Light mode'
                : 'Light mode — click to switch to Dark mode'
            }
            onClick={() => setThemeMode(themeMode === 'dark' ? 'light' : 'dark')}
            className="w-7 h-7 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-primary hover:border-dark-primary hover:bg-dark-surface-container-high flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            {themeMode === 'dark' ? (
              <Moon className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Sun className="w-4 h-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </header>

      {/* Centered Auth Card */}
      <main className="w-full max-w-md mx-auto my-gutter-lg">
        <motion.section
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.18, ease: 'easeOut' }}
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-lg flex flex-col gap-gutter-md"
        >
          <div className="flex flex-col gap-1">
            <h1 className="font-headline text-headline-lg text-dark-on-surface">
              Operator Sign In
            </h1>
            <p className="font-body text-body-sm text-dark-on-surface-variant text-pretty">
              Authenticate with the configured Metasploit RPC service to access the workbench and its available workspace data.
            </p>
          </div>

          {feedback && (
            <div
              role="status"
              className={`rounded border px-gutter-sm py-gutter-xs font-body text-body-sm ${
                feedback.tone === 'error'
                  ? 'bg-dark-error-container border-dark-error/40 text-dark-on-error-container'
                  : 'bg-success-container border-success/40 text-on-success-container'
              }`}
            >
              {feedback.message}
            </div>
          )}

          <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-sm" noValidate>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-md text-dark-on-surface">
                Operator ID or Email
              </span>
              <input
                type="text"
                autoComplete="username"
                value={operatorId}
                onChange={(e) => {
                  setOperatorId(e.target.value);
                  if (feedback) setFeedback(null);
                }}
                placeholder="Metasploit RPC username"
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-2 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="font-label text-label-md text-dark-on-surface">Password</span>
              <div className="relative flex items-center">
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (feedback) setFeedback(null);
                  }}
                  placeholder="Enter Metasploit RPC password"
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant pl-gutter-sm pr-10 py-2 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2 p-1 rounded text-dark-on-surface-variant hover:text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none cursor-pointer"
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" aria-hidden="true" />
                  ) : (
                    <Eye className="w-4 h-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </label>

            <div className="flex items-center justify-between gap-gutter-sm pt-1">
              <label className="flex items-center gap-2 font-body text-body-sm text-dark-on-surface cursor-pointer">
                <input
                  type="checkbox"
                  checked={keepSession}
                  onChange={(e) => setKeepSession(e.target.checked)}
                  className="h-4 w-4 rounded bg-dark-surface-container border-dark-outline-variant accent-dark-primary-container focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
                <span>Keep RPC session active (8h)</span>
              </label>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-2 w-full py-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-md font-medium hover:brightness-110 disabled:opacity-70 focus-visible:ring-2 focus-visible:ring-dark-primary outline-none cursor-pointer transition-all"
            >
              {submitting ? 'Verifying...' : 'Sign In'}
            </button>
          </form>
        </motion.section>
      </main>

      {/* Minimal Footer */}
      <footer className="w-full max-w-5xl mx-auto flex flex-wrap items-center justify-between gap-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant">
        <span>Authorized security assessment workbench · Audit logging enabled</span>
        <span>Metasploit RPC · HTTPS endpoint configured server-side</span>
      </footer>
    </div>
  );
}
