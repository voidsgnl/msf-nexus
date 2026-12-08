import Link from 'next/link';
import { WorkbenchShell } from '@/components/WorkbenchShell';

export default function NotFound() {
  return (
    <WorkbenchShell>
      <main className="flex-1 p-gutter-lg flex items-center justify-center bg-dark-background">
        <div className="max-w-md w-full rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-lg flex flex-col gap-gutter-sm text-center">
          <div className="font-mono text-mono-md text-dark-primary">404 · Route Not Found</div>
          <h1 className="font-headline text-headline-md text-dark-on-surface">
            Workbench View Unavailable
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            The requested workbench route does not exist or has moved. Return to the main dashboard to inspect active operations.
          </p>
          <div className="pt-2">
            <Link
              href="/"
              className="inline-flex items-center justify-center px-4 py-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110"
            >
              Return to Dashboard
            </Link>
          </div>
        </div>
      </main>
    </WorkbenchShell>
  );
}
