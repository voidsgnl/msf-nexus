import { WorkbenchShell } from '@/components/WorkbenchShell';
import { SessionManagerView } from '@/components/SessionManagerView';

export default function SessionsPage() {
  return (
    <WorkbenchShell>
      <SessionManagerView />
    </WorkbenchShell>
  );
}
