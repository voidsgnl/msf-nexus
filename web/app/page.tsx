import { WorkbenchShell } from '@/components/WorkbenchShell';
import { DashboardView } from '@/components/DashboardView';

export default function HomePage() {
  return (
    <WorkbenchShell>
      <DashboardView />
    </WorkbenchShell>
  );
}
