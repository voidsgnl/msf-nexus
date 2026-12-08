import { WorkbenchShell } from '@/components/WorkbenchShell';
import { ModuleBrowserView } from '@/components/ModuleBrowserView';

export default function ModulesPage() {
  return (
    <WorkbenchShell>
      <ModuleBrowserView />
    </WorkbenchShell>
  );
}
