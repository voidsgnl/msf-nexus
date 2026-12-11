import { WorkbenchShell } from '@/components/WorkbenchShell';
import { SettingsRpcView } from '@/components/SettingsRpcView';

export default function SettingsPage() {
  return (
    <WorkbenchShell>
      <SettingsRpcView />
    </WorkbenchShell>
  );
}
