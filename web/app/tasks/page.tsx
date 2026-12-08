import { WorkbenchShell } from '@/components/WorkbenchShell';
import { TaskJobManagerView } from '@/components/TaskJobManagerView';

export default function TasksPage() {
  return (
    <WorkbenchShell>
      <TaskJobManagerView />
    </WorkbenchShell>
  );
}
