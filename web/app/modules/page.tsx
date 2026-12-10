import { WorkbenchShell } from '@/components/WorkbenchShell';
import { ModuleBrowserView } from '@/components/ModuleBrowserView';

export default async function ModulesPage({
  searchParams,
}: {
  searchParams: Promise<{ search?: string }>;
}) {
  const params = await searchParams;
  return (
    <WorkbenchShell>
      <ModuleBrowserView initialSearch={params.search ?? ''} />
    </WorkbenchShell>
  );
}
