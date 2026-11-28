import { Routes, Route } from 'react-router-dom';
import { AppLayout } from '@/components/layout/AppLayout';
import { SecurityOverviewPage } from '@/pages/SecurityOverviewPage';
import { AttackSimulatorPage } from '@/pages/AttackSimulatorPage';
import { LiveMonitorPage } from '@/pages/LiveMonitorPage';
import { ApprovalCenterPage } from '@/pages/ApprovalCenterPage';
import { AgentManagementPage } from '@/pages/AgentManagementPage';
import { AuditReportsPage } from '@/pages/AuditReportsPage';
import { SecurityConfigPage } from '@/pages/SecurityConfigPage';
import { ComparisonPage } from '@/pages/ComparisonPage';
import { NotFoundPage } from '@/pages/NotFoundPage';

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<AppLayout />}>
        <Route index element={<SecurityOverviewPage />} />
        <Route path="simulator" element={<AttackSimulatorPage />} />
        <Route path="monitor" element={<LiveMonitorPage />} />
        <Route path="approvals" element={<ApprovalCenterPage />} />
        <Route path="agents" element={<AgentManagementPage />} />
        <Route path="audit" element={<AuditReportsPage />} />
        <Route path="rules" element={<SecurityConfigPage />} />
        <Route path="comparison" element={<ComparisonPage />} />
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
