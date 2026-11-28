import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { FileText, Download, Calendar } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function AuditReportsPage() {
  return (
    <PageContainer
      title="Audit & Compliance Reports"
      description="Immutable telemetry logs, security violation records, and verifiable audit trails."
      tag="Compliance & Forensics"
      actions={
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm">
            <Calendar className="w-3.5 h-3.5 mr-1.5" /> Date Range
          </Button>
          <Button variant="outline" size="sm">
            <Download className="w-3.5 h-3.5 mr-1.5" /> Export JSON / CSV
          </Button>
        </div>
      }
    >
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-cyan-600" />
            Audit Event Telemetry Log
          </CardTitle>
          <CardDescription>
            Read-only records retrieved from `GET /api/v1/audit/events` with detailed threat indicator breakdown.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <EmptyState
            icon={<FileText className="w-8 h-8 text-slate-400" />}
            title="Awaiting Audit History"
            description="Audit events logged during agent sessions, prompt injection attempts, and human approval events will populate here."
          />
        </CardContent>
      </Card>
    </PageContainer>
  );
}
