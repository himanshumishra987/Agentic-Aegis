import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { CheckSquare, ShieldCheck } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function ApprovalCenterPage() {
  return (
    <PageContainer
      title="Human-in-the-Loop Approval Center"
      description="Review and authorize requests flagged with CONFIRM (MID and HIGH risk bands). Bound cryptographically to SHA-256 fingerprints with 300s TTL."
      tag="HITL Triage"
      actions={
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-700">
            0 PENDING DECISIONS
          </Badge>
        </div>
      }
    >
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <CheckSquare className="w-4 h-4 text-cyan-600" />
            Pending Authorization Queue
          </CardTitle>
          <CardDescription>
            Tool invocations requiring human authorization before the gateway executes protected actions.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <EmptyState
            icon={<ShieldCheck className="w-8 h-8 text-emerald-600" />}
            title="Approval Queue is Empty"
            description="No requests are currently pending review. Requests classified in the MID (30-59) or HIGH (60-79) bands will appear here with payload diffs and one-click authorization buttons."
          />
        </CardContent>
      </Card>
    </PageContainer>
  );
}
