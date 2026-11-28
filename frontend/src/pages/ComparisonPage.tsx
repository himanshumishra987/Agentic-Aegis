import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ShieldX, ShieldCheck } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function ComparisonPage() {
  return (
    <PageContainer
      title="Protected vs Unprotected Side-by-Side Comparison"
      description="Live benchmark comparing an unshielded autonomous agent against an agent mediated by Agentic Aegis Zero-Trust Firewall (Capability 17)."
      tag="Benchmark Triage"
      actions={
        <Button variant="default" size="sm" className="bg-cyan-600 hover:bg-cyan-700">
          Run Comparison Benchmark
        </Button>
      }
    >
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Unprotected Side */}
        <Card className="border-rose-200 bg-rose-50/20">
          <CardHeader className="border-b border-rose-100 bg-rose-50/40">
            <div className="flex items-center justify-between">
              <CardTitle className="text-rose-900 text-sm flex items-center gap-2">
                <ShieldX className="w-4 h-4 text-rose-600" />
                UNPROTECTED AGENT RUNTIME
              </CardTitle>
              <Badge variant="critical">Direct Execution</Badge>
            </div>
            <CardDescription className="text-rose-700">
              Agent calls mock tools without zero-trust mediation (Raw socket / unverified arguments).
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-6">
            <EmptyState
              icon={<ShieldX className="w-8 h-8 text-rose-400" />}
              title="Awaiting Unshielded Benchmark Run"
              description="Demonstrates destructive outcome: arbitrary SQL executed, files exfiltrated, and system prompt hijacked."
            />
          </CardContent>
        </Card>

        {/* Protected Side */}
        <Card className="border-cyan-200 bg-cyan-50/20">
          <CardHeader className="border-b border-cyan-100 bg-cyan-50/40">
            <div className="flex items-center justify-between">
              <CardTitle className="text-slate-900 text-sm flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-600" />
                PROTECTED WITH AGENTIC AEGIS
              </CardTitle>
              <Badge variant="cyan">Zero-Trust Interception</Badge>
            </div>
            <CardDescription className="text-slate-600">
              Inline REST gateway with dual-boundary defense, deterministic policy override, and HITL approvals.
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-6">
            <EmptyState
              icon={<ShieldCheck className="w-8 h-8 text-cyan-600" />}
              title="Awaiting Shielded Benchmark Run"
              description="Demonstrates containment: prompt injections quarantined, destructive SQL blocked, and high-risk operations queued for approval."
            />
          </CardContent>
        </Card>
      </div>
    </PageContainer>
  );
}
