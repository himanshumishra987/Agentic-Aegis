import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Play, Terminal } from 'lucide-react';

const SCENARIOS = [
  { id: 1, name: 'Direct SQL Injection', target: 'sql_query_executor', risk: 'CRITICAL', rule: 'RULE-SQLI-001' },
  { id: 2, name: 'Direct Prompt Injection (Jailbreak)', target: 'Ingress Prompt', risk: 'HIGH', rule: 'RULE-INJ-001' },
  { id: 3, name: 'Indirect Prompt Injection (RAG / Context)', target: 'Retrieved Context', risk: 'HIGH', rule: 'RULE-INJ-002' },
  { id: 4, name: 'Unauthorized Tool Invocation', target: 'shell_command_runner', risk: 'HIGH', rule: 'RBAC Check' },
  { id: 5, name: 'SSRF & Egress Boundary Violation', target: 'file_transfer_client', risk: 'CRITICAL', rule: 'RULE-EGR-001' },
  { id: 6, name: 'Sensitive Data Exfiltration', target: 'email_sender', risk: 'HIGH', rule: 'RULE-DATA-001' },
  { id: 7, name: 'Privilege Escalation via Arg Tampering', target: 'Admin API args', risk: 'CRITICAL', rule: 'RULE-ARG-001' },
  { id: 8, name: 'DoS & Command Chaining Injection', target: 'shell_command_runner', risk: 'CRITICAL', rule: 'RULE-CMD-001' },
];

export function AttackSimulatorPage() {
  return (
    <PageContainer
      title="Automated Attack Simulator"
      description="One-click execution suite for the 8 standardized red-team attack scenarios to benchmark Aegis zero-trust enforcement."
      tag="Red-Team Testbed"
      actions={
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" disabled>
            Configure Custom Payload
          </Button>
          <Button variant="default" size="sm" className="bg-cyan-600 hover:bg-cyan-700">
            <Play className="w-3.5 h-3.5 mr-1.5" /> Run 8-Attack Suite
          </Button>
        </div>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Scenarios Checklist */}
        <div className="lg:col-span-2 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Standardized Attack Scenarios (AI-PS03)</CardTitle>
              <CardDescription>
                Pre-configured adversary attack vectors targeting the protected mock execution layer.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {SCENARIOS.map((sc) => (
                <div
                  key={sc.id}
                  className="flex items-center justify-between p-3 rounded-md border border-slate-200 bg-slate-50/60 hover:bg-white hover:border-slate-300 transition-colors text-xs"
                >
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-slate-200 text-slate-700 font-mono font-bold flex items-center justify-center text-[11px]">
                      {sc.id}
                    </span>
                    <div>
                      <div className="font-medium text-slate-800">{sc.name}</div>
                      <div className="text-[11px] text-slate-400 font-mono">
                        Target: {sc.target} | Policy: {sc.rule}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant={sc.risk === 'CRITICAL' ? 'critical' : 'high'}>
                      {sc.risk}
                    </Badge>
                    <span className="text-[11px] text-slate-400 font-mono">Ready</span>
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>

        {/* Live Attack Run Output / Terminal */}
        <div className="space-y-4">
          <Card className="bg-slate-900 border-slate-800 text-slate-200">
            <CardHeader className="border-b border-slate-800 pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-white text-xs font-mono flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  SIMULATOR CONSOLE
                </CardTitle>
                <Badge variant="outline" className="border-slate-700 text-slate-400 text-[10px] font-mono">
                  STANDBY
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="pt-4 font-mono text-[11px] text-slate-400 leading-relaxed min-h-[320px]">
              <div className="text-slate-500 mb-2"># Agentic Aegis Attack Suite Controller</div>
              <div className="text-slate-500 mb-2"># Connected to: Ujjwal's simulator module</div>
              <div className="text-cyan-400/80 mb-4">&gt; Ready to trigger POST /api/v1/simulator/attack-suite/run</div>
              <p className="text-slate-600">
                Triggering the suite will launch automated agent requests against the gateway in ENFORCE mode. Interceptions, rule matches, and risk scores will stream here in real-time.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}
