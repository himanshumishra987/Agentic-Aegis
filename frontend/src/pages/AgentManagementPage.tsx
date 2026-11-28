import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Bot, Plus, Shield } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function AgentManagementPage() {
  return (
    <PageContainer
      title="Agent & Tool Management"
      description="Registered autonomous agents, anti-spoofing identity keys, and tool access control lists (RBAC)."
      tag="Agent Registry & RBAC"
      actions={
        <Button variant="default" size="sm" className="bg-cyan-600 hover:bg-cyan-700">
          <Plus className="w-3.5 h-3.5 mr-1.5" /> Register New Agent
        </Button>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-600" />
                Active Autonomous Agents
              </CardTitle>
              <CardDescription>
                Identities verified by the gateway via SHA-256 hashed API keys (`aegis_live_...`).
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EmptyState
                icon={<Bot className="w-8 h-8 text-slate-400" />}
                title="Awaiting Agent Records"
                description="Connects to GET /api/v1/agents to list registered bot identities, role assignments, and key issuance status."
              />
            </CardContent>
          </Card>
        </div>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-cyan-600" />
                Protected Mock Tools
              </CardTitle>
              <CardDescription>Target execution interfaces</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <div className="p-2.5 rounded border border-slate-200 bg-slate-50">
                <div className="font-mono font-semibold text-slate-800">sql_query_executor</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Isolated SQLite in-memory sandbox</div>
              </div>
              <div className="p-2.5 rounded border border-slate-200 bg-slate-50">
                <div className="font-mono font-semibold text-slate-800">shell_command_runner</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Strict binary whitelist execution</div>
              </div>
              <div className="p-2.5 rounded border border-slate-200 bg-slate-50">
                <div className="font-mono font-semibold text-slate-800">email_sender</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Internal sink with exfiltration check</div>
              </div>
              <div className="p-2.5 rounded border border-slate-200 bg-slate-50">
                <div className="font-mono font-semibold text-slate-800">file_transfer_client</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Egress domain allowlist validation</div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}
