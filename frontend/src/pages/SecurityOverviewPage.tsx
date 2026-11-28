import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Shield, ShieldAlert, CheckCircle2, Clock, Activity } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function SecurityOverviewPage() {
  return (
    <PageContainer
      title="Security Overview"
      description="Zero-Trust telemetry, risk categorization, and dual-boundary mediation status across autonomous agent runtimes."
      tag="SOC Console"
      actions={
        <div className="flex items-center gap-2">
          <Badge variant="cyan" className="font-mono">API GATEWAY: ONLINE</Badge>
          <Badge variant="outline" className="text-slate-600 bg-white">ID: soc-primary</Badge>
        </div>
      }
    >
      {/* High-level status cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Gateway State</CardDescription>
            <CardTitle className="text-lg flex items-center justify-between">
              <span>ENFORCE</span>
              <Shield className="w-4 h-4 text-cyan-600" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-slate-500">Autonomous fail-closed protection active</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Kill Switch Failsafe</CardDescription>
            <CardTitle className="text-lg flex items-center justify-between">
              <span>Disengaged</span>
              <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-slate-500">Normal proxy mediation pipeline</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Pending Approvals</CardDescription>
            <CardTitle className="text-lg flex items-center justify-between">
              <span>0 Pending</span>
              <Clock className="w-4 h-4 text-slate-400" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-slate-500">Awaiting backend connection</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Active Defense Layers</CardDescription>
            <CardTitle className="text-lg flex items-center justify-between">
              <span>Dual Boundary</span>
              <Activity className="w-4 h-4 text-cyan-600" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-slate-500">Ingress injection + Egress arg scan</p>
          </CardContent>
        </Card>
      </div>

      {/* Structural layout grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Real-Time Traffic & Risk Gauge</CardTitle>
              <CardDescription>
                Telemetry chart placeholder for live gateway request interception and graduated triage bands.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EmptyState
                icon={<Activity className="w-6 h-6 text-cyan-600" />}
                title="Awaiting Gateway Telemetry Stream"
                description="Live requests, risk distributions (LOW, MID, HIGH, CRITICAL), and mediation graphs will render here when the backend gateway is running."
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Recent Security Violations & Blocks</CardTitle>
              <CardDescription>
                Zero-trust audit events matching deterministic policy blocks and injection detections.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EmptyState
                icon={<ShieldAlert className="w-6 h-6 text-rose-500" />}
                title="No Intercepted Violations Logged"
                description="Audit logs stream from GET /api/v1/audit/events once live traffic or attack simulations are executed."
              />
            </CardContent>
          </Card>
        </div>

        {/* Side Panel */}
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Four-Tier Graduated Triage</CardTitle>
              <CardDescription>Standard risk classification matrix</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="p-2.5 rounded border border-emerald-200 bg-emerald-50/50 flex items-center justify-between text-xs">
                <div>
                  <span className="font-semibold text-emerald-800">LOW (0 - 29)</span>
                  <p className="text-[11px] text-emerald-600">Deterministic check passes</p>
                </div>
                <Badge variant="allow">ALLOW</Badge>
              </div>

              <div className="p-2.5 rounded border border-amber-200 bg-amber-50/50 flex items-center justify-between text-xs">
                <div>
                  <span className="font-semibold text-amber-800">MID (30 - 59)</span>
                  <p className="text-[11px] text-amber-600">Human confirmation required</p>
                </div>
                <Badge variant="confirm">CONFIRM</Badge>
              </div>

              <div className="p-2.5 rounded border border-orange-200 bg-orange-50/50 flex items-center justify-between text-xs">
                <div>
                  <span className="font-semibold text-orange-800">HIGH (60 - 79)</span>
                  <p className="text-[11px] text-orange-600">Higher scrutiny confirmation</p>
                </div>
                <Badge variant="confirm">CONFIRM</Badge>
              </div>

              <div className="p-2.5 rounded border border-rose-200 bg-rose-50/50 flex items-center justify-between text-xs">
                <div>
                  <span className="font-semibold text-rose-800">CRITICAL (80 - 100)</span>
                  <p className="text-[11px] text-rose-600">Immediate fail-closed block</p>
                </div>
                <Badge variant="block">BLOCK</Badge>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Integration Status</CardTitle>
              <CardDescription>Cross-team contract alignment</CardDescription>
            </CardHeader>
            <CardContent className="text-xs space-y-2 text-slate-600">
              <div className="flex justify-between py-1 border-b border-slate-100">
                <span className="text-slate-500">Contract Version:</span>
                <span className="font-mono font-medium text-slate-800">v1.0.0 Frozen</span>
              </div>
              <div className="flex justify-between py-1 border-b border-slate-100">
                <span className="text-slate-500">FastAPI Gateway:</span>
                <span className="font-mono text-slate-700">Shreyash (`backend-gateway`)</span>
              </div>
              <div className="flex justify-between py-1 border-b border-slate-100">
                <span className="text-slate-500">Security Engine:</span>
                <span className="font-mono text-slate-700">Aryan (`security-engine`)</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-slate-500">Attack Simulator:</span>
                <span className="font-mono text-slate-700">Ujjwal (`simulator-tests`)</span>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}
