import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Activity, Radio, Filter, RefreshCw } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function LiveMonitorPage() {
  return (
    <PageContainer
      title="Live Security Monitor"
      description="Real-time telemetry stream of agent-to-tool invocations, dual-boundary interceptions, and risk triage scores."
      tag="Live SOC Stream"
      actions={
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm">
            <Filter className="w-3.5 h-3.5 mr-1.5" /> Filter Events
          </Button>
          <Button variant="outline" size="sm">
            <RefreshCw className="w-3.5 h-3.5 mr-1.5" /> Reconnect WebSocket / Stream
          </Button>
        </div>
      }
    >
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-cyan-600 animate-pulse" />
              Live Interception Feed
            </CardTitle>
            <CardDescription>
              Continuous event stream from the inline REST proxy (`/api/v1/tool-requests`).
            </CardDescription>
          </div>
          <Badge variant="cyan" className="font-mono text-[11px]">STREAM: READY</Badge>
        </CardHeader>
        <CardContent>
          <EmptyState
            icon={<Activity className="w-8 h-8 text-cyan-600" />}
            title="Awaiting Incoming Tool Requests"
            description="When simulated or production agents initiate tool requests, full telemetry (session ID, target tool, SHA-256 fingerprint, risk level, and indicators) will render in this real-time stream."
          />
        </CardContent>
      </Card>
    </PageContainer>
  );
}
