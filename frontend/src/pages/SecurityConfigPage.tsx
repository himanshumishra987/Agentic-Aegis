import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Sliders, Plus, Play, Code } from 'lucide-react';
import { EmptyState } from '@/components/ui/state-feedback';

export function SecurityConfigPage() {
  return (
    <PageContainer
      title="Security Configuration & Rules"
      description="Live rule editor, deterministic policy engine definitions, regex testing workbench, and kill switch configuration."
      tag="Policy Engine"
      actions={
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm">
            <Play className="w-3.5 h-3.5 mr-1.5" /> Test Pattern
          </Button>
          <Button variant="default" size="sm" className="bg-cyan-600 hover:bg-cyan-700">
            <Plus className="w-3.5 h-3.5 mr-1.5" /> New Security Rule
          </Button>
        </div>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-cyan-600" />
                Active Security Rules
              </CardTitle>
              <CardDescription>
                Deterministic rules loaded by the Security Engine. Mandatory violations override risk scores.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EmptyState
                icon={<Sliders className="w-8 h-8 text-slate-400" />}
                title="Awaiting Rules Catalog"
                description="Fetches live rules from GET /api/v1/rules (SQLi, Prompt Injection, Egress Allowlist, Command Injection)."
              />
            </CardContent>
          </Card>
        </div>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Code className="w-4 h-4 text-cyan-600" />
                Pattern Sandbox
              </CardTitle>
              <CardDescription>
                Test proposed regex patterns against sample inputs via `POST /api/v1/rules/test`.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <p className="text-xs text-slate-500 leading-relaxed">
                The live regex testing workbench allows SOC analysts to validate zero-trust detection patterns without modifying persisted policy tables.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}
