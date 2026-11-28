import { Bell, ShieldCheck, User, Server } from 'lucide-react';
import { Badge } from '@/components/ui/badge';

export function Header() {
  return (
    <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between flex-shrink-0 shadow-sm">
      {/* Left: System Status summary */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <Server className="w-4 h-4 text-slate-500" />
          <span className="text-xs font-medium text-slate-700 font-mono">Gateway:</span>
          <span className="text-xs font-mono text-slate-500">http://localhost:8000/api/v1</span>
        </div>
        <div className="h-4 w-px bg-slate-200" />
        <Badge variant="cyan" className="text-[11px] gap-1.5 py-0.5">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-600 animate-pulse" />
          Zero-Trust Boundary Active
        </Badge>
      </div>

      {/* Right: SOC Operator Profile & Notifications */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-md border border-slate-200 bg-slate-50 text-xs">
          <ShieldCheck className="w-4 h-4 text-cyan-600" />
          <span className="font-medium text-slate-700">SOC Analyst</span>
          <span className="text-slate-400">|</span>
          <span className="text-slate-500 font-mono">admin@aegis.local</span>
        </div>

        <button
          type="button"
          aria-label="Security alerts"
          className="w-9 h-9 rounded-md border border-slate-200 flex items-center justify-center text-slate-600 hover:bg-slate-50 relative transition-colors"
        >
          <Bell className="w-4 h-4" />
          <span className="absolute top-2 right-2 w-2 h-2 rounded-full bg-cyan-600" />
        </button>

        <div className="w-9 h-9 rounded-md bg-slate-900 text-white flex items-center justify-center text-xs font-semibold shadow-sm">
          <User className="w-4 h-4" />
        </div>
      </div>
    </header>
  );
}
