import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Shield,
  Activity,
  Zap,
  CheckSquare,
  Bot,
  FileText,
  Sliders,
  GitCompare,
  AlertOctagon,
  Lock,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';

interface NavItem {
  name: string;
  path: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
}

const NAV_ITEMS: NavItem[] = [
  { name: 'Security Overview', path: '/', icon: Shield },
  { name: 'Attack Simulator', path: '/simulator', icon: Zap, badge: '8 Scenarios' },
  { name: 'Live Security Monitor', path: '/monitor', icon: Activity },
  { name: 'Approval Center', path: '/approvals', icon: CheckSquare, badge: 'HITL' },
  { name: 'Agent & Tool Registry', path: '/agents', icon: Bot },
  { name: 'Audit & Reports', path: '/audit', icon: FileText },
  { name: 'Security Configuration', path: '/rules', icon: Sliders },
  { name: 'Protected vs Unprotected', path: '/comparison', icon: GitCompare, badge: 'Dual View' },
];

export function Sidebar() {
  return (
    <aside className="w-64 flex-shrink-0 bg-slate-900 text-slate-200 border-r border-slate-800 flex flex-col h-screen sticky top-0">
      {/* Brand Header */}
      <div className="h-16 flex items-center px-6 border-b border-slate-800 bg-slate-950/60">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-cyan-600/20 border border-cyan-500/40 flex items-center justify-center shadow-inner">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-white text-sm tracking-tight font-sans">AGENTIC AEGIS</span>
              <span className="text-[10px] font-mono px-1 py-0.2 bg-cyan-950 text-cyan-400 border border-cyan-800/80 rounded">v1.0</span>
            </div>
            <p className="text-[11px] text-slate-400 font-normal">Zero-Trust AI Firewall</p>
          </div>
        </div>
      </div>

      {/* Mode Status Pill */}
      <div className="px-4 py-3 border-b border-slate-800/60 bg-slate-900/50">
        <div className="flex items-center justify-between text-xs px-2.5 py-1.5 rounded bg-slate-950/80 border border-slate-800">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="text-slate-300 font-mono text-[11px]">GATEWAY: ENFORCE</span>
          </div>
          <Lock className="w-3.5 h-3.5 text-cyan-400" />
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 font-mono">
          Security Console
        </div>
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `flex items-center justify-between px-3 py-2 text-xs font-medium rounded-md transition-all ${
                  isActive
                    ? 'bg-cyan-600/15 text-cyan-400 border border-cyan-500/30 shadow-sm'
                    : 'text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent'
                }`
              }
            >
              <div className="flex items-center gap-2.5">
                <Icon className="w-4 h-4 flex-shrink-0" />
                <span>{item.name}</span>
              </div>
              {item.badge && (
                <span className="text-[10px] px-1.5 py-0.5 rounded font-mono bg-slate-800 text-cyan-300 border border-slate-700">
                  {item.badge}
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Emergency Containment Footer */}
      <div className="p-4 border-t border-slate-800 bg-slate-950/40">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertOctagon className="w-4 h-4 text-slate-400" />
            <span className="text-xs text-slate-300 font-medium">Kill Switch</span>
          </div>
          <Badge variant="outline" className="border-emerald-600/40 bg-emerald-950/40 text-emerald-400 text-[10px]">
            DISENGAGED
          </Badge>
        </div>
        <p className="text-[10px] text-slate-400 mt-1">Autonomous failsafe ready</p>
      </div>
    </aside>
  );
}
