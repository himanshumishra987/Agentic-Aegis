import { Link } from 'react-router-dom';
import { ShieldAlert, ArrowLeft } from 'lucide-react';
import { Button } from '@/components/ui/button';

export function NotFoundPage() {
  return (
    <div className="min-h-screen bg-slate-50 flex flex-col items-center justify-center p-6 text-center">
      <div className="w-12 h-12 rounded-full bg-slate-200 flex items-center justify-center mb-4 text-slate-600">
        <ShieldAlert className="w-6 h-6" />
      </div>
      <h1 className="text-2xl font-bold text-slate-900">404 — Endpoint Not Found</h1>
      <p className="text-sm text-slate-500 mt-2 max-w-sm">
        The requested console route does not exist in the Agentic Aegis navigation map.
      </p>
      <Link to="/" className="mt-6">
        <Button variant="default" size="sm" className="bg-cyan-600 hover:bg-cyan-700">
          <ArrowLeft className="w-3.5 h-3.5 mr-1.5" /> Return to Security Overview
        </Button>
      </Link>
    </div>
  );
}
