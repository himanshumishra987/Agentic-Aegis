import React from 'react';

interface PageContainerProps {
  title: string;
  description?: string;
  tag?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}

export function PageContainer({
  title,
  description,
  tag,
  actions,
  children,
}: PageContainerProps) {
  return (
    <div className="flex-1 flex flex-col overflow-y-auto">
      {/* Page Header */}
      <div className="bg-white border-b border-slate-200 px-8 py-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-bold text-slate-900 tracking-tight">{title}</h1>
              {tag && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200">
                  {tag}
                </span>
              )}
            </div>
            {description && (
              <p className="text-xs text-slate-500 mt-1 max-w-3xl leading-relaxed">
                {description}
              </p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2.5">{actions}</div>}
        </div>
      </div>

      {/* Main Page Body */}
      <main className="flex-1 p-8 space-y-6 max-w-7xl w-full mx-auto">
        {children}
      </main>
    </div>
  );
}
