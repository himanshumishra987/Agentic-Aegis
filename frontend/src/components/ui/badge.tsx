import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500',
  {
    variants: {
      variant: {
        default: 'border-transparent bg-slate-100 text-slate-800',
        cyan: 'border-cyan-200 bg-cyan-50 text-cyan-700 font-mono',
        low: 'border-emerald-200 bg-emerald-50 text-emerald-700',
        mid: 'border-amber-200 bg-amber-50 text-amber-700',
        high: 'border-orange-200 bg-orange-50 text-orange-700',
        critical: 'border-rose-200 bg-rose-50 text-rose-700 font-bold',
        allow: 'border-emerald-300 bg-emerald-100 text-emerald-800',
        confirm: 'border-amber-300 bg-amber-100 text-amber-800',
        block: 'border-rose-300 bg-rose-100 text-rose-800',
        outline: 'border-slate-300 text-slate-700',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}
