import { ShieldCheck } from 'lucide-react';
import type { ReactNode } from 'react';

// Frame of the sign-in and first-run screens.
export default function AuthCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-4">
      <div className="w-full max-w-sm space-y-5 rounded-xl border bg-card p-6 shadow-sm">
        <div className="space-y-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="size-7 text-primary" aria-hidden="true" />
            <span className="text-[22px] font-bold tracking-tight">HiPe</span>
          </div>
          <h1 className="text-base font-semibold">{title}</h1>
        </div>
        {children}
      </div>
    </div>
  );
}
