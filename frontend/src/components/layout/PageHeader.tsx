import type { ReactNode } from 'react';

// Title of a page, with an optional line under it and actions on the right.
export default function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="flex flex-col gap-1">
        <h1 className="text-[26px] font-bold tracking-tight">{title}</h1>
        {/* The line is always there, empty while its content loads: the page below does not move when it arrives. */}
        <p className="min-h-5 text-sm text-muted-foreground">{subtitle}</p>
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}
