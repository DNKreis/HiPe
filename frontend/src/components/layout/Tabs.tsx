import type { ReactNode } from 'react';
import { cn } from '#lib/utils';

// Underlined tabs (page sections). The caller keeps the selected tab (state or address).
export default function Tabs<T extends string>({
  tabs,
  value,
  onChange,
  label,
}: {
  tabs: { id: T; label: ReactNode }[];
  value: T;
  onChange: (id: T) => void;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="mb-5 flex flex-wrap gap-1 border-b">
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={value === tab.id}
          onClick={() => onChange(tab.id)}
          className={cn(
            '-mb-px flex items-center gap-2 rounded-t-md border-b-2 border-transparent px-4 py-3.5 text-sm font-medium text-muted-foreground hover:bg-muted/60 hover:text-foreground',
            value === tab.id && 'border-primary text-foreground'
          )}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}
