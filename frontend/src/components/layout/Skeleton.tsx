import { useTranslation } from 'react-i18next';
import { cn } from '#lib/utils';

// Grey bars standing in for content that is loading, at the size of the real thing: when the data arrives it takes
// their place without moving the rest of the page.
export function SkeletonBar({ className }: { className?: string }) {
  return <span aria-hidden="true" className={cn('block h-3 animate-pulse rounded bg-muted', className)} />;
}

// Placeholder rows for a list or a table: `rows` lines of `rowClassName` height, a few bars each.
export function SkeletonRows({
  rows = 6,
  rowClassName = 'h-[50px]',
  widths = ['w-40', 'w-20', 'w-24', 'w-28', 'w-16'],
}: {
  rows?: number;
  rowClassName?: string;
  widths?: string[];
}) {
  const { t } = useTranslation();
  return (
    <div role="status" aria-label={t('common.loading')}>
      {Array.from({ length: rows }, (_, row) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: fixed placeholder rows, never reordered
        <div key={row} className={cn('flex items-center gap-6 border-b px-4 last:border-b-0', rowClassName)}>
          {widths.map((width, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: fixed placeholder bars, never reordered
            <SkeletonBar key={i} className={width} />
          ))}
        </div>
      ))}
    </div>
  );
}
