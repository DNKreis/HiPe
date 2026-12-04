import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { cn } from '#lib/utils';

const ALL = '__all__';

// A filter drop-down: "Label  Value". `allLabel` adds an entry that clears the filter.
export default function FilterSelect<T extends string>({
  label,
  value,
  options,
  allLabel,
  onChange,
  className,
}: {
  label: string;
  value: T | undefined;
  options: { value: T; label: string }[];
  allLabel?: string;
  onChange: (value: T | undefined) => void;
  className?: string;
}) {
  const current = value ?? ALL;
  const shown = options.find((o) => o.value === value)?.label ?? allLabel ?? '';
  return (
    // One box per filter: the hidden form field of the select stays inside it (no stray gap in a flex row).
    <div className="relative">
      <Select
        value={current}
        onValueChange={(next: string | null) => {
          if (next === null) return;
          onChange(next === ALL ? undefined : (next as T));
        }}
      >
        <SelectTrigger aria-label={label} className={cn('gap-2', className)}>
          <SelectValue>
            <span>{label}</span>
            {/* Every choice is laid out in the same cell, only the current one visible: the trigger keeps the width of the
              longest choice, so changing a filter does not move the controls next to it. */}
            <span className="grid text-left text-muted-foreground">
              {[...(allLabel ? [allLabel] : []), ...options.map((o) => o.label)].map((text) => (
                <span
                  key={text}
                  aria-hidden={text !== shown}
                  className={cn('[grid-area:1/1]', text !== shown && 'invisible')}
                >
                  {text}
                </span>
              ))}
            </span>
          </SelectValue>
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false} align="start">
          {allLabel && <SelectItem value={ALL}>{allLabel}</SelectItem>}
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
