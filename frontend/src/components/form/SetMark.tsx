import { CircleCheck } from 'lucide-react';

// A value stored on the server but never sent back (a secret): a check next to its label. The text stays for screen
// readers and the tooltip.
export default function SetMark({ label }: { label: string }) {
  return (
    <span className="inline-flex align-[-3px] text-allow" title={label}>
      <CircleCheck className="size-4" aria-hidden="true" />
      <span className="sr-only">{label}</span>
    </span>
  );
}
