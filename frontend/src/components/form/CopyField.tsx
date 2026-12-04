import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';

// A read-only value with a copy button (secrets, URLs).
export default function CopyField({ id, value, label }: { id: string; value: string; label: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      (document.getElementById(id) as HTMLInputElement | null)?.select(); // clipboard refused: select for Ctrl+C
    }
  }

  return (
    <div className="flex gap-2">
      <Input
        id={id}
        readOnly
        aria-label={label}
        value={value}
        className="font-mono text-[13px]"
        onFocus={(e) => e.target.select()}
      />
      <Button type="button" variant="outline" onClick={copy}>
        {copied ? <Check /> : <Copy />}
        {copied ? t('common.copied') : t('common.copy')}
      </Button>
    </div>
  );
}
