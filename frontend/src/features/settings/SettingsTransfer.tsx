import { useQueryClient } from '@tanstack/react-query';
import { Download, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { apiErrorMessage } from '../../api/errors.ts';
import { downloadSettingsExport, importSettings } from '../../api/journal.api.ts';

// Export the settings saved here to a JSON file, or import such a file (e.g. from another instance).
export default function SettingsTransfer() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function exportFile() {
    setMessage(null);
    try {
      const blob = await downloadSettingsExport();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `hipe-settings-${new Date().toISOString().slice(0, 10)}.json`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  async function importFile(file: File) {
    setMessage(null);
    let content: unknown;
    try {
      content = JSON.parse(await file.text());
    } catch {
      content = null;
    }
    if ((content as { format?: unknown } | null)?.format !== 'hipe-settings') {
      setMessage({ ok: false, text: t('settingsTransfer.invalidFile') });
      return;
    }
    try {
      const result = await importSettings(content);
      await queryClient.invalidateQueries({ queryKey: ['settings'] });
      const parts = [t('settingsTransfer.imported', { applied: result.applied.length })];
      if (result.skipped.length > 0) {
        parts.push(
          t('settingsTransfer.importedSkipped', { count: result.skipped.length, keys: result.skipped.join(', ') })
        );
      }
      setMessage({ ok: true, text: parts.join(' ') });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  return (
    <div className="flex flex-col items-start gap-1.5">
      <div className="flex gap-2">
        <Button variant="outline" onClick={() => input.current?.click()}>
          <Upload />
          {t('settingsTransfer.import')}
        </Button>
        <Button variant="outline" onClick={exportFile}>
          <Download />
          {t('settingsTransfer.export')}
        </Button>
      </div>
      <input
        ref={input}
        type="file"
        accept="application/json,.json"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = '';
          if (file) void importFile(file);
        }}
      />
      <p role="status" className={`min-h-5 text-[13px] ${message?.ok ? 'text-allow' : 'text-destructive'}`}>
        {message?.text}
      </p>
    </div>
  );
}
