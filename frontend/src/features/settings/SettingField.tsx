import { SETTINGS, type SettingKey, type SettingState } from '@hipe/shared/settings.ts';
import { Lock } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { Switch } from '#components/ui/switch';
import { cn } from '#lib/utils';
import { formatRelative } from '../../lib/format.ts';
import GeoipGroupsEditor from './GeoipGroupsEditor.tsx';
import HostListEditor from './HostListEditor.tsx';

const CRON_PRESETS = [
  { id: 'h1', value: '0 * * * *' },
  { id: 'h6', value: '0 */6 * * *' },
  { id: 'h12', value: '0 */12 * * *' },
  { id: 'd1', value: '0 3 * * *' },
] as const;

function display(value: unknown): string {
  if (Array.isArray(value)) return value.length ? value.join(', ') : '∅';
  if (value !== null && typeof value === 'object')
    return Object.keys(value).length ? Object.keys(value).join(', ') : '∅';
  if (value === '') return '∅';
  return String(value);
}

// One setting: its control (by kind), and around it the lock by the environment, the error, who changed it.
// `aside` goes under the control (e.g. the run button of a scheduled job).
export default function SettingField({
  state,
  value,
  error,
  onChange,
  aside,
}: {
  state: SettingState;
  value: unknown;
  error?: string;
  onChange: (value: unknown) => void;
  aside?: ReactNode;
}) {
  const { t } = useTranslation();
  const key = state.key as SettingKey;
  const { input } = SETTINGS[key];
  const id = `setting-${key.replace('.', '-')}`;
  const locked = state.source === 'env';
  const label = (suffix: 'label' | 'hint') => t(`settings.items.${key}.${suffix}` as 'settings.save');

  let control: ReactNode;
  if (input.kind === 'cron') {
    const expression = value as string;
    const enabled = expression !== '';
    control = (
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <label className="mr-2 flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="size-4 accent-primary"
              checked={enabled}
              disabled={locked}
              onChange={(e) => onChange(e.target.checked ? (state.default as string) || '0 3 * * *' : '')}
            />
            {t('settings.cron.enabled')}
          </label>
          {enabled &&
            CRON_PRESETS.map((preset) => (
              <Button
                key={preset.id}
                type="button"
                size="sm"
                variant={expression === preset.value ? 'default' : 'outline'}
                disabled={locked}
                onClick={() => onChange(preset.value)}
              >
                {t(`settings.cron.presets.${preset.id}`)}
              </Button>
            ))}
        </div>
        {enabled ? (
          <Input
            id={id}
            aria-label={`${label('label')} — ${t('settings.cron.custom')}`}
            className="w-56 font-mono"
            value={expression}
            disabled={locked}
            onChange={(e) => onChange(e.target.value)}
          />
        ) : (
          <p className="text-[13px] text-muted-foreground">{t('settings.cron.disabled')}</p>
        )}
      </div>
    );
  } else if (input.kind === 'number') {
    const number = value as number;
    const unlimited = input.zeroMeansUnlimited && number === 0;
    control = (
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2">
          <Input
            id={id}
            type="number"
            className="w-32"
            value={unlimited ? '' : String(number)}
            disabled={locked || unlimited}
            onChange={(e) => onChange(e.target.value === '' ? Number.NaN : Number(e.target.value))}
          />
          <span className="text-sm text-muted-foreground">{t(`settings.units.${input.unit}`)}</span>
        </div>
        {input.zeroMeansUnlimited && (
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="size-4 accent-primary"
              checked={unlimited}
              disabled={locked}
              onChange={(e) => onChange(e.target.checked ? 0 : (state.default as number))}
            />
            {t('settings.unlimited')}
          </label>
        )}
      </div>
    );
  } else if (input.kind === 'choice') {
    const options = input.options.includes(value as string) ? input.options : [...input.options, value as string];
    control = (
      <Select value={value as string} disabled={locked} onValueChange={(v: string | null) => v && onChange(v)}>
        <SelectTrigger id={id} className="w-56">
          <SelectValue>{t(`settings.levels.${value}` as 'settings.save', { defaultValue: String(value) })}</SelectValue>
        </SelectTrigger>
        <SelectContent>
          {options.map((option) => (
            <SelectItem key={option} value={option}>
              {t(`settings.levels.${option}` as 'settings.save', { defaultValue: option })}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    );
  } else if (input.kind === 'boolean') {
    control = (
      <div className="flex items-center gap-2 text-sm">
        <Switch id={id} checked={value as boolean} disabled={locked} onCheckedChange={(checked) => onChange(checked)} />
        <span aria-hidden="true">{t(value ? 'settings.on' : 'settings.off')}</span>
      </div>
    );
  } else if (input.kind === 'url') {
    control = (
      <Input
        id={id}
        type="url"
        className="font-mono text-[13px]"
        placeholder="https://"
        value={value as string}
        disabled={locked}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  } else if (input.kind === 'geoipGroups') {
    control = <GeoipGroupsEditor id={id} value={value as Record<string, string>} locked={locked} onChange={onChange} />;
  } else {
    control = <HostListEditor id={id} value={value as string[]} locked={locked} onChange={onChange} />;
  }

  return (
    // A list takes the whole width, under its label; other kinds sit next to theirs.
    <div
      className={cn(
        'flex flex-col gap-2 py-4',
        input.kind !== 'list' &&
          input.kind !== 'geoipGroups' &&
          'sm:grid sm:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] sm:gap-6'
      )}
    >
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="text-sm font-medium">
          {label('label')}
        </label>
        <p className="text-[13px] text-muted-foreground">{label('hint')}</p>
      </div>
      <div className="flex flex-col gap-1.5">
        {control}
        {aside}
        {locked && (
          <p className="flex items-center gap-1.5 text-[13px] text-muted-foreground">
            <Lock className="size-3.5" aria-hidden="true" />
            {t('settings.lockedByEnv', { env: state.env })}
          </p>
        )}
        {error && <p className="text-[13px] text-destructive">{error}</p>}
        {!locked && state.source === 'saved' && (
          <p className="flex flex-wrap items-center gap-x-2 text-[12.5px] text-muted-foreground">
            {state.updatedBy &&
              state.updatedAt &&
              t('settings.savedBy', { name: state.updatedBy, when: formatRelative(state.updatedAt) })}
            <button type="button" className="text-primary hover:underline" onClick={() => onChange(null)}>
              {t('settings.resetDefault', {
                value:
                  typeof state.default === 'boolean'
                    ? t(state.default ? 'settings.on' : 'settings.off')
                    : display(state.default),
              })}
            </button>
          </p>
        )}
      </div>
    </div>
  );
}
