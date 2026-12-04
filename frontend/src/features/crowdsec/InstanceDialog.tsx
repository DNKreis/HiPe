import { IP_CATEGORIES, type IpCategory } from '@hipe/shared/constants.ts';
import type {
  CrowdSecInstance,
  ScenarioCategoryMapping,
  UpdateCrowdSecInstanceInput,
} from '@hipe/shared/types/crowdsec.types.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import type { ReactNode } from 'react';
import { useMemo, useState } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { apiErrorMessage } from '../../api/errors.ts';
import { Field, invalidProps } from '../../components/form/Field.tsx';
import SetMark from '../../components/form/SetMark.tsx';
import { useCreateCrowdSecInstance, useUpdateCrowdSecInstance } from '../../hooks/useCrowdSecMutations.tsx';
import i18n from '../../i18n/index.ts';

const textareaClass =
  'w-full resize-y rounded-lg border bg-card px-3 py-2 font-mono text-[13px] outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/30 disabled:opacity-50';

// "scenario = category", one per line.
function parseMapping(text: string): ScenarioCategoryMapping[] | { invalid: string } {
  const out: ScenarioCategoryMapping[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const [scenario, category] = line.split('=').map((s) => s.trim());
    if (!scenario || !(IP_CATEGORIES as readonly string[]).includes(category)) return { invalid: line };
    out.push({ scenario, category: category as IpCategory });
  }
  return out;
}

const number = (min: number, max: number) => z.coerce.number<string | number>().int().min(min).max(max);

const schema = z
  .object({
    name: z.string().trim().min(1).max(64),
    lapiUrl: z.url({ protocol: /^https?$/ }),
    allowInsecureHttp: z.boolean(),
    tlsVerify: z.boolean(),
    caCertPem: z.string(),
    // Disabled inputs (no vault, or credentials being removed) are absent from the values.
    bouncerKey: z.string().default(''),
    clearBouncer: z.boolean(),
    machineId: z.string().default(''),
    machinePassword: z.string().default(''),
    clearMachine: z.boolean(),
    importDecisions: z.boolean(),
    syncWhitelist: z.boolean(),
    allowlistName: z
      .string()
      .trim()
      .regex(/^[A-Za-z0-9._-]{1,64}$/, 'crowdsec.instances.dialog.allowlistNameInvalid'),
    relayUrl: z.union([z.literal(''), z.url({ protocol: /^https?$/ })]),
    relayAllowInsecureHttp: z.boolean(),
    relayToken: z.string().default(''),
    clearRelay: z.boolean(),
    importOrigins: z.string(),
    pollIntervalSeconds: number(10, 3600),
    minDecisionSeconds: number(0, 31_536_000),
    maxEntriesPerCycle: number(1, 10_000),
    mapping: z.string(),
    active: z.boolean(),
  })
  .superRefine((v, ctx) => {
    if (v.relayToken && v.relayToken.length < 32) {
      ctx.addIssue({ code: 'custom', path: ['relayToken'], message: 'crowdsec.instances.dialog.relayTokenShort' });
    }
    if (Boolean(v.machineId) !== Boolean(v.machinePassword)) {
      ctx.addIssue({ code: 'custom', path: ['machinePassword'], message: 'crowdsec.instances.dialog.machinePair' });
    }
    const mapping = parseMapping(v.mapping);
    if ('invalid' in mapping) {
      ctx.addIssue({
        code: 'custom',
        path: ['mapping'],
        message: i18n.t('crowdsec.instances.dialog.mappingInvalid', {
          line: mapping.invalid,
          categories: IP_CATEGORIES.join(', '),
        }),
      });
    }
  });
type Values = z.input<typeof schema>;

function defaults(instance: CrowdSecInstance | null): Values {
  return {
    name: instance?.name ?? '',
    lapiUrl: instance?.lapiUrl ?? '',
    allowInsecureHttp: instance?.allowInsecureHttp ?? false,
    tlsVerify: instance?.tlsVerify ?? true,
    caCertPem: instance?.caCertPem ?? '',
    bouncerKey: '',
    clearBouncer: false,
    machineId: '',
    machinePassword: '',
    clearMachine: false,
    importDecisions: instance?.importDecisions ?? true,
    syncWhitelist: instance?.syncWhitelist ?? true,
    allowlistName: instance?.allowlistName ?? 'hipe-whitelist',
    relayUrl: instance?.relayUrl ?? '',
    relayAllowInsecureHttp: instance?.relayAllowInsecureHttp ?? false,
    relayToken: '',
    clearRelay: false,
    importOrigins: (instance?.importOrigins ?? ['crowdsec', 'cscli']).join(', '),
    pollIntervalSeconds: instance?.pollIntervalSeconds ?? 60,
    minDecisionSeconds: instance?.minDecisionSeconds ?? 0,
    maxEntriesPerCycle: instance?.maxEntriesPerCycle ?? 500,
    mapping: (instance?.categoryMapping ?? []).map((m) => `${m.scenario} = ${m.category}`).join('\n'),
    active: instance?.active ?? false,
  };
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <fieldset className="flex flex-col gap-4 rounded-lg border p-4">
      <legend className="px-1 text-sm font-semibold">{title}</legend>
      {children}
    </fieldset>
  );
}

function Check({
  label,
  hint,
  warning,
  ...props
}: { label: string; hint?: string; warning?: string | false } & React.ComponentProps<'input'>) {
  return (
    <label className="flex items-start gap-2.5 text-sm">
      <input type="checkbox" className="mt-0.5 size-4 accent-primary" {...props} />
      <span>
        {label}
        {hint && <span className="block text-[13px] text-muted-foreground">{hint}</span>}
        {warning && <span className="block text-[13px] text-watch">{warning}</span>}
      </span>
    </label>
  );
}

export default function InstanceDialog({
  open,
  instance,
  vaultAvailable,
  onClose,
  onCreated,
}: {
  open: boolean;
  instance: CrowdSecInstance | null;
  vaultAvailable: boolean;
  onClose: () => void;
  onCreated?: (instance: CrowdSecInstance) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateCrowdSecInstance();
  const update = useUpdateCrowdSecInstance();
  const [error, setError] = useState<string | null>(null);
  const initial = useMemo(() => defaults(instance), [instance]);
  const form = useForm<Values, unknown, z.output<typeof schema>>({ resolver: zodResolver(schema), values: initial });
  const { errors, isSubmitting } = form.formState;
  const [allowHttp, tlsVerify, clearBouncer, clearMachine, relayHttp, clearRelay] = form.watch([
    'allowInsecureHttp',
    'tlsVerify',
    'clearBouncer',
    'clearMachine',
    'relayAllowInsecureHttp',
    'clearRelay',
  ]);
  const d = (key: string) => t(`crowdsec.instances.dialog.${key}` as 'common.save');

  function close() {
    setError(null);
    form.reset(initial);
    onClose();
  }

  const submit = form.handleSubmit(async (v) => {
    setError(null);
    const mapping = parseMapping(v.mapping) as ScenarioCategoryMapping[];
    const common = {
      name: v.name,
      lapiUrl: v.lapiUrl.trim(),
      allowInsecureHttp: v.allowInsecureHttp,
      tlsVerify: v.tlsVerify,
      caCertPem: v.caCertPem.trim() || null,
      importDecisions: v.importDecisions,
      syncWhitelist: v.syncWhitelist,
      allowlistName: v.allowlistName,
      relayUrl: v.relayUrl.trim() || null,
      relayAllowInsecureHttp: v.relayAllowInsecureHttp,
      importOrigins: v.importOrigins
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      pollIntervalSeconds: v.pollIntervalSeconds,
      minDecisionSeconds: v.minDecisionSeconds,
      maxEntriesPerCycle: v.maxEntriesPerCycle,
      categoryMapping: mapping,
      active: v.active,
      // Write-only secrets: an empty field keeps the stored value.
      ...(v.machineId ? { machineId: v.machineId, machinePassword: v.machinePassword } : {}),
      ...(v.bouncerKey ? { bouncerKey: v.bouncerKey } : {}),
      ...(v.relayToken ? { relayToken: v.relayToken } : {}),
    };
    try {
      if (instance?._id) {
        const clearCredentials = [
          ...(v.clearMachine ? (['machine'] as const) : []),
          ...(v.clearBouncer ? (['bouncer'] as const) : []),
          ...(v.clearRelay ? (['relay'] as const) : []),
        ];
        const input: UpdateCrowdSecInstanceInput = {
          ...common,
          ...(clearCredentials.length ? { clearCredentials } : {}),
        };
        await update.mutateAsync({ id: instance._id, input });
      } else {
        onCreated?.(await create.mutateAsync(common));
      }
      close();
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  });

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent className="max-w-2xl" closeLabel={t('common.close')}>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>
              {instance ? t('crowdsec.instances.dialog.editTitle', { name: instance.name }) : d('createTitle')}
            </DialogTitle>
          </DialogHeader>
          <DialogBody>
            <Section title={d('connection')}>
              <Field id="cs-name" label={d('name')} error={errors.name}>
                <Input
                  id="cs-name"
                  placeholder="edge-lapi"
                  {...invalidProps('cs-name', errors.name)}
                  {...form.register('name')}
                />
              </Field>
              <Field id="cs-url" label={d('url')} error={errors.lapiUrl} hint={d('urlHint')}>
                <Input
                  id="cs-url"
                  type="url"
                  className="font-mono text-[13px]"
                  placeholder="https://crowdsec.example.lan:8080"
                  {...invalidProps('cs-url', errors.lapiUrl)}
                  {...form.register('lapiUrl')}
                />
              </Field>
              <Check
                label={d('allowHttp')}
                warning={allowHttp && d('allowHttpWarning')}
                {...form.register('allowInsecureHttp')}
              />
              <Check label={d('tlsVerify')} warning={!tlsVerify && d('tlsWarning')} {...form.register('tlsVerify')} />
              <Field id="cs-ca" label={d('ca')} optional>
                <textarea
                  id="cs-ca"
                  rows={3}
                  className={textareaClass}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  {...form.register('caCertPem')}
                />
              </Field>
            </Section>

            <Section title={d('credentials')}>
              {!vaultAvailable && <p className="text-[13px] text-destructive">{t('crowdsec.vaultMissing')}</p>}
              <Field
                id="cs-bouncer"
                label={
                  <>
                    {d('bouncerKey')} {instance?.hasBouncerKey && <SetMark label={d('defined')} />}
                  </>
                }
                hint={d('bouncerHint')}
              >
                <Input
                  id="cs-bouncer"
                  type="password"
                  autoComplete="new-password"
                  placeholder={instance?.hasBouncerKey ? d('keep') : 'cscli bouncers add hipe'}
                  disabled={!vaultAvailable || clearBouncer}
                  {...form.register('bouncerKey')}
                />
              </Field>
              {instance?.hasBouncerKey && <Check label={d('clearBouncer')} {...form.register('clearBouncer')} />}
              <Field
                id="cs-machine"
                label={
                  <>
                    {d('machine')} {instance?.hasMachineCredentials && <SetMark label={d('definedMasc')} />}
                  </>
                }
                error={errors.machinePassword}
                hint={d('machineHint')}
              >
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    id="cs-machine"
                    autoComplete="off"
                    aria-label={d('machineId')}
                    placeholder={instance?.hasMachineCredentials ? d('keep') : d('machineId')}
                    disabled={!vaultAvailable || clearMachine}
                    {...form.register('machineId')}
                  />
                  <Input
                    type="password"
                    autoComplete="new-password"
                    aria-label={d('machinePassword')}
                    placeholder={d('machinePassword')}
                    disabled={!vaultAvailable || clearMachine}
                    {...invalidProps('cs-machine', errors.machinePassword)}
                    {...form.register('machinePassword')}
                  />
                </div>
              </Field>
              {instance?.hasMachineCredentials && (
                <Check label={d('clearMachine')} {...form.register('clearMachine')} />
              )}
            </Section>

            <Section title={d('sync')}>
              <Check label={d('importDecisions')} hint={d('importHint')} {...form.register('importDecisions')} />
              <Check label={d('syncWhitelist')} hint={d('syncWhitelistHint')} {...form.register('syncWhitelist')} />
              <Field id="cs-origins" label={d('origins')} hint={d('originsHint')}>
                <Input id="cs-origins" {...form.register('importOrigins')} />
              </Field>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <Field id="cs-poll" label={d('poll')} error={errors.pollIntervalSeconds}>
                  <Input id="cs-poll" type="number" min={10} max={3600} {...form.register('pollIntervalSeconds')} />
                </Field>
                <Field id="cs-min" label={d('minDuration')} error={errors.minDecisionSeconds}>
                  <Input id="cs-min" type="number" min={0} {...form.register('minDecisionSeconds')} />
                </Field>
                <Field id="cs-max" label={d('maxPerCycle')} error={errors.maxEntriesPerCycle}>
                  <Input id="cs-max" type="number" min={1} max={10000} {...form.register('maxEntriesPerCycle')} />
                </Field>
              </div>
              <Field id="cs-mapping" label={d('mapping')} optional error={errors.mapping} hint={d('mappingHint')}>
                <textarea
                  id="cs-mapping"
                  rows={3}
                  className={textareaClass}
                  placeholder="crowdsecurity/ssh-bf = brute_force"
                  {...invalidProps('cs-mapping', errors.mapping)}
                  {...form.register('mapping')}
                />
              </Field>
            </Section>

            <Section title={d('relay')}>
              <p className="text-[13px] text-muted-foreground">{d('relayIntro')}</p>
              <Field id="cs-relay-url" label={d('relayUrl')} optional error={errors.relayUrl} hint={d('relayUrlHint')}>
                <Input
                  id="cs-relay-url"
                  type="url"
                  className="font-mono text-[13px]"
                  placeholder="https://crowdsec.example.lan:8090"
                  {...invalidProps('cs-relay-url', errors.relayUrl)}
                  {...form.register('relayUrl')}
                />
              </Field>
              <Check
                label={d('allowHttp')}
                warning={relayHttp && d('relayHttpWarning')}
                {...form.register('relayAllowInsecureHttp')}
              />
              <Field
                id="cs-relay-token"
                label={
                  <>
                    {d('relayToken')} {instance?.hasRelayToken && <SetMark label={d('defined')} />}
                  </>
                }
                error={errors.relayToken}
                hint={d('relayTokenHint')}
              >
                <Input
                  id="cs-relay-token"
                  type="password"
                  autoComplete="new-password"
                  placeholder={instance?.hasRelayToken ? d('keep') : 'RELAY_TOKEN'}
                  disabled={!vaultAvailable || clearRelay}
                  {...invalidProps('cs-relay-token', errors.relayToken)}
                  {...form.register('relayToken')}
                />
              </Field>
              {instance?.hasRelayToken && <Check label={d('clearRelay')} {...form.register('clearRelay')} />}
              <Field
                id="cs-allowlist"
                label={d('allowlistName')}
                error={errors.allowlistName}
                hint={d('allowlistNameHint')}
              >
                <Input id="cs-allowlist" className="font-mono text-[13px]" {...form.register('allowlistName')} />
              </Field>
            </Section>

            <Check label={d('active')} hint={d('activeHint')} {...form.register('active')} />
            {error && (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={isSubmitting}>
              {instance ? t('common.save') : t('common.create')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
