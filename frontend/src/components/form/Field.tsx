import type { ReactNode } from 'react';
import type { FieldError } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { cn } from '#lib/utils';
import i18n from '../../i18n/index.ts';

// Validation messages are translation keys (see lib/zodErrors.ts); anything else is shown as is.
export function errorText(error: FieldError | undefined): string | null {
  if (!error?.message) return null;
  return i18n.exists(error.message) ? i18n.t(error.message as 'errors.generic') : error.message;
}

// A labelled form control with its hint and validation error.
export function Field({
  id,
  label,
  error,
  hint,
  optional,
  className,
  children,
}: {
  id: string;
  label: ReactNode;
  error?: FieldError;
  hint?: ReactNode;
  optional?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const message = errorText(error);
  return (
    <div className={cn('flex flex-col gap-1.5', className)}>
      <label htmlFor={id} className="text-[13px] font-medium">
        {label}
        {optional && <span className="font-normal text-muted-foreground"> ({t('common.optional')})</span>}
      </label>
      {children}
      {message ? (
        <p id={`${id}-error`} className="text-[13px] text-destructive">
          {message}
        </p>
      ) : (
        hint && <p className="text-[13px] text-muted-foreground">{hint}</p>
      )}
    </div>
  );
}

// aria attributes linking a control to its error.
export function invalidProps(id: string, error: FieldError | undefined) {
  return error ? { 'aria-invalid': true, 'aria-describedby': `${id}-error` } : {};
}
