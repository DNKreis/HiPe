import { z } from 'zod';
import i18n from '../i18n/index.ts';

// Validation messages of the forms, in the UI language (translated when the form validates, so a language change
// applies at once). A schema that sets its own message keeps it; the Field component translates it when it is a key.
z.config({
  customError: (issue) => {
    switch (issue.code) {
      case 'too_small':
        if (issue.origin === 'string' && Number(issue.minimum) > 1) {
          return i18n.t('form.tooShort', { count: Number(issue.minimum) });
        }
        return i18n.t(issue.origin === 'string' || issue.origin === 'array' ? 'form.required' : 'form.tooSmall');
      case 'too_big':
        return i18n.t(issue.origin === 'string' ? 'form.tooLong' : 'form.tooBig');
      case 'invalid_type':
        return i18n.t(issue.input === undefined ? 'form.required' : 'form.invalid');
      default:
        return i18n.t('form.invalid');
    }
  },
});
