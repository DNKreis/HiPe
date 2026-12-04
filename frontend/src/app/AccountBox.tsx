import { useQueryClient } from '@tanstack/react-query';
import { Ellipsis } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '#components/ui/dropdown-menu';
import { logout } from '../api/auth.api.ts';
import { SESSION_KEY } from '../auth/AuthGate.tsx';
import { useSession } from '../auth/session.tsx';
import { LANGUAGES, type Language, setLanguage } from '../i18n/index.ts';
import { type ThemeMode, useTheme } from '../lib/theme.ts';
import ChangePasswordDialog from './ChangePasswordDialog.tsx';

const THEMES: ThemeMode[] = ['system', 'light', 'dark'];

function initials(name: string): string {
  const parts = name.split(/[\s._@-]+/).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2)).toUpperCase();
}

// Signed-in account (bottom of the sidebar): name, role, and a menu with password, theme, language, sign-out.
export default function AccountBox() {
  const { t, i18n } = useTranslation();
  const session = useSession();
  const queryClient = useQueryClient();
  const { mode, setMode } = useTheme();
  const [changingPassword, setChangingPassword] = useState(false);

  const user = session.user;
  const name = user ? user.displayName || user.username : session.actor;

  async function signOut() {
    await logout().catch(() => undefined);
    // The sign-in gate observes the session query: update it in place (clearing the cache would detach it).
    queryClient.setQueryData(SESSION_KEY, null);
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' });
  }

  return (
    <div className="flex items-center gap-2.5 rounded-xl border p-2.5">
      <div
        aria-hidden="true"
        className="grid size-8 shrink-0 place-items-center rounded-full bg-primary-soft text-[13px] font-semibold text-primary"
      >
        {initials(name)}
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="truncate text-sm font-semibold">{name}</span>
        {user && <span className="text-[12.5px] text-muted-foreground">{t(`account.roles.${user.role}`)}</span>}
      </div>
      <DropdownMenu>
        <DropdownMenuTrigger
          aria-label={t('account.menu')}
          className="grid size-8 place-items-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          <Ellipsis className="size-4" />
        </DropdownMenuTrigger>
        <DropdownMenuContent side="top" align="end" className="w-60">
          {user?.source === 'local' && (
            <DropdownMenuItem onClick={() => setChangingPassword(true)}>{t('account.changePassword')}</DropdownMenuItem>
          )}
          <DropdownMenuGroup>
            <DropdownMenuLabel>{t('account.theme')}</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={mode} onValueChange={(value) => setMode(value as ThemeMode)}>
              {THEMES.map((theme) => (
                <DropdownMenuRadioItem key={theme} value={theme}>
                  {t(`account.themes.${theme}`)}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
          </DropdownMenuGroup>
          <DropdownMenuGroup>
            <DropdownMenuLabel>{t('account.language')}</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={i18n.language} onValueChange={(value) => setLanguage(value as Language)}>
              {LANGUAGES.map((language) => (
                <DropdownMenuRadioItem key={language.code} value={language.code}>
                  {language.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          {user?.source === 'proxy' ? (
            <DropdownMenuLabel className="font-normal">{t('account.signedInByProxy')}</DropdownMenuLabel>
          ) : (
            <DropdownMenuItem onClick={signOut}>{t('account.signOut')}</DropdownMenuItem>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <ChangePasswordDialog open={changingPassword} onOpenChange={setChangingPassword} />
    </div>
  );
}
