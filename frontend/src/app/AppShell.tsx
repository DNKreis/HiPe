import type { Permission } from '@hipe/shared/constants.ts';
import {
  Activity,
  FileText,
  Globe,
  KeyRound,
  List,
  type LucideIcon,
  Menu,
  Radar,
  Rss,
  Settings,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { Suspense, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { NavLink, Outlet } from 'react-router';
import { Button } from '#components/ui/button';
import { cn } from '#lib/utils';
import { useSession } from '../auth/session.tsx';
import AccountBox from './AccountBox.tsx';
import VersionNote from './VersionNote.tsx';

interface NavItem {
  to: string;
  label:
    | 'nav.overview'
    | 'nav.ips'
    | 'nav.threatFeeds'
    | 'nav.geoip'
    | 'nav.crowdsec'
    | 'nav.denials'
    | 'nav.access'
    | 'nav.journal'
    | 'nav.settings';
  icon: LucideIcon;
  permission: Permission | null;
}

// Two groups: daily work, then administration.
const NAV: NavItem[][] = [
  [
    { to: '/', label: 'nav.overview', icon: Activity, permission: 'ips:read' },
    { to: '/ips', label: 'nav.ips', icon: List, permission: 'ips:read' },
    { to: '/threat-feeds', label: 'nav.threatFeeds', icon: Rss, permission: 'admin' },
    { to: '/geoip', label: 'nav.geoip', icon: Globe, permission: 'geoip:read' },
    { to: '/crowdsec', label: 'nav.crowdsec', icon: Radar, permission: 'admin' },
    { to: '/denials', label: 'nav.denials', icon: ShieldBan, permission: 'admin' },
  ],
  [
    { to: '/access', label: 'nav.access', icon: KeyRound, permission: 'admin' },
    { to: '/journal', label: 'nav.journal', icon: FileText, permission: 'admin' },
    { to: '/settings', label: 'nav.settings', icon: Settings, permission: 'admin' },
  ],
];

function Brand() {
  return (
    <div className="flex items-center gap-2.5 px-2.5 pb-4">
      <ShieldCheck className="size-6 text-primary" aria-hidden="true" />
      <span className="text-[19px] font-bold tracking-tight">HiPe</span>
    </div>
  );
}

// Sidebar on wide screens; on narrow ones, a top bar whose button opens the same navigation.
export default function AppShell() {
  const { t } = useTranslation();
  const { permissions } = useSession();
  const [open, setOpen] = useState(false);

  const groups = NAV.map((group) =>
    group.filter((item) => !item.permission || permissions.includes(item.permission))
  ).filter((group) => group.length > 0);

  const navigation = (
    <nav aria-label={t('nav.label')} className="flex flex-col gap-1">
      {groups.map((group, index) => (
        <div key={group[0].to} className={cn('flex flex-col gap-1', index > 0 && 'mt-3 border-t pt-3')}>
          {group.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={() => setOpen(false)}
              className={({ isActive }) =>
                cn(
                  'flex h-[38px] items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground',
                  isActive && 'bg-primary-soft text-primary hover:bg-primary-soft hover:text-primary'
                )
              }
            >
              <item.icon className="size-[18px]" aria-hidden="true" />
              {t(item.label)}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  );

  return (
    <div className="min-h-screen md:flex">
      <aside className="hidden md:flex md:w-60 md:shrink-0 md:flex-col md:border-r md:bg-card md:px-3.5 md:py-5 md:sticky md:top-0 md:h-screen">
        <Brand />
        {navigation}
        <div className="mt-auto pt-6">
          <AccountBox />
          <VersionNote />
        </div>
      </aside>

      <header className="flex items-center justify-between border-b bg-card px-4 py-3 md:hidden">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="size-6 text-primary" aria-hidden="true" />
          <span className="text-lg font-bold">HiPe</span>
        </div>
        <Button
          variant="ghost"
          size="icon"
          aria-label={t('nav.label')}
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          <Menu />
        </Button>
      </header>
      {open && (
        <div className="border-b bg-card px-3 py-3 md:hidden space-y-4">
          {navigation}
          <AccountBox />
          <VersionNote />
        </div>
      )}

      <main className="min-w-0 flex-1 px-4 py-6 md:px-8 md:py-7">
        {/* Nothing while a page chunk loads (a few ms): a text would flash and push the page down. */}
        <Suspense fallback={null}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  );
}
