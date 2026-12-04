import type { Permission } from '@hipe/shared/constants.ts';
import { lazy, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Navigate, Route, Routes } from 'react-router';
import { useCan } from '../auth/session.tsx';
import AppShell from './AppShell.tsx';

// One chunk per page, loaded on first visit (AppShell shows a placeholder meanwhile).
const OverviewPage = lazy(() => import('../features/overview/OverviewPage.tsx'));
const IpsPage = lazy(() => import('../features/ips/IpsPage.tsx'));
const ThreatFeedsPage = lazy(() => import('../features/feeds/ThreatFeedsPage.tsx'));
const GeoipPage = lazy(() => import('../features/geoip/GeoipPage.tsx'));
const CrowdSecPage = lazy(() => import('../features/crowdsec/CrowdSecPage.tsx'));
const DenialsPage = lazy(() => import('../features/denials/DenialsPage.tsx'));
const AccessPage = lazy(() => import('../features/access/AccessPage.tsx'));
const JournalPage = lazy(() => import('../features/journal/JournalPage.tsx'));
const SettingsPage = lazy(() => import('../features/settings/SettingsPage.tsx'));

// A page only its permission holders reach (the API refuses the others anyway).
function Guard({ permission, children }: { permission: Permission; children: ReactNode }) {
  const { t } = useTranslation();
  return useCan(permission) ? children : <p className="text-sm text-muted-foreground">{t('common.adminOnly')}</p>;
}

const admin = (page: ReactNode) => <Guard permission="admin">{page}</Guard>;

export default function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<OverviewPage />} />
        <Route path="ips" element={<IpsPage />} />
        <Route path="threat-feeds" element={admin(<ThreatFeedsPage />)} />
        <Route
          path="geoip"
          element={
            <Guard permission="geoip:read">
              <GeoipPage />
            </Guard>
          }
        />
        <Route path="crowdsec" element={admin(<CrowdSecPage />)} />
        <Route path="denials" element={admin(<DenialsPage />)} />
        <Route path="access" element={admin(<AccessPage />)} />
        <Route path="journal" element={admin(<JournalPage />)} />
        <Route path="settings" element={admin(<SettingsPage />)} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
