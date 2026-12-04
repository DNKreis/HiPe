import { useTranslation } from 'react-i18next';

const RELEASES_URL = 'https://github.com/DNKreis/HiPe/releases/tag';

// The running version, with a link to its release notes: the bottom of the navigation, on every page.
export default function VersionNote() {
  const { t } = useTranslation();
  return (
    <p className="mt-3 flex flex-wrap items-center gap-x-2 px-2.5 text-xs text-muted-foreground">
      <span>{t('nav.version', { version: __APP_VERSION__ })}</span>
      <span aria-hidden="true">·</span>
      <a
        href={`${RELEASES_URL}/v${__APP_VERSION__}`}
        target="_blank"
        rel="noopener noreferrer"
        className="underline-offset-2 hover:text-foreground hover:underline"
      >
        {t('nav.releaseNotes')}
      </a>
    </p>
  );
}
