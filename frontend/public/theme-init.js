// Theme applied before the first render (no light flash). Same logic as src/lib/theme.ts.
// A file rather than an inline script: the Content-Security-Policy only allows scripts from the same origin.
(() => {
  let mode = 'system';
  try {
    mode = localStorage.getItem('hipe-theme') || 'system';
  } catch {}
  const dark = mode === 'dark' || (mode === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.classList.toggle('dark', dark);
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
})();
