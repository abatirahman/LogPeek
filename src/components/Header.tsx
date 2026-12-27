import { MoonIcon, ShieldIcon, SunIcon } from './Icons';

type HeaderProps = {
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
};

export function Header({ theme, onToggleTheme }: HeaderProps) {
  return (
    <header className="border-b border-[var(--border)] bg-[var(--surface)]">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <ShieldIcon className="h-6 w-6 shrink-0 text-[var(--accent)]" />
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[var(--text)]">LogPeek</h1>
            <p className="text-sm text-[var(--text-muted)]">
              Access log incident summary &middot;{' '}
              <strong className="font-medium text-[var(--text)]">
                Your log never leaves this device.
              </strong>
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          className="inline-flex min-h-9 min-w-9 items-center gap-2 rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        >
          {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
          <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
        </button>
      </div>
    </header>
  );
}
