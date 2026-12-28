import { useCallback, useState, type ReactNode } from 'react';

type Tone = 'ok' | 'warn' | 'bad' | 'info' | 'muted';

export function Badge({ tone = 'muted', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function Panel(props: { title: string; badge?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <header>
        <h2>{props.title}</h2>
        {props.badge}
      </header>
      {props.children}
    </section>
  );
}

export interface Notice {
  tone: 'ok' | 'bad';
  text: string;
}

/**
 * Runs one backend action at a time and reports the outcome. The action
 * returns a success message, or nothing to stay quiet.
 */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const run = useCallback(async (action: () => Promise<string | void>) => {
    setBusy(true);
    setNotice(null);
    try {
      const text = await action();
      if (text) setNotice({ tone: 'ok', text });
    } catch (e) {
      setNotice({ tone: 'bad', text: typeof e === 'string' ? e : 'Something went wrong.' });
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, notice, run };
}

/** Always mounted, so screen readers announce messages that appear later. */
export function NoticeBar({ notice }: { notice: Notice | null }) {
  return (
    <div role="status" className={notice ? `notice ${notice.tone}` : undefined}>
      {notice?.text}
    </div>
  );
}
