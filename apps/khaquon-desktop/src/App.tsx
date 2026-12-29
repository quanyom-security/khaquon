import { useCallback, useEffect, useState } from 'react';
import { api, subscribe, type Overview, type ProxyStatus } from './api';
import { AuditStudio } from './screens/AuditStudio';
import { LiveProxy } from './screens/LiveProxy';
import { Receipts } from './screens/Receipts';
import { StrikeLab } from './screens/StrikeLab';
import { Badge } from './ui';

const SCREENS = [
  ['audit', 'Audit Studio'],
  ['proxy', 'Live Proxy'],
  ['strike', 'Strike & RAG Lab'],
  ['receipts', 'Receipts & Enterprise'],
] as const;

type ScreenId = (typeof SCREENS)[number][0];

export function App() {
  const [screen, setScreen] = useState<ScreenId>('audit');
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<ProxyStatus | null>(null);

  const refresh = useCallback(
    () =>
      api.overview().then(
        (o) => {
          setOverview(o);
          setError(null);
        },
        (e) => setError(String(e))
      ),
    []
  );

  const refreshStatus = useCallback(
    () => api.proxySnapshot().then((s) => setStatus(s.status)).catch(() => {}),
    []
  );

  useEffect(() => {
    void refresh();
    void refreshStatus();
    return subscribe('proxy-changed', refreshStatus);
  }, [refresh, refreshStatus]);

  if (!overview) {
    return (
      <main className="splash" role="status">
        {error ? `Khaquon could not start: ${error}` : 'Loading…'}
      </main>
    );
  }

  return (
    <div className="shell">
      <nav aria-label="Screens">
        <div className="brand">
          Khaquon <small>Desktop {overview.version}</small>
        </div>
        {SCREENS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            className="nav"
            aria-current={screen === id ? 'page' : undefined}
            onClick={() => setScreen(id)}
          >
            {label}
          </button>
        ))}
        <footer>
          <ProxyBadge status={status} />
          <p>{overview.entitlement.phase === 'community' ? 'Community, free forever' : `Plan: ${overview.entitlement.planTier}`}</p>
          <p>Khaquon uploads nothing.</p>
          <p>Unsigned open-source build: verify its SHA-256.</p>
        </footer>
      </nav>
      <main>
        {/* Kept mounted, so switching screens never drops results. */}
        <div hidden={screen !== 'audit'}>
          <AuditStudio target={overview.target} />
        </div>
        <div hidden={screen !== 'proxy'}>
          <LiveProxy overview={overview} visible={screen === 'proxy'} onStatus={setStatus} />
        </div>
        <div hidden={screen !== 'strike'}>
          <StrikeLab overview={overview} />
        </div>
        <div hidden={screen !== 'receipts'}>
          <Receipts overview={overview} onChanged={refresh} />
        </div>
      </main>
    </div>
  );
}

function ProxyBadge({ status }: { status: ProxyStatus | null }) {
  if (status?.killed) return <Badge tone="bad">Emergency stop active</Badge>;
  if (status?.running) return <Badge tone="ok">Proxy running</Badge>;
  return <Badge>Proxy stopped</Badge>;
}
