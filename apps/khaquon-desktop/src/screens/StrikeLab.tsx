import { useState } from 'react';
import { api, type Overview, type Scenario } from '../api';
import { Badge, NoticeBar, Panel, useAction } from '../ui';

export function StrikeLab({ overview }: { overview: Overview }) {
  const [results, setResults] = useState<Scenario[] | null>(null);
  const { busy, notice, run } = useAction();
  const pro = overview.pricing.tiers.find((t) => t.id === 'team_pro');
  const caught = results?.filter((r) => r.passed).length ?? 0;

  return (
    <>
      <h1>Strike &amp; RAG Lab</h1>
      <p className="lead">Confirm that this build still catches 16 known attack patterns, using synthetic data.</p>

      <Panel
        title="Local red-team suite"
        badge={results && <Badge tone={caught === results.length ? 'ok' : 'bad'}>{caught}/{results.length} caught</Badge>}
      >
        <p>Everything runs in temporary folders on this computer. No outside system is contacted.</p>
        <button
          type="button"
          className="primary"
          disabled={busy}
          onClick={() => run(async () => setResults(await api.runRedteam()))}
        >
          {busy ? 'Running…' : 'Run 16 scenarios'}
        </button>
        <NoticeBar notice={notice} />
        {results && (
          <ul className="findings">
            {results.map((r) => (
              <li key={r.name}>
                <Badge tone={r.passed ? 'ok' : 'bad'}>{r.passed ? 'Caught' : 'Missed'}</Badge>
                <div>
                  <strong>{r.name}</strong>
                  <p className="hint">{r.detail} · {r.mcp} · {r.asi}</p>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      {pro && (
        <Panel title={pro.name} badge={<Badge tone="info">{pro.statusLabel}</Badge>}>
          <p>None of this exists in version {overview.version}. {pro.trigger}.</p>
          <ul>{pro.highlights.map((h) => <li key={h}>{h}</li>)}</ul>
          <p className="hint">Planned price: {pro.annual} annual, {pro.monthly} monthly.</p>
        </Panel>
      )}
    </>
  );
}
