import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, subscribe, type Mode, type Overview, type Pack, type ProxyEvent, type ProxyStatus } from '../api';
import { Badge, NoticeBar, Panel, useAction } from '../ui';

const POLL_MS = 1500;

export function LiveProxy(props: { overview: Overview; visible: boolean; onStatus: (s: ProxyStatus) => void }) {
  const { overview, visible, onStatus } = props;
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [events, setEvents] = useState<ProxyEvent[]>([]);
  const [packs, setPacks] = useState<Pack[]>([]);
  const [port, setPort] = useState('8787');
  const [upstreamUrl, setUpstreamUrl] = useState('http://127.0.0.1:9000/mcp');
  const [mode, setMode] = useState<Mode>('enforce');
  const [pack, setPack] = useState('');
  const [packName, setPackName] = useState('');
  const proxy = useAction();
  const policy = useAction();
  const wrap = useAction();
  const [wrapLines, setWrapLines] = useState<string[] | null>(null);

  const poll = useCallback(async () => {
    const snapshot = await api.proxySnapshot();
    setStatus(snapshot.status);
    setEvents(snapshot.events);
    onStatus(snapshot.status);
  }, [onStatus]);
  const loadPacks = useCallback(async () => setPacks(await api.listPacks()), []);

  useEffect(() => {
    if (!visible) return;
    // Polling failures are not actionable; the next tick retries.
    const tick = () => void Promise.all([poll(), loadPacks()]).catch(() => {});
    tick();
    const timer = window.setInterval(tick, POLL_MS);
    const stop = subscribe('proxy-changed', tick);
    return () => {
      window.clearInterval(timer);
      stop();
    };
  }, [visible, poll, loadPacks]);

  const start = (e: FormEvent) => {
    e.preventDefault();
    void proxy.run(async () => {
      const number = Number(port);
      if (!Number.isInteger(number) || number < 1 || number > 65535) throw 'Port must be between 1 and 65535.';
      await api.startProxy({ port: number, upstreamUrl: upstreamUrl.trim(), mode, pack: pack || null });
      await poll();
    });
  };

  // Not routed through useAction: an emergency stop must work while busy.
  const kill = () => void api.killProxy().then(poll).catch(() => {});

  const addPack = (e: FormEvent) => {
    e.preventDefault();
    void policy.run(async () => {
      const added = await api.importPack(packName.trim());
      if (!added) return;
      setPackName('');
      await loadPacks();
      return `Pinned ${added.name}.`;
    });
  };

  const running = status?.running ?? false;
  const team = overview.pricing.tiers.find((t) => t.id === 'team');
  const { communitySharedPolicyPacks: maxPacks, communityAuditedCallsPerMonth: maxCalls } = overview.pricing.limits;

  return (
    <>
      <h1>Live Proxy</h1>
      <p className="lead">Runs on this computer only (127.0.0.1) and forwards allowed tool calls to a local server.</p>

      <Panel
        title="Proxy"
        badge={status?.killed ? <Badge tone="bad">Emergency stop</Badge> : <Badge tone={running ? 'ok' : 'muted'}>{running ? 'Running' : 'Stopped'}</Badge>}
      >
        <form onSubmit={start}>
          <fieldset disabled={running || proxy.busy}>
            <div className="fields">
              <label>
                Port
                <input value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" />
              </label>
              <label className="wide">
                Local upstream address
                <input value={upstreamUrl} onChange={(e) => setUpstreamUrl(e.target.value)} spellCheck={false} />
              </label>
              <label>
                Mode
                <select value={mode} onChange={(e) => setMode(e.target.value as Mode)}>
                  <option value="enforce">Enforce: block violations</option>
                  <option value="shadow">Shadow: record, do not block</option>
                  <option value="lockdown">Lockdown: block everything</option>
                </select>
              </label>
              <label>
                Policy pack
                <select value={pack} onChange={(e) => setPack(e.target.value)}>
                  <option value="">None (allow no tools)</option>
                  {packs.map((p) => (
                    <option key={p.name} value={p.name} disabled={p.drift}>
                      {p.name}{p.drift ? ' (changed on disk)' : ''}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </fieldset>
          <div className="row">
            {running ? (
              <button
                type="button"
                disabled={proxy.busy}
                onClick={() => proxy.run(async () => { await api.stopProxy().finally(poll); })}
              >
                {proxy.busy ? 'Stopping…' : 'Stop proxy'}
              </button>
            ) : (
              <button type="submit" className="primary" disabled={proxy.busy || status?.killed}>Start proxy</button>
            )}
            {status?.killed ? (
              <button type="button" onClick={() => proxy.run(async () => { await api.resetKill(); await poll(); })}>
                Reset emergency stop
              </button>
            ) : (
              <button type="button" className="danger" onClick={kill}>Emergency stop</button>
            )}
          </div>
        </form>
        <NoticeBar notice={proxy.notice} />
        {running && status && (
          <dl>
            <dt>Listening on</dt>
            <dd><code>{status.listen}</code></dd>
            <dt>Signed receipts</dt>
            <dd className="path">{status.receiptLog}</dd>
            <dt>Audited calls this run</dt>
            <dd>{status.auditedCalls.toLocaleString()}</dd>
            <dt>Quarantined replies</dt>
            <dd>{status.quarantinedReplies.toLocaleString()}</dd>
          </dl>
        )}
        <p className="hint">
          Standard MCP clients can connect to the address above if the upstream is a stateless HTTP server. For stdio
          servers, use <code>caplane-proxy wrap-config</code> (preview below). Closing the window keeps a running proxy in
          the system tray.
        </p>
      </Panel>

      <Panel title="Wrap an existing MCP config">
        <p>See which servers in a Cursor or Claude Desktop config would run behind the proxy. Nothing is changed.</p>
        <button
          type="button"
          disabled={wrap.busy}
          onClick={() =>
            wrap.run(async () => {
              const lines = await api.previewWrap();
              if (lines) setWrapLines(lines);
            })
          }
        >
          Preview a config
        </button>
        <NoticeBar notice={wrap.notice} />
        {wrapLines && (
          <ul className="plain">
            {wrapLines.map((line) => <li key={line}><code>{line}</code></li>)}
          </ul>
        )}
        <p className="hint">
          To apply: <code>caplane-proxy wrap-config &lt;file&gt; --policy &lt;policy.json&gt; --apply</code>. A backup is
          saved, and <code>--unwrap</code> reverses it.
        </p>
      </Panel>

      <Panel title="Policy packs" badge={<Badge>{packs.length} of {maxPacks} free</Badge>}>
        {packs.length === 0 && <p>No packs yet. Import a policy JSON file to allow specific tools.</p>}
        <ul className="plain">
          {packs.map((p) => (
            <li key={p.name} className="row">
              <strong>{p.name}</strong>
              <Badge tone={p.drift ? 'bad' : 'ok'}>{p.drift ? 'Changed on disk' : 'Matches pin'}</Badge>
              <code title={p.sha256}>{p.sha256.slice(0, 16)}…</code>
              <button
                type="button"
                disabled={policy.busy}
                aria-label={`Remove ${p.name}`}
                onClick={() =>
                  policy.run(async () => {
                    await api.removePack(p.name);
                    if (pack === p.name) setPack('');
                    await loadPacks();
                  })
                }
              >
                Remove
              </button>
            </li>
          ))}
        </ul>
        <form className="row" onSubmit={addPack}>
          <label>
            Name
            <input
              value={packName}
              onChange={(e) => setPackName(e.target.value)}
              placeholder="read-only-tools"
              pattern="[a-z0-9][a-z0-9\-]{0,63}"
              title="Lowercase letters, digits and hyphens"
              required
            />
          </label>
          <button type="submit" disabled={policy.busy}>Import policy file</button>
        </form>
        <NoticeBar notice={policy.notice} />
      </Panel>

      <Panel title="Decisions">
        {events.length === 0 ? (
          <p>Allowed and denied calls appear here while the proxy runs.</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr><th>Time</th><th>Decision</th><th>Tool</th><th>Agent</th><th>Reason</th></tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.receipt_event_hash}>
                    <td>{new Date(e.timestamp_unix_ms).toLocaleTimeString()}</td>
                    <td><Badge tone={/^(deny|block)/.test(e.decision) ? 'bad' : e.decision === 'step_up' ? 'warn' : 'ok'}>{e.decision}</Badge></td>
                    <td><code>{e.tool}</code></td>
                    <td>{e.agent_id}</td>
                    <td>{e.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {team && (
        <Panel title="Team sync" badge={<Badge tone="info">{team.statusLabel}</Badge>}>
          <p>
            Central policy distribution and drift alerts across a team are planned, not available. They would be needed
            above {maxPacks} shared packs or {maxCalls.toLocaleString('en-US')} audited calls a month. Drift checks for
            packs on this computer already work and are free.
          </p>
          <p className="hint">Planned price: {team.annual} annual, {team.monthly} monthly.</p>
        </Panel>
      )}
    </>
  );
}
