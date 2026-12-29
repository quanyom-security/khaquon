import { useEffect, useState } from 'react';
import { api, subscribe, type AuditSummary, type Severity, type SkillReport } from '../api';
import { Badge, NoticeBar, Panel, useAction } from '../ui';

const TONE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'muted' } as const satisfies Record<Severity, string>;
const VERDICT_TONE = { pass: 'ok', warn: 'warn', fail: 'bad' } as const;

export function AuditStudio(props: { target: string | null }) {
  const [target, setTarget] = useState(props.target);
  const [skipDocs, setSkipDocs] = useState(false);
  const [result, setResult] = useState<AuditSummary | null>(null);
  const [skill, setSkill] = useState<SkillReport | null>(null);
  const { busy, notice, run } = useAction();

  useEffect(
    () =>
      subscribe<string>('target-changed', (path) => {
        setTarget(path);
        setResult(null);
      }),
    []
  );

  const pick = (kind: 'file' | 'folder') =>
    run(async () => {
      const picked = await api.pickTarget(kind);
      if (picked === null) return;
      setTarget(picked);
      setResult(null);
    });

  const save = (format: 'sarif' | 'cbom') =>
    run(async () => {
      const path = await api.exportReport(format);
      if (path) return `Saved to ${path}`;
    });

  return (
    <>
      <h1>Audit Studio</h1>
      <p className="lead">
        Check a repository, <code>mcp.json</code> or <code>SKILL.md</code>. Files are read, never run or uploaded.
      </p>

      <Panel title="Getting started">
        <ol>
          <li>Scan a folder or <code>mcp.json</code> here.</li>
          <li>In Live Proxy, preview what wrapping your config would change. <code>--unwrap</code> reverses it.</li>
          <li>Start the proxy and watch decisions.</li>
          <li>In Receipts &amp; Enterprise, export the evidence pack.</li>
        </ol>
      </Panel>

      <Panel title="Target">
        <p className="path">{target ?? 'Drop a folder or file on this window, or choose one.'}</p>
        <div className="row">
          <button type="button" disabled={busy} onClick={() => pick('folder')}>Choose folder</button>
          <button type="button" disabled={busy} onClick={() => pick('file')}>Choose file</button>
          <label>
            <input type="checkbox" checked={skipDocs} onChange={(e) => setSkipDocs(e.target.checked)} />
            Skip tests and docs
          </label>
          <button
            type="button"
            className="primary"
            disabled={busy || !target}
            onClick={() => run(async () => setResult(await api.runAudit(skipDocs)))}
          >
            {busy ? 'Working…' : 'Run audit'}
          </button>
        </div>
        <NoticeBar notice={notice} />
      </Panel>

      {result && (
        <Panel title="Result">
          <div className="stats">
            <Stat value={`${result.score}/100`} label="Triage score" />
            <Stat value={result.critical} label="Critical" />
            <Stat value={result.high} label="High" />
            <Stat value={result.medium} label="Medium" />
            <Stat value={result.low} label="Low" />
            <Stat value={result.filesScanned} label="Files scanned" />
          </div>
          <p className="hint">
            The score takes off 40 per critical, 15 per high, 5 per medium and 1 per low finding. It helps you decide
            what to look at first; 100 does not mean the target is secure.
            {result.filesSkipped > 0 && ` ${result.filesSkipped} files were skipped.`}
          </p>
          <div className="row">
            <button type="button" disabled={busy} onClick={() => save('sarif')}>Export SARIF 2.1.0</button>
            <button type="button" disabled={busy} onClick={() => save('cbom')}>Export CycloneDX 1.7 CBOM</button>
          </div>
          {result.findings.length === 0 ? (
            <p>No known patterns found.</p>
          ) : (
            <ul className="findings">
              {result.findings.map((f, i) => (
                <li key={i}>
                  <Badge tone={TONE[f.severity]}>{f.severity}</Badge>
                  <div>
                    <strong>{f.title}</strong> <code>{f.rule_id}</code>{' '}
                    <span className="hint">{[...f.owasp_mcp, ...f.owasp_asi].join(' · ')}</span>
                    <div className="path">{f.file}:{f.line}</div>
                    <p>{f.message}</p>
                    <p className="hint">Fix: {f.remediation}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {result.findingsTotal > result.findings.length && (
            <p className="hint">
              Showing the {result.findings.length} most severe of {result.findingsTotal}. The SARIF export has all of them.
            </p>
          )}
        </Panel>
      )}

      <Panel title="Skill check">
        <p>Look for credential access, piped installers and hidden text before an agent loads a skill file.</p>
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            run(async () => {
              const report = await api.checkSkill();
              if (report) setSkill(report);
            })
          }
        >
          Choose skill file
        </button>
        {skill && (
          <>
            <p>
              <Badge tone={VERDICT_TONE[skill.verdict]}>{skill.verdict}</Badge> Blast radius{' '}
              {skill.blast_radius_score}/100 ({skill.blast_radius_tier}), {skill.findings.length} findings
            </p>
            <ul className="plain">
              {skill.findings.map((f, i) => (
                <li key={i}>
                  <code>{f.rule_id}</code> {f.title} (line {f.line})
                </li>
              ))}
            </ul>
          </>
        )}
      </Panel>
    </>
  );
}

function Stat({ value, label }: { value: string | number; label: string }) {
  return (
    <div>
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}
