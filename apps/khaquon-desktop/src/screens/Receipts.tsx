import { useState, type FormEvent } from 'react';
import { api, type Overview, type ReceiptVerdict } from '../api';
import { Badge, NoticeBar, Panel, useAction } from '../ui';

const ROADMAP = [
  ['Okta and Entra single sign-on', 'PLANNED'],
  ['Sentinel, QRadar and Splunk ingestion', 'PLANNED'],
  ['SPIFFE/mTLS certificate authority wiring', 'STUBBED'],
  ['FIPS 204 ML-DSA-65 with NIST test vectors', 'STUBBED'],
  ['Firecracker KVM guest boot (<50 ms p99)', 'UNVERIFIED'],
  ['Independent penetration test', 'PLANNED'],
  ['SOC 2 Type II', 'PLANNED'],
] as const;

const date = (ms: number | null) => (ms === null ? '' : new Date(ms).toLocaleString());

export function Receipts({ overview, onChanged }: { overview: Overview; onChanged: () => Promise<void> }) {
  const [pubkey, setPubkey] = useState(overview.receiptPubkeyHex);
  const [verdict, setVerdict] = useState<ReceiptVerdict | null>(null);
  const [vpcUrl, setVpcUrl] = useState(overview.settings.vpcUrl ?? '');
  const receipts = useAction();
  const evidence = useAction();
  const vpc = useAction();
  const plan = useAction();
  const { entitlement: ent, pqc } = overview;
  const enterprise = overview.pricing.tiers.find((t) => t.id === 'enterprise_vpc');

  const verify = (e: FormEvent) => {
    e.preventDefault();
    void receipts.run(async () => {
      const result = await api.verifyReceipts(pubkey);
      if (result) setVerdict(result);
    });
  };

  const saveVpc = (url: string | null) =>
    vpc.run(async () => {
      const saved = await api.saveVpcUrl(url);
      setVpcUrl(saved.vpcUrl ?? '');
      await onChanged();
      return saved.vpcUrl ? 'Address saved. This version does not connect to it.' : 'Address removed.';
    });

  return (
    <>
      <h1>Receipts, Compliance &amp; Enterprise</h1>
      <p className="lead">Verify signed decision logs offline and collect evidence for a review.</p>

      <Panel title="Verify receipts" badge={verdict && <Badge tone={verdict.rc === 0 ? 'ok' : 'bad'}>rc={verdict.rc}</Badge>}>
        <form onSubmit={verify}>
          <label className="wide">
            Signer&rsquo;s public key (this app&rsquo;s own key is filled in)
            <input value={pubkey} onChange={(e) => setPubkey(e.target.value)} spellCheck={false} className="mono" />
          </label>
          <div className="row">
            <button type="submit" className="primary" disabled={receipts.busy}>Choose receipt log</button>
          </div>
        </form>
        <NoticeBar notice={receipts.notice} />
        {verdict && (
          <div role="status">
            <p>{verdict.message}</p>
            <ul className="plain">
              {verdict.sessions.map((s) => (
                <li key={s.session_id}>
                  <code>{s.session_id}</code>: {s.receipts} receipts{s.tail_checked ? ', length checked' : ''}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <Panel title="Verify your download" badge={<Badge tone="warn">Unsigned build</Badge>}>
        <p>
          Khaquon&rsquo;s installers are not code-signed yet. Before installing, check that the file&rsquo;s SHA-256
          matches its line in the <code>SHA256SUMS</code> file supplied with that installer. In PowerShell:
        </p>
        <pre>{`Get-FileHash -Algorithm SHA256 .\\Khaquon*${overview.version}*setup.exe
Select-String -Path .\\SHA256SUMS -Pattern "setup.exe"`}</pre>
        <p className="hint">A matching checksum shows the download is intact, not who built it.</p>
      </Panel>

      <Panel title="Evidence pack">
        <p>
          Saves the last audit as SARIF, a CycloneDX CBOM, red-team results, the last receipt check and checksums into
          one folder, ready for an Audit Bridge review. Run an audit first.
        </p>
        <button
          type="button"
          disabled={evidence.busy}
          onClick={() =>
            evidence.run(async () => {
              const dir = await api.exportEvidence();
              if (dir) return `Saved to ${dir}`;
            })
          }
        >
          Export Audit Bridge dossier
        </button>
        <NoticeBar notice={evidence.notice} />
      </Panel>

      <Panel title="Post-quantum status">
        <dl>
          <dt>Active algorithm</dt>
          <dd><code>{pqc.active_alg}</code></dd>
          <dt>Silent downgrade</dt>
          <dd>{pqc.downgrade_permitted ? 'Permitted' : 'Not permitted'}</dd>
          <dt>FIPS validated</dt>
          <dd>{pqc.fips_validated ? 'Yes' : 'No'}</dd>
        </dl>
        <p className="hint">{pqc.notes}</p>
      </Panel>

      <Panel
        title="Plan"
        badge={<Badge tone={ent.phase === 'grace' ? 'warn' : 'ok'}>{ent.phase === 'community' ? 'Community' : ent.phase === 'grace' ? 'Offline grace' : 'Active'}</Badge>}
      >
        {ent.phase === 'community' ? (
          <p>Every local feature is included and keeps working offline, with or without a subscription.</p>
        ) : (
          <p>
            {ent.planTier} for {ent.orgId}. Valid until {date(ent.expiresAtUnixMs)}, then offline until{' '}
            {date(ent.graceUntilUnixMs)}. Local features stay when it ends.
          </p>
        )}
        {!overview.issuerConfigured && (
          <p className="hint">Paid plans are not on sale. This build trusts no entitlement issuer, so imports are refused.</p>
        )}
        <div className="row">
          <button
            type="button"
            disabled={plan.busy || !overview.issuerConfigured}
            onClick={() =>
              plan.run(async () => {
                if (!(await api.importEntitlement())) return;
                await onChanged();
                return 'Entitlement verified and stored in Windows Credential Manager.';
              })
            }
          >
            Import entitlement
          </button>
          {ent.phase !== 'community' && (
            <button
              type="button"
              disabled={plan.busy}
              onClick={() => plan.run(async () => { await api.removeEntitlement(); await onChanged(); })}
            >
              Remove entitlement
            </button>
          )}
        </div>
        <NoticeBar notice={plan.notice} />
      </Panel>

      {enterprise && (
        <Panel title={enterprise.name} badge={<Badge tone="info">{enterprise.statusLabel}</Badge>}>
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              void saveVpc(vpcUrl.trim());
            }}
          >
            <label className="wide">
              Private control-plane address
              <input
                value={vpcUrl}
                onChange={(e) => setVpcUrl(e.target.value)}
                placeholder="https://khaquon.internal"
                spellCheck={false}
                required
              />
            </label>
            <button type="submit" disabled={vpc.busy}>Save</button>
            {overview.settings.vpcUrl && (
              <button type="button" disabled={vpc.busy} onClick={() => saveVpc(null)}>Remove</button>
            )}
          </form>
          <NoticeBar notice={vpc.notice} />
          <p>{enterprise.annual}. {enterprise.trigger}.</p>
          <ul>{enterprise.highlights.map((h) => <li key={h}>{h}</li>)}</ul>
          <h3>What is not done yet</h3>
          <ul className="plain">
            {ROADMAP.map(([name, state]) => (
              <li key={name} className="row"><Badge tone="warn">{state}</Badge> {name}</li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}
