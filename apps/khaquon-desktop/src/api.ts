import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export interface Tier {
  id: string;
  name: string;
  statusLabel: string;
  annual: string;
  monthly: string;
  trigger: string;
  highlights: string[];
}

export interface Entitlement {
  phase: 'community' | 'active' | 'grace';
  planTier: string;
  features: string[];
  orgId: string | null;
  expiresAtUnixMs: number | null;
  graceUntilUnixMs: number | null;
}

export interface Settings {
  vpcUrl: string | null;
}

export interface Overview {
  version: string;
  pricing: {
    limits: { communitySharedPolicyPacks: number; communityAuditedCallsPerMonth: number };
    tiers: Tier[];
  };
  entitlement: Entitlement;
  issuerConfigured: boolean;
  settings: Settings;
  pqc: { active_alg: string; downgrade_permitted: boolean; fips_validated: boolean; notes: string };
  receiptPubkeyHex: string;
  target: string | null;
}

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  rule_id: string;
  severity: Severity;
  title: string;
  message: string;
  file: string;
  line: number;
  evidence: string;
  remediation: string;
  owasp_mcp: string[];
  owasp_asi: string[];
}

export interface AuditSummary {
  score: number;
  low: number;
  medium: number;
  high: number;
  critical: number;
  filesScanned: number;
  filesSkipped: number;
  findingsTotal: number;
  findings: Finding[];
}

export interface SkillReport {
  file: string;
  verdict: 'pass' | 'warn' | 'fail';
  blast_radius_score: number;
  blast_radius_tier: string;
  findings: Finding[];
}

export interface Pack {
  name: string;
  sha256: string;
  drift: boolean;
}

export type Mode = 'shadow' | 'enforce' | 'lockdown';

export interface ProxyStatus {
  running: boolean;
  killed: boolean;
  listen: string | null;
  upstream: string | null;
  mode: Mode | null;
  receiptLog: string | null;
  auditedCalls: number;
  quarantinedReplies: number;
}

export interface ProxyEvent {
  timestamp_unix_ms: number;
  severity: string;
  agent_id: string;
  session_id: string;
  tool: string;
  decision: string;
  reason: string;
  receipt_event_hash: string;
}

export interface Scenario {
  name: string;
  passed: boolean;
  detail: string;
  mcp: string;
  asi: string;
}

export interface ReceiptVerdict {
  rc: number;
  message: string;
  logSha256: string;
  sessions: { session_id: string; receipts: number; tail_checked: boolean }[];
}

/** One function per IPC command. `null` from a picker means it was cancelled. */
export const api = {
  overview: () => invoke<Overview>('get_overview'),
  pickTarget: (kind: 'file' | 'folder') => invoke<string | null>('pick_target', { req: { kind } }),
  runAudit: (excludeTestsDocs: boolean) =>
    invoke<AuditSummary>('run_audit', { req: { excludeTestsDocs } }),
  checkSkill: () => invoke<SkillReport | null>('check_skill'),
  exportReport: (format: 'sarif' | 'cbom') =>
    invoke<string | null>('export_report', { req: { format } }),
  listPacks: () => invoke<Pack[]>('list_packs'),
  importPack: (name: string) => invoke<Pack | null>('import_pack', { req: { name } }),
  removePack: (name: string) => invoke<void>('remove_pack', { req: { name } }),
  startProxy: (req: { port: number; upstreamUrl: string; mode: Mode; pack: string | null }) =>
    invoke<ProxyStatus>('start_proxy', { req }),
  stopProxy: () => invoke<ProxyStatus>('stop_proxy'),
  killProxy: () => invoke<ProxyStatus>('kill_proxy'),
  resetKill: () => invoke<ProxyStatus>('reset_kill'),
  proxySnapshot: () => invoke<{ status: ProxyStatus; events: ProxyEvent[] }>('proxy_snapshot'),
  runRedteam: () => invoke<Scenario[]>('run_redteam'),
  verifyReceipts: (pubkeyHex: string) =>
    invoke<ReceiptVerdict | null>('verify_receipts', { req: { pubkeyHex } }),
  saveVpcUrl: (url: string | null) => invoke<Settings>('save_vpc_url', { req: { url } }),
  importEntitlement: () => invoke<Entitlement | null>('import_entitlement'),
  removeEntitlement: () => invoke<Entitlement>('remove_entitlement'),
  exportEvidence: () => invoke<string | null>('export_evidence'),
  previewWrap: () => invoke<string[] | null>('preview_wrap'),
};

/** Subscribe to a backend event; returns the cleanup function. */
export function subscribe<T>(event: string, handler: (payload: T) => void): () => void {
  const pending = listen<T>(event, (e) => handler(e.payload));
  return () => void pending.then((stop) => stop());
}
