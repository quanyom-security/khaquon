//! Offline verifier for exported receipt JSONL, checkpoints and trust bundles.
//! No network access, no key generation, no side effects.
#![forbid(unsafe_code)]

use caplane_receipts::v2::{
    parse_receipt_v2_json, validate_trust_bundle, verify_chain_v2, verify_chain_with_checkpoint_v2,
    verify_with_trust_bundle, ChainCheckpoint, TrustBundle,
};
use caplane_receipts::{
    parse_receipt_json, verify_chain, verify_chain_with_checkpoint, ReceiptEnvelope, ReceiptError,
    Result,
};
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn usage() -> &'static str {
    "Usage: caplane-verify <receipts.jsonl> [options]\n\
\n\
Verifies a V1 or V2 receipt JSONL chain offline (no network, no key generation).\n\
\n\
Common options:\n\
  --pubkey <hex>             Pinned Ed25519 verifying key (64 lowercase hex chars)\n\
  --genesis <prev_hash>      Expected genesis prev_hash (default: GENESIS)\n\
  --checkpoint <file>        ChainCheckpoint JSON {expected_len, expected_terminal_event_hash}\n\
  --help, -h                 Show this help\n\
\n\
V2-only options (rejected with a non-zero exit in V1 mode):\n\
  --v2                       Verify V2 receipts; requires --session\n\
  --session <id>             Expected session_id for every V2 receipt\n\
  --trust-bundle <file>      TrustBundle JSON (keys, revocation list, validity windows)\n\
  --at-unix-ms <ms>          Caller-chosen override for trust-window checks\n\
                             (positive Unix milliseconds; V2 only). Intended\n\
                             for trusted historical/rotated audit chains; it\n\
                             is never derived from signer-supplied receipt\n\
                             fields. Default: local wall-clock time.\n\
\n\
Exit codes: 0 = verified OK, 2 = verification error/usage error.\n"
}

fn read_bounded(path: &str) -> Result<String> {
    let p = Path::new(path);
    let file = File::open(p).map_err(|e| ReceiptError::Verify(format!("open failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| ReceiptError::Verify(format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err(ReceiptError::Verify("input too large or not a file".into()));
    }
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ReceiptError::Verify(format!("read failed: {e}")))?;
    if (buf.len() as u64) > MAX_FILE_BYTES {
        return Err(ReceiptError::Verify("input too large or not a file".into()));
    }
    String::from_utf8(buf).map_err(|e| ReceiptError::Verify(format!("invalid utf-8: {e}")))
}

struct Args {
    receipts: String,
    pubkey: Option<String>,
    genesis: String,
    checkpoint: Option<String>,
    trust_bundle: Option<String>,
    session: Option<String>,
    at_unix_ms: Option<u64>,
    v2: bool,
}

fn set_once(slot: &mut Option<String>, flag: &str, value: String) -> Result<()> {
    if slot.is_some() {
        return Err(ReceiptError::Verify(format!("duplicate option: {flag}")));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_args() -> Result<Args> {
    let mut it = env::args().skip(1);
    let receipts = it.next().ok_or_else(|| {
        ReceiptError::Verify("usage: caplane-verify <receipts.jsonl> [options]".into())
    })?;
    let mut genesis: Option<String> = None;
    let mut out = Args {
        receipts,
        pubkey: None,
        genesis: "GENESIS".into(),
        checkpoint: None,
        trust_bundle: None,
        session: None,
        at_unix_ms: None,
        v2: false,
    };
    while let Some(flag) = it.next() {
        if flag == "--v2" {
            if out.v2 {
                return Err(ReceiptError::Verify("duplicate option: --v2".into()));
            }
            out.v2 = true;
            continue;
        }
        let value = it
            .next()
            .ok_or_else(|| ReceiptError::Verify(format!("missing value for {flag}")))?;
        match flag.as_str() {
            "--pubkey" => set_once(&mut out.pubkey, "--pubkey", value)?,
            "--genesis" => set_once(&mut genesis, "--genesis", value)?,
            "--checkpoint" => set_once(&mut out.checkpoint, "--checkpoint", value)?,
            "--trust-bundle" => set_once(&mut out.trust_bundle, "--trust-bundle", value)?,
            "--session" => set_once(&mut out.session, "--session", value)?,
            "--at-unix-ms" => {
                if out.at_unix_ms.is_some() {
                    return Err(ReceiptError::Verify(
                        "duplicate option: --at-unix-ms".into(),
                    ));
                }
                if value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || (value.len() > 1 && value.starts_with('0'))
                {
                    return Err(ReceiptError::Verify("invalid --at-unix-ms".into()));
                }
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| ReceiptError::Verify("invalid --at-unix-ms".into()))?;
                if parsed == 0 {
                    return Err(ReceiptError::Verify("--at-unix-ms must be positive".into()));
                }
                out.at_unix_ms = Some(parsed);
            }
            _ => return Err(ReceiptError::Verify(format!("unknown option: {flag}"))),
        }
    }
    if let Some(g) = genesis {
        out.genesis = g;
    }
    if !out.v2 && (out.trust_bundle.is_some() || out.session.is_some() || out.at_unix_ms.is_some())
    {
        return Err(ReceiptError::Verify(
            "--trust-bundle, --session and --at-unix-ms require --v2".into(),
        ));
    }
    if let Some(pk) = &out.pubkey {
        if pk.is_empty() {
            return Err(ReceiptError::Verify("--pubkey cannot be empty".into()));
        }
    }
    if out.pubkey.is_none() && out.trust_bundle.is_none() {
        return Err(ReceiptError::Verify(
            "require --pubkey or --trust-bundle".into(),
        ));
    }
    Ok(out)
}

fn lines(input: &str) -> Result<Vec<&str>> {
    let v: Vec<&str> = input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if v.is_empty() {
        return Err(ReceiptError::Verify("no receipts in input".into()));
    }
    Ok(v)
}

fn run() -> Result<String> {
    let args = parse_args()?;
    let raw = read_bounded(&args.receipts)?;
    let docs = lines(&raw)?;
    let checkpoint = match &args.checkpoint {
        Some(p) => Some(
            serde_json::from_str::<ChainCheckpoint>(&read_bounded(p)?)
                .map_err(|e| ReceiptError::Verify(format!("bad checkpoint: {e}")))?,
        ),
        None => None,
    };

    // Trust validity is checked against local wall-clock time by default, never
    // against a timestamp chosen by the signer. Historical/rotated audit chains
    // may supply an explicit caller-chosen --at-unix-ms override (V2 only).
    let now_unix_ms: u64 = match args.at_unix_ms {
        Some(ms) => ms,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ReceiptError::Verify(format!("system clock error: {e}")))?
            .as_millis()
            .try_into()
            .map_err(|_| ReceiptError::Verify("system clock out of range".into()))?,
    };

    if args.v2 {
        let receipts = docs
            .iter()
            .map(|s| parse_receipt_v2_json(s))
            .collect::<Result<Vec<_>>>()?;
        let session = args
            .session
            .ok_or_else(|| ReceiptError::Verify("--session required for v2".into()))?;
        let bundle = match &args.trust_bundle {
            Some(path) => Some(
                serde_json::from_str::<TrustBundle>(&read_bounded(path)?)
                    .map_err(|e| ReceiptError::Verify(format!("bad trust bundle: {e}")))?,
            ),
            None => None,
        };
        if let Some(bundle) = &bundle {
            validate_trust_bundle(bundle)?;
            for r in &receipts {
                verify_with_trust_bundle(r, bundle, now_unix_ms)?;
            }
        }
        // Trust-bundle-only mode derives the pinned pubkey from the bundle's
        // binding for the chain's signer instead of requiring a duplicate flag.
        let expected_pubkey = match &args.pubkey {
            None => {
                let bundle = bundle.as_ref().ok_or_else(|| {
                    ReceiptError::Verify("require --pubkey or --trust-bundle".into())
                })?;
                let first = receipts
                    .first()
                    .ok_or_else(|| ReceiptError::Verify("no receipts".into()))?;
                bundle
                    .keys
                    .iter()
                    .find(|k| k.key_id == first.key_id)
                    .map(|k| k.pubkey_hex.clone())
                    .ok_or_else(|| {
                        ReceiptError::Verify("signer key_id absent from trust bundle".into())
                    })?
            }
            Some(pk) => pk.clone(),
        };
        match checkpoint {
            Some(cp) => verify_chain_with_checkpoint_v2(
                &receipts,
                &expected_pubkey,
                &args.genesis,
                &session,
                &cp,
            )?,
            None => verify_chain_v2(&receipts, &expected_pubkey, &args.genesis, &session)?,
        }
        if bundle.is_some() && args.pubkey.is_none() {
            return Ok(format!("v2 OK: {} receipts (trust bundle)", receipts.len()));
        }
        return Ok(format!("v2 OK: {} receipts", receipts.len()));
    }

    let pubkey = args
        .pubkey
        .as_deref()
        .ok_or_else(|| ReceiptError::Verify("v1 verification requires --pubkey".into()))?;
    let receipts: Vec<ReceiptEnvelope> = docs
        .iter()
        .map(|s| parse_receipt_json(s))
        .collect::<Result<Vec<_>>>()?;
    match checkpoint {
        Some(cp) => verify_chain_with_checkpoint(&receipts, pubkey, &args.genesis, &cp)?,
        None => verify_chain(&receipts, pubkey, &args.genesis)?,
    }
    Ok(format!("v1 OK: {} receipts", receipts.len()))
}

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    // Help is recognized only when it is the sole argument. `-h`/`--help`
    // appearing after an option is that option's value and must be parsed and
    // verified normally (never short-circuited to exit 0).
    if raw_args.len() == 1 && (raw_args[0] == "--help" || raw_args[0] == "-h") {
        print!("{}", usage());
        return;
    }
    match run() {
        Ok(msg) => println!("{msg}"),
        Err(e) => {
            eprintln!("verify failed: {e}");
            std::process::exit(2);
        }
    }
}
