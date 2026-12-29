#![forbid(unsafe_code)]

use caplane_receipts::pqc::describe_pqc_status;
use caplane_receipts::{
    parse_receipt_json, parse_receipt_v2_json, validate_trust_bundle, verify_chain,
    verify_chain_v2, verify_chain_with_checkpoint, verify_chain_with_checkpoint_v2,
    verify_with_trust_bundle, ChainCheckpoint, TrustBundle,
};
use caplane_scan::cbom::{generate_cbom, render_cbom_terminal};
use caplane_scan::fs_guard::{
    check_json_depth_bounded, read_file_bounded, write_output_utf8, DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_JSON_DEPTH,
};
use caplane_scan::model::{Result, ScanError, Severity, SkillVerdict};
use caplane_scan::scanner::{render_sarif, render_terminal, run_scan, ScanOptions};
use caplane_scan::self_test::run_self_test;
use caplane_scan::skill::{render_skill_terminal, verify_skill_file};
use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn usage() -> &'static str {
    "Khaquon Scan (caplane-scan) — Offline-first MCP/Agent Security Scanner\n\
\n\
Usage:\n\
  caplane-scan scan <path> [--format terminal|json|sarif] [--fail-on low|medium|high|critical]\n\
                           [--advisory-db <osv.json>] [--max-files <n>] [--max-file-bytes <n>]\n\
                           [--exclude-tests-docs] [--strict-unicode] [--output <file>]\n\
                           [--online-osv]\n\
  caplane-scan cbom <path> [--format json|terminal] [--output <file>]\n\
  caplane-scan git-diff [<repo>] [--staged | --stdin] [--fail-on <severity>]\n\
  caplane-scan report <path> --out <dir> [--receipts <log> --session <id> --pubkey <hex>] [--redteam <json>]\n\
  caplane-scan verify-skill <file> [--format terminal|json] [--output <file>]\n\
  caplane-scan verify-receipts <receipts.jsonl> [--v2] [--pubkey <hex>] [--genesis <str>]\n\
                               [--checkpoint <file>] [--trust-bundle <file>] [--session <id>]\n\
                               [--at-unix-ms <ms>]\n\
  caplane-scan pqc-status\n\
  caplane-scan self-test\n\
\n\
Exit codes: 0 = OK, 1 = findings/fail verdict above threshold, 2 = usage/io/verification error.\n"
}

fn set_once(slot: &mut Option<String>, flag: &str, value: String) -> Result<()> {
    if slot.is_some() {
        return Err(ScanError::Usage(format!("duplicate option: {flag}")));
    }
    *slot = Some(value);
    Ok(())
}

fn cmd_scan(args: &[String]) -> Result<i32> {
    let Some(target) = args.first() else {
        return Err(ScanError::Usage("scan requires <path>".into()));
    };
    let mut format: Option<String> = None;
    let mut fail_on: Option<String> = None;
    let mut advisory_db: Option<String> = None;
    let mut max_files: Option<String> = None;
    let mut max_file_bytes: Option<String> = None;
    let mut output: Option<String> = None;
    let mut online_osv = false;
    let mut strict_unicode = false;
    let mut exclude_tests_docs = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--online-osv" => {
                if online_osv {
                    return Err(ScanError::Usage("duplicate option: --online-osv".into()));
                }
                online_osv = true;
                i += 1;
            }
            "--strict-unicode" => {
                if strict_unicode {
                    return Err(ScanError::Usage(
                        "duplicate option: --strict-unicode".into(),
                    ));
                }
                strict_unicode = true;
                i += 1;
            }
            "--exclude-tests-docs" => {
                if exclude_tests_docs {
                    return Err(ScanError::Usage(
                        "duplicate option: --exclude-tests-docs".into(),
                    ));
                }
                exclude_tests_docs = true;
                i += 1;
            }
            flag @ ("--format" | "--fail-on" | "--advisory-db" | "--max-files"
            | "--max-file-bytes" | "--output") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| ScanError::Usage(format!("missing value for {flag}")))?
                    .clone();
                match flag {
                    "--format" => set_once(&mut format, flag, val)?,
                    "--fail-on" => set_once(&mut fail_on, flag, val)?,
                    "--advisory-db" => set_once(&mut advisory_db, flag, val)?,
                    "--max-files" => set_once(&mut max_files, flag, val)?,
                    "--max-file-bytes" => set_once(&mut max_file_bytes, flag, val)?,
                    "--output" => set_once(&mut output, flag, val)?,
                    _ => {}
                }
                i += 2;
            }
            other => return Err(ScanError::Usage(format!("unknown option: {other}"))),
        }
    }

    if online_osv {
        return Err(ScanError::Offline(
            "--online-osv is disabled in this offline-only build; pass --advisory-db <osv.json>"
                .into(),
        ));
    }

    let fmt = format.unwrap_or_else(|| "terminal".into());
    let threshold = match fail_on {
        Some(s) => Some(Severity::parse_strict(&s)?),
        None => None,
    };
    let max_files_n = match max_files {
        Some(s) => s
            .parse::<usize>()
            .map_err(|_| ScanError::Usage("invalid --max-files".into()))?,
        None => DEFAULT_MAX_FILES,
    };
    let max_file_bytes_n = match max_file_bytes {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| ScanError::Usage("invalid --max-file-bytes".into()))?,
        None => DEFAULT_MAX_FILE_BYTES,
    };

    let report = run_scan(&ScanOptions {
        target: PathBuf::from(target),
        advisory_db: advisory_db.map(PathBuf::from),
        max_files: max_files_n.clamp(1, 100_000),
        max_file_bytes: max_file_bytes_n.clamp(1024, 64 * 1024 * 1024),
        strict_unicode,
        exclude_tests_docs,
        ..Default::default()
    })?;

    let rendered = match fmt.as_str() {
        "terminal" => render_terminal(&report),
        "json" => {
            serde_json::to_string_pretty(&report).map_err(|e| ScanError::Parse(e.to_string()))?
        }
        "sarif" => render_sarif(&report)?,
        _ => {
            return Err(ScanError::Usage(format!(
                "invalid --format: {fmt} (expected terminal|json|sarif)"
            )))
        }
    };
    write_output_utf8(output.as_deref(), &rendered)?;

    if let Some(min) = threshold {
        if report.has_at_or_above(min) {
            return Ok(1);
        }
    }
    Ok(0)
}

fn cmd_cbom(args: &[String]) -> Result<i32> {
    let Some(target) = args.first() else {
        return Err(ScanError::Usage("cbom requires <path>".into()));
    };
    let mut format: Option<String> = None;
    let mut output: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            flag @ ("--format" | "--output") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| ScanError::Usage(format!("missing value for {flag}")))?
                    .clone();
                match flag {
                    "--format" => set_once(&mut format, flag, val)?,
                    "--output" => set_once(&mut output, flag, val)?,
                    _ => {}
                }
                i += 2;
            }
            other => return Err(ScanError::Usage(format!("unknown option: {other}"))),
        }
    }
    let doc = generate_cbom(Path::new(target))?;
    let fmt = format.unwrap_or_else(|| "json".into());
    let rendered = match fmt.as_str() {
        "json" => {
            serde_json::to_string_pretty(&doc).map_err(|e| ScanError::Parse(e.to_string()))?
        }
        "terminal" => render_cbom_terminal(&doc),
        _ => {
            return Err(ScanError::Usage(format!(
                "invalid --format: {fmt} (expected json|terminal)"
            )))
        }
    };
    write_output_utf8(output.as_deref(), &rendered)?;
    Ok(0)
}

fn cmd_verify_skill(args: &[String]) -> Result<i32> {
    let Some(file) = args.first() else {
        return Err(ScanError::Usage("verify-skill requires <file>".into()));
    };
    let mut format: Option<String> = None;
    let mut output: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            flag @ ("--format" | "--output") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| ScanError::Usage(format!("missing value for {flag}")))?
                    .clone();
                match flag {
                    "--format" => set_once(&mut format, flag, val)?,
                    "--output" => set_once(&mut output, flag, val)?,
                    _ => {}
                }
                i += 2;
            }
            other => return Err(ScanError::Usage(format!("unknown option: {other}"))),
        }
    }
    let report = verify_skill_file(Path::new(file))?;
    let fmt = format.unwrap_or_else(|| "terminal".into());
    let rendered = match fmt.as_str() {
        "terminal" => render_skill_terminal(&report),
        "json" => {
            serde_json::to_string_pretty(&report).map_err(|e| ScanError::Parse(e.to_string()))?
        }
        _ => {
            return Err(ScanError::Usage(format!(
                "invalid --format: {fmt} (expected terminal|json)"
            )))
        }
    };
    write_output_utf8(output.as_deref(), &rendered)?;
    if report.verdict == SkillVerdict::Fail {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn cmd_verify_receipts(args: &[String]) -> Result<i32> {
    let Some(receipts_path) = args.first() else {
        return Err(ScanError::Usage(
            "verify-receipts requires <receipts.jsonl>".into(),
        ));
    };
    let mut v2 = false;
    let mut pubkey: Option<String> = None;
    let mut genesis: Option<String> = None;
    let mut checkpoint: Option<String> = None;
    let mut trust_bundle: Option<String> = None;
    let mut session: Option<String> = None;
    let mut at_unix_ms: Option<u64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--v2" => {
                if v2 {
                    return Err(ScanError::Usage("duplicate option: --v2".into()));
                }
                v2 = true;
                i += 1;
            }
            flag @ ("--pubkey" | "--genesis" | "--checkpoint" | "--trust-bundle" | "--session"
            | "--at-unix-ms") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| ScanError::Usage(format!("missing value for {flag}")))?
                    .clone();
                match flag {
                    "--pubkey" => set_once(&mut pubkey, flag, val)?,
                    "--genesis" => set_once(&mut genesis, flag, val)?,
                    "--checkpoint" => set_once(&mut checkpoint, flag, val)?,
                    "--trust-bundle" => set_once(&mut trust_bundle, flag, val)?,
                    "--session" => set_once(&mut session, flag, val)?,
                    "--at-unix-ms" => {
                        if at_unix_ms.is_some() {
                            return Err(ScanError::Usage("duplicate option: --at-unix-ms".into()));
                        }
                        if val.is_empty()
                            || !val.bytes().all(|b| b.is_ascii_digit())
                            || (val.len() > 1 && val.starts_with('0'))
                        {
                            return Err(ScanError::Usage("invalid --at-unix-ms".into()));
                        }
                        let parsed = val
                            .parse::<u64>()
                            .map_err(|_| ScanError::Usage("invalid --at-unix-ms".into()))?;
                        if parsed == 0 {
                            return Err(ScanError::Usage("--at-unix-ms must be positive".into()));
                        }
                        at_unix_ms = Some(parsed);
                    }
                    _ => {}
                }
                i += 2;
            }
            other => return Err(ScanError::Usage(format!("unknown option: {other}"))),
        }
    }

    if !v2 && (trust_bundle.is_some() || session.is_some() || at_unix_ms.is_some()) {
        return Err(ScanError::Usage(
            "--trust-bundle, --session and --at-unix-ms require --v2".into(),
        ));
    }
    if pubkey.as_deref() == Some("") {
        return Err(ScanError::Usage("--pubkey cannot be empty".into()));
    }
    let genesis = genesis.unwrap_or_else(|| "GENESIS".into());
    let raw = read_file_bounded(Path::new(receipts_path), 4 * 1024 * 1024)?;
    let docs: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if docs.is_empty() {
        return Err(ScanError::Parse("no receipts in input".into()));
    }
    let cp = match checkpoint {
        Some(p) => {
            let s = read_file_bounded(Path::new(&p), 4 * 1024 * 1024)?;
            check_json_depth_bounded(&s, DEFAULT_MAX_JSON_DEPTH)?;
            Some(
                serde_json::from_str::<ChainCheckpoint>(&s)
                    .map_err(|e| ScanError::Parse(format!("bad checkpoint: {e}")))?,
            )
        }
        None => None,
    };

    if v2 {
        let session =
            session.ok_or_else(|| ScanError::Usage("--session required for v2".into()))?;
        let now_ms: u64 = match at_unix_ms {
            Some(ms) => ms,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| ScanError::Io(e.to_string()))?
                .as_millis()
                .try_into()
                .map_err(|_| ScanError::Io("system clock out of range".into()))?,
        };
        let receipts = docs
            .iter()
            .map(|s| parse_receipt_v2_json(s))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| ScanError::Parse(e.to_string()))?;
        let bundle = match trust_bundle {
            Some(p) => {
                let s = read_file_bounded(Path::new(&p), 4 * 1024 * 1024)?;
                check_json_depth_bounded(&s, DEFAULT_MAX_JSON_DEPTH)?;
                let b: TrustBundle = serde_json::from_str(&s)
                    .map_err(|e| ScanError::Parse(format!("bad trust bundle: {e}")))?;
                validate_trust_bundle(&b).map_err(|e| ScanError::Parse(e.to_string()))?;
                for r in &receipts {
                    verify_with_trust_bundle(r, &b, now_ms)
                        .map_err(|e| ScanError::Parse(e.to_string()))?;
                }
                Some(b)
            }
            None => None,
        };
        let expected_pk = match pubkey {
            Some(pk) => pk,
            None => {
                let b = bundle
                    .as_ref()
                    .ok_or_else(|| ScanError::Usage("require --pubkey or --trust-bundle".into()))?;
                let first = receipts
                    .first()
                    .ok_or_else(|| ScanError::Parse("no receipts".into()))?;
                b.keys
                    .iter()
                    .find(|k| k.key_id == first.key_id)
                    .map(|k| k.pubkey_hex.clone())
                    .ok_or_else(|| ScanError::Parse("signer key_id absent from bundle".into()))?
            }
        };
        match cp {
            Some(c) => {
                verify_chain_with_checkpoint_v2(&receipts, &expected_pk, &genesis, &session, &c)
            }
            None => verify_chain_v2(&receipts, &expected_pk, &genesis, &session),
        }
        .map_err(|e| ScanError::Parse(e.to_string()))?;
        println!("v2 OK: {} receipts", receipts.len());
        return Ok(0);
    }

    let pk = pubkey.ok_or_else(|| ScanError::Usage("v1 verification requires --pubkey".into()))?;
    let receipts = docs
        .iter()
        .map(|s| parse_receipt_json(s))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ScanError::Parse(e.to_string()))?;
    match cp {
        Some(c) => verify_chain_with_checkpoint(&receipts, &pk, &genesis, &c),
        None => verify_chain(&receipts, &pk, &genesis),
    }
    .map_err(|e| ScanError::Parse(e.to_string()))?;
    println!("v1 OK: {} receipts", receipts.len());
    Ok(0)
}

/// `git-diff [<repo>] [--staged | --stdin] [--fail-on <severity>]`
fn cmd_git_diff(args: &[String]) -> Result<i32> {
    let (mut repo, mut staged, mut stdin) = (None, false, false);
    let mut fail_on = "high".to_string();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--staged" => staged = true,
            "--stdin" => stdin = true,
            "--fail-on" => fail_on = rest.next().cloned().unwrap_or_default(),
            other if repo.is_none() && !other.starts_with('-') => repo = Some(other.to_string()),
            other => return Err(ScanError::Usage(format!("unknown option: {other}"))),
        }
    }
    let threshold = match fail_on.as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return Err(ScanError::Usage("invalid --fail-on".into())),
    };
    let report = if stdin {
        let mut diff = String::new();
        std::io::Read::read_to_string(
            &mut std::io::Read::take(std::io::stdin(), (8 << 20) + 1),
            &mut diff,
        )
        .map_err(|e| ScanError::Io(e.to_string()))?;
        if diff.len() > 8 << 20 {
            return Err(ScanError::Usage("diff on stdin exceeds 8 MiB".into()));
        }
        caplane_scan::gitdiff::scan_diff_text(&diff)?
    } else {
        let repo = repo.unwrap_or_else(|| ".".into());
        caplane_scan::gitdiff::scan_repo(Path::new(&repo), staged)?
    };
    for f in &report.findings {
        println!(
            "[{:?}] {} {}:{} {}",
            f.severity, f.rule_id, f.file, f.line, f.title
        );
    }
    for reason in &report.skipped_reasons {
        println!("NOT checked: {reason}");
    }
    println!("{} finding(s) in the change", report.findings.len());
    Ok(i32::from(report.has_at_or_above(threshold)))
}

fn dispatch(raw: &[String]) -> Result<i32> {
    if raw.is_empty() || (raw.len() == 1 && (raw[0] == "--help" || raw[0] == "-h")) {
        print!("{}", usage());
        return Ok(0);
    }
    match raw[0].as_str() {
        "scan" => cmd_scan(&raw[1..]),
        "cbom" => cmd_cbom(&raw[1..]),
        "git-diff" => cmd_git_diff(&raw[1..]),
        "report" => caplane_scan::report::run_cli(&raw[1..]),
        "verify-skill" => cmd_verify_skill(&raw[1..]),
        "verify-receipts" => cmd_verify_receipts(&raw[1..]),
        "pqc-status" => {
            if raw.len() != 1 {
                return Err(ScanError::Usage("pqc-status takes no arguments".into()));
            }
            let st = describe_pqc_status();
            let rendered =
                serde_json::to_string_pretty(&st).map_err(|e| ScanError::Parse(e.to_string()))?;
            println!("{rendered}");
            Ok(0)
        }
        "self-test" => {
            if raw.len() != 1 {
                return Err(ScanError::Usage("self-test takes no arguments".into()));
            }
            println!("{}", run_self_test()?);
            Ok(0)
        }
        other => Err(ScanError::Usage(format!("unknown subcommand: {other}"))),
    }
}

fn main() {
    let raw: Vec<String> = env::args().skip(1).collect();
    match dispatch(&raw) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }
}
