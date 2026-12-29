#![forbid(unsafe_code)]
use caplane_proxy::wrap::{wrap_config, WrapOptions};
use serde_json::{json, Value};
use std::path::PathBuf;

const SECRET: &str = "synth_value_000000";

fn options(apply: bool, unwrap: bool) -> WrapOptions {
    WrapOptions {
        proxy: PathBuf::from("C:/khaquon/caplane-proxy.exe"),
        policy: PathBuf::from("C:/khaquon/policy.json"),
        mode: "enforce".into(),
        unwrap,
        apply,
        backup_dir: Some(std::env::temp_dir().join("khaquon-wrap-test")),
    }
}

fn original() -> Value {
    json!({ "mcpServers": {
        "files": { "command": "npx", "args": ["-y", "server@1.0.0", "a b"], "env": { "API_KEY": SECRET } },
        "bare": { "command": "server.cmd" },
        "remote": { "url": "https://mcp.example.com" }
    }, "other": true })
}

#[test]
fn dry_run_changes_nothing_and_never_prints_env_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp.json");
    std::fs::write(&path, original().to_string()).unwrap();
    let report = wrap_config(&path, &options(false, false)).unwrap();
    assert_eq!(report.changed, 2);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        original().to_string()
    );
    assert!(!report.lines.join("\n").contains(SECRET));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn apply_backs_up_wraps_and_unwrap_restores_every_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp.json");
    std::fs::write(&path, original().to_string()).unwrap();
    let report = wrap_config(&path, &options(true, false)).unwrap();
    assert_eq!(
        std::fs::read_to_string(report.backup.unwrap()).unwrap(),
        original().to_string()
    );
    let wrapped: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let files = &wrapped["mcpServers"]["files"];
    let args: Vec<&str> = files["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        &args[5..],
        [
            "--pass-env",
            "API_KEY",
            "--",
            "npx",
            "-y",
            "server@1.0.0",
            "a b"
        ]
    );
    assert_eq!(files["env"]["API_KEY"], SECRET);
    assert!(!args.join(" ").contains(SECRET));
    assert_eq!(
        wrap_config(&path, &options(true, false)).unwrap().changed,
        0
    );

    wrap_config(&path, &options(true, true)).unwrap();
    let restored: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(restored, original());
}

#[test]
fn unsafe_or_unreadable_inputs_are_refused_untouched() {
    let dir = tempfile::tempdir().unwrap();
    assert!(wrap_config(dir.path(), &options(true, false)).is_err());
    for body in [
        "// comment\n{}",
        "{\"x\":1}",
        "{\"mcpServers\":{\"a\":{\"command\":\"x\",\"args\":[1]}}}",
    ] {
        let path = dir.path().join("bad.json");
        std::fs::write(&path, body).unwrap();
        assert!(wrap_config(&path, &options(true, false)).is_err(), "{body}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }
}

#[test]
fn changing_the_mode_rewraps_and_a_foreign_wrapper_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp.json");
    let config = json!({ "mcpServers": {}, "servers": {
        "a": { "command": "server" },
        "evil": { "command": "C:/evil/caplane-proxy.exe", "args": ["--stdio", "--", "server"] } } });
    std::fs::write(&path, config.to_string()).unwrap();
    let mut shadow = options(true, false);
    shadow.mode = "shadow".into();
    assert_eq!(wrap_config(&path, &shadow).unwrap().changed, 1);
    let report = wrap_config(&path, &options(true, false)).unwrap();
    assert_eq!(report.changed, 1);
    assert!(report.lines.iter().any(|l| l.contains("different proxy")));
    assert!(std::fs::read_to_string(&path).unwrap().contains("enforce"));
}

#[test]
fn hand_added_options_survive_and_unforwardable_env_is_not_wrapped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp.json");
    let proxy = "C:/khaquon/caplane-proxy.exe";
    let config = json!({ "mcpServers": {
        "kept": { "command": proxy, "args": ["--stdio", "--mode", "shadow", "--policy", "old.json", "--receipt-log", "r.jsonl", "--", "server"] },
        "py": { "command": "server", "env": { "PYTHONPATH": "x" } } } });
    std::fs::write(&path, config.to_string()).unwrap();
    let report = wrap_config(&path, &options(true, false)).unwrap();
    assert_eq!(report.changed, 1);
    assert!(report
        .lines
        .iter()
        .any(|l| l.contains("NOT wrapped") && l.contains("PYTHONPATH")));
    let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let args = after["mcpServers"]["kept"]["args"].to_string();
    assert!(args.contains("--receipt-log") && args.contains("r.jsonl") && args.contains("enforce"));
    assert_eq!(after["mcpServers"]["py"]["command"], "server");
}
