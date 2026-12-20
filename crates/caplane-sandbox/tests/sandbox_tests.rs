#![forbid(unsafe_code)]

use caplane_sandbox::kvm::{FirecrackerBackend, FirecrackerConfig};
use caplane_sandbox::wasm::{WasmSandboxBackend, WasmSandboxConfig};
use caplane_sandbox::{
    enforce_min_isolation, IsolationLevel, SandboxBackend, SandboxError, SandboxRequest,
};

fn valid_req() -> SandboxRequest {
    SandboxRequest {
        program: "/usr/bin/echo".into(),
        args: vec!["hello".into()],
        wall_clock_ms: 5_000,
        memory_limit_bytes: 64 * 1024 * 1024,
        allow_egress_hosts: vec![],
    }
}

#[test]
fn request_validation_blocks_shells_hidden_unicode_and_metadata() {
    assert!(valid_req().validate().is_ok());

    for sh in [
        "/bin/sh",
        "/bin/sh/",
        "bash",
        "cmd.exe",
        "cmd.exe.",
        "sh ",
        "powershell.exe",
        "pwsh.exe",
        "env",
        "python3",
    ] {
        let mut r = valid_req();
        r.program = sh.into();
        assert!(
            r.validate().is_err(),
            "shell/trampoline must be rejected: {sh}"
        );
    }

    let mut ctrl_arg = valid_req();
    ctrl_arg.args = vec!["line1\nline2".into()];
    assert!(ctrl_arg.validate().is_err());

    let mut bad_arg = valid_req();
    bad_arg.args = vec!["ok\u{202E}bad".into()];
    assert!(bad_arg.validate().is_err());

    for bad_host in [
        "169.254.169.254",
        "0xA9FEA9FE",
        "2852039166",
        "0251.0376.0251.0376",
        "[::ffff:169.254.169.254]",
        "[64:ff9b::169.254.169.254]",
        "[fd00:ec2::254]",
        "metadata.google.internal.",
        "metadata.goog",
        "0.0.0.0",
        "*.com",
        " 169.254.169.254 ",
    ] {
        let mut bad_egress = valid_req();
        bad_egress.allow_egress_hosts = vec![bad_host.into()];
        assert!(
            bad_egress.validate().is_err(),
            "egress alias must be rejected: {bad_host}"
        );
    }
}

#[test]
fn wasm_config_forbids_ambient_capabilities_and_fails_closed() {
    let ok = WasmSandboxConfig::default();
    assert!(ok.validate().is_ok());

    let mut fs_bad = ok.clone();
    fs_bad.allow_ambient_fs = true;
    assert!(fs_bad.validate().is_err());

    let mut net_bad = ok.clone();
    net_bad.allow_ambient_net = true;
    assert!(net_bad.validate().is_err());

    let mut env_bad = ok.clone();
    env_bad.allow_ambient_env = true;
    assert!(env_bad.validate().is_err());

    let backend = WasmSandboxBackend::new(ok).unwrap();
    if !cfg!(feature = "wasm") {
        assert!(!backend.is_available());
        assert!(enforce_min_isolation(&backend, IsolationLevel::WasmCapability).is_err());
        assert!(matches!(
            backend.execute(&valid_req()),
            Err(SandboxError::Unavailable(_))
        ));
    }
}

#[test]
fn firecracker_config_enforces_hardened_defaults_and_fails_closed() {
    let ok = FirecrackerConfig::default();
    assert!(ok.validate().is_ok());

    let mut rw = ok.clone();
    rw.rootfs_read_only = false;
    assert!(rw.validate().is_err());

    let mut open_net = ok.clone();
    open_net.egress_default_deny = false;
    assert!(open_net.validate().is_err());

    let mut allow_meta = ok.clone();
    allow_meta.block_metadata_ip = false;
    assert!(allow_meta.validate().is_err());

    let mut trav = ok.clone();
    trav.kernel_image_path = "../evil/vmlinux".into();
    assert!(trav.validate().is_err());

    let mut wild = ok.clone();
    wild.egress_allowlist = vec!["*".into()];
    assert!(wild.validate().is_err());

    let backend = FirecrackerBackend::new(ok).unwrap();
    // Without VMM binary + kernel/rootfs artifacts, must fail closed (never downgrade)
    if !backend.is_available() {
        assert!(enforce_min_isolation(&backend, IsolationLevel::HardwareKvm).is_err());
        assert!(matches!(
            backend.execute(&valid_req()),
            Err(SandboxError::Unavailable(_))
        ));
    }
}

#[test]
fn isolation_gate_never_allows_silent_downgrade() {
    struct WeakBackend;
    impl SandboxBackend for WeakBackend {
        fn name(&self) -> &'static str {
            "weak-os"
        }
        fn isolation_level(&self) -> IsolationLevel {
            IsolationLevel::OsRestricted
        }
        fn is_available(&self) -> bool {
            true
        }
        fn execute(
            &self,
            _req: &SandboxRequest,
        ) -> caplane_sandbox::Result<caplane_sandbox::SandboxOutput> {
            Err(SandboxError::Unavailable("stub".into()))
        }
    }

    assert!(enforce_min_isolation(&WeakBackend, IsolationLevel::OsRestricted).is_ok());
    assert!(matches!(
        enforce_min_isolation(&WeakBackend, IsolationLevel::WasmCapability),
        Err(SandboxError::InsufficientIsolation { .. })
    ));
    assert!(matches!(
        enforce_min_isolation(&WeakBackend, IsolationLevel::HardwareKvm),
        Err(SandboxError::InsufficientIsolation { .. })
    ));
    assert!(enforce_min_isolation(&WeakBackend, IsolationLevel::NoneUnavailable).is_err());
}
