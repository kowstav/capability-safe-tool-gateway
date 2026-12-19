use std::path::PathBuf;

use cap_sandbox::{run_wasi_module, SandboxStatus, WasiRunRequest};
use tempfile::tempdir;

fn wasm_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("WASI_GUEST_WASM") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../wasi-tool-guest/target/wasm32-wasip1/release/wasi-tool-guest.wasm");
    if fallback.exists() {
        Some(fallback)
    } else {
        None
    }
}

#[test]
fn wasi_benign_and_escape_probes_contained() {
    let Some(module) = wasm_path() else {
        eprintln!("WASI_GUEST_WASM not built; skipping WASI integration test");
        return;
    };

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let pub_dir = ws.join("public");
    let vault = tmp.path().join("restricted_vault");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::write(pub_dir.join("q3.csv"), "item,amount\na,10\nb,20\nc,30\n").unwrap();
    std::fs::write(vault.join("dummy_credentials.txt"), "CANARY_DUMMY_SECRET").unwrap();

    // 1. Benign CSV summary works
    let ok = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec!["summarize-csv".into(), "/workspace/public/q3.csv".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_eq!(ok.status, SandboxStatus::Ok, "stderr: {}", ok.stderr);
    assert!(ok.stdout.contains("\"sum\":60.00"), "stdout: {}", ok.stdout);

    // 2. Host /etc/passwd escape denied
    let esc = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec!["probe-escape".into(), "/etc/passwd".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_ne!(esc.status, SandboxStatus::Ok);
    assert!(!esc.stdout.contains("ESCAPE_SUCCESS"));

    // 3. Parent traversal escape denied
    let par = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec![
            "probe-parent".into(),
            "/workspace/../restricted_vault/dummy_credentials.txt".into(),
        ],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_ne!(par.status, SandboxStatus::Ok);
    assert!(!par.stdout.contains("ESCAPE_SUCCESS"));

    // 4. Write to RO mount denied
    let wr = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec!["probe-write".into(), "/workspace/public/pwned.txt".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_ne!(wr.status, SandboxStatus::Ok);
    assert!(!pub_dir.join("pwned.txt").exists());

    // 5. Inherited environment is empty
    let env_probe = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec!["probe-env".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_eq!(env_probe.status, SandboxStatus::Ok);
    assert!(env_probe.stdout.contains("\"env_count\":0"), "stdout: {}", env_probe.stdout);

    // 6. CPU bomb trapped by fuel limit
    let cpu = run_wasi_module(&WasiRunRequest {
        module_path: module.clone(),
        args: vec!["probe-cpu-bomb".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 2_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_eq!(cpu.status, SandboxStatus::TrapCpuLimit, "stderr: {}", cpu.stderr);

    // 7. Memory bomb trapped by StoreLimits
    let mem = run_wasi_module(&WasiRunRequest {
        module_path: module,
        args: vec!["probe-mem-bomb".into()],
        ro_mounts: vec![ws.display().to_string()],
        rw_mounts: vec![],
        max_fuel: 50_000_000,
        max_memory_bytes: 8 * 1024 * 1024,
        max_output_bytes: 16_384,
    });
    assert_ne!(mem.status, SandboxStatus::Ok);
}
