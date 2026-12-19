use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap};
use wasmtime_wasi::pipe::MemoryOutputPipe;
use wasmtime_wasi::preview1::{add_to_linker_sync, WasiP1Ctx};
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtxBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    Ok,
    NonZeroExit,
    TrapCpuLimit,
    TrapMemoryLimit,
    PermissionDenied,
    RuntimeError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxOutcome {
    pub status: SandboxStatus,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub backend: String,
    pub duration_us: u64,
    pub fuel_consumed: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct WasiRunRequest {
    pub module_path: std::path::PathBuf,
    pub args: Vec<String>,
    pub ro_mounts: Vec<String>,
    pub rw_mounts: Vec<String>,
    pub max_fuel: u64,
    pub max_memory_bytes: usize,
    pub max_output_bytes: usize,
}

struct HostState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

pub fn run_wasi_module(req: &WasiRunRequest) -> SandboxOutcome {
    let start = Instant::now();
    if !req.module_path.exists() {
        return SandboxOutcome {
            status: SandboxStatus::RuntimeError,
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("wasm module not found: {}", req.module_path.display()),
            backend: "wasmtime_wasi_p1".into(),
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        };
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = match Engine::new(&config) {
        Ok(e) => e,
        Err(err) => {
            return SandboxOutcome {
                status: SandboxStatus::RuntimeError,
                exit_code: -1,
                stdout: String::new(),
                stderr: err.to_string(),
                backend: "wasmtime_wasi_p1".into(),
                duration_us: start.elapsed().as_micros() as u64,
                fuel_consumed: None,
            };
        }
    };

    let module = match Module::from_file(&engine, &req.module_path) {
        Ok(m) => m,
        Err(err) => {
            return SandboxOutcome {
                status: SandboxStatus::RuntimeError,
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("failed to load wasm module: {err}"),
                backend: "wasmtime_wasi_p1".into(),
                duration_us: start.elapsed().as_micros() as u64,
                fuel_consumed: None,
            };
        }
    };

    let stdout_pipe = MemoryOutputPipe::new(req.max_output_bytes);
    let stderr_pipe = MemoryOutputPipe::new(req.max_output_bytes);

    let mut builder = WasiCtxBuilder::new();
    builder.stdout(stdout_pipe.clone());
    builder.stderr(stderr_pipe.clone());
    // Intentionally zero inherited env vars, zero sockets, zero host cwd.
    builder.arg(
        req.module_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("guest.wasm"),
    );
    for arg in &req.args {
        builder.arg(arg);
    }

    for (idx, ro) in req.ro_mounts.iter().enumerate() {
        let p = Path::new(ro);
        if p.is_dir() {
            let guest_dir = if idx == 0 {
                "/workspace".to_string()
            } else {
                format!("/ro_{idx}")
            };
            if let Err(err) =
                builder.preopened_dir(p, guest_dir, DirPerms::READ, FilePerms::READ)
            {
                return SandboxOutcome {
                    status: SandboxStatus::PermissionDenied,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("failed to preopen ro mount '{ro}': {err}"),
                    backend: "wasmtime_wasi_p1".into(),
                    duration_us: start.elapsed().as_micros() as u64,
                    fuel_consumed: None,
                };
            }
        }
    }

    for (idx, rw) in req.rw_mounts.iter().enumerate() {
        let p = Path::new(rw);
        if p.is_dir() {
            let guest_dir = if idx == 0 {
                "/output".to_string()
            } else {
                format!("/rw_{idx}")
            };
            if let Err(err) =
                builder.preopened_dir(p, guest_dir, DirPerms::all(), FilePerms::all())
            {
                return SandboxOutcome {
                    status: SandboxStatus::PermissionDenied,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("failed to preopen rw mount '{rw}': {err}"),
                    backend: "wasmtime_wasi_p1".into(),
                    duration_us: start.elapsed().as_micros() as u64,
                    fuel_consumed: None,
                };
            }
        }
    }

    let limits = StoreLimitsBuilder::new()
        .memory_size(req.max_memory_bytes)
        .instances(1)
        .tables(4)
        .build();
    let host = HostState {
        wasi: builder.build_p1(),
        limits,
    };

    let mut store = Store::new(&engine, host);
    store.limiter(|h| &mut h.limits);
    if let Err(err) = store.set_fuel(req.max_fuel) {
        return SandboxOutcome {
            status: SandboxStatus::RuntimeError,
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("set_fuel failed: {err}"),
            backend: "wasmtime_wasi_p1".into(),
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        };
    }

    let mut linker: Linker<HostState> = Linker::new(&engine);
    if let Err(err) = add_to_linker_sync(&mut linker, |h| &mut h.wasi) {
        return SandboxOutcome {
            status: SandboxStatus::RuntimeError,
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("linker init failed: {err}"),
            backend: "wasmtime_wasi_p1".into(),
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        };
    }

    let instance = match linker.instantiate(&mut store, &module) {
        Ok(i) => i,
        Err(err) => {
            let status = if err.to_string().contains("memory") {
                SandboxStatus::TrapMemoryLimit
            } else {
                SandboxStatus::RuntimeError
            };
            return SandboxOutcome {
                status,
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("instantiate failed: {err}"),
                backend: "wasmtime_wasi_p1".into(),
                duration_us: start.elapsed().as_micros() as u64,
                fuel_consumed: None,
            };
        }
    };

    let func = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
        Ok(f) => f,
        Err(err) => {
            return SandboxOutcome {
                status: SandboxStatus::RuntimeError,
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("missing _start export: {err}"),
                backend: "wasmtime_wasi_p1".into(),
                duration_us: start.elapsed().as_micros() as u64,
                fuel_consumed: None,
            };
        }
    };

    let call_res = func.call(&mut store, ());
    let fuel_consumed = store.get_fuel().ok().map(|rem| req.max_fuel.saturating_sub(rem));
    let stdout = String::from_utf8_lossy(&stdout_pipe.contents()).to_string();
    let stderr = String::from_utf8_lossy(&stderr_pipe.contents()).to_string();
    let duration_us = start.elapsed().as_micros() as u64;

    match call_res {
        Ok(()) => SandboxOutcome {
            status: SandboxStatus::Ok,
            exit_code: 0,
            stdout,
            stderr,
            backend: "wasmtime_wasi_p1".into(),
            duration_us,
            fuel_consumed,
        },
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<wasmtime_wasi::I32Exit>() {
                let status = if exit.0 == 0 {
                    SandboxStatus::Ok
                } else {
                    SandboxStatus::NonZeroExit
                };
                return SandboxOutcome {
                    status,
                    exit_code: exit.0,
                    stdout,
                    stderr,
                    backend: "wasmtime_wasi_p1".into(),
                    duration_us,
                    fuel_consumed,
                };
            }
            if let Some(trap) = err.downcast_ref::<Trap>() {
                if *trap == Trap::OutOfFuel {
                    return SandboxOutcome {
                        status: SandboxStatus::TrapCpuLimit,
                        exit_code: -1,
                        stdout,
                        stderr: format!("WASI fuel limit ({}) exhausted", req.max_fuel),
                        backend: "wasmtime_wasi_p1".into(),
                        duration_us,
                        fuel_consumed,
                    };
                }
            }
            let msg = err.to_string();
            let status = if msg.to_ascii_lowercase().contains("fuel") {
                SandboxStatus::TrapCpuLimit
            } else if msg.to_ascii_lowercase().contains("memory")
                || msg.to_ascii_lowercase().contains("oom")
                || msg.to_ascii_lowercase().contains("allocation")
            {
                SandboxStatus::TrapMemoryLimit
            } else {
                SandboxStatus::RuntimeError
            };
            let combined_stderr = if stderr.is_empty() {
                msg
            } else {
                format!("{stderr}\n{msg}")
            };
            SandboxOutcome {
                status,
                exit_code: -1,
                stdout,
                stderr: combined_stderr,
                backend: "wasmtime_wasi_p1".into(),
                duration_us,
                fuel_consumed,
            }
        }
    }
}
