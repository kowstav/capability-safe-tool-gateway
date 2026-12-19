use std::path::Path;
use std::process::Command;
use std::time::Instant;

use crate::wasi_runner::{SandboxOutcome, SandboxStatus};

#[derive(Debug, Clone)]
pub struct LinuxRunRequest {
    pub bin: String,
    pub args: Vec<String>,
    pub ro_dir: String,
    pub rw_dir: Option<String>,
    pub max_cpu_secs: u64,
    pub max_mem_bytes: u64,
    pub max_output_bytes: usize,
    pub network_disabled: bool,
    pub require_namespace: bool,
}

#[cfg(target_os = "linux")]
fn probe_bwrap_netns() -> (bool, bool) {
    let bwrap_exists = Command::new("bwrap")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !bwrap_exists {
        return (false, false);
    }
    let test = Command::new("bwrap")
        .args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
            "--unshare-net",
            "--unshare-pid",
            "--die-with-parent",
            "/bin/true",
        ])
        .output();
    let netns_ok = test.map(|o| o.status.success()).unwrap_or(false);
    (true, netns_ok)
}

#[cfg(target_os = "linux")]
pub fn run_linux_sandboxed(req: &LinuxRunRequest) -> SandboxOutcome {
    use std::os::unix::process::CommandExt;

    let start = Instant::now();
    let (has_bwrap, netns_ok) = probe_bwrap_netns();
    let cpu = req.max_cpu_secs;
    let fsize = (req.max_output_bytes.max(65_536)) as u64;

    if req.require_namespace && !has_bwrap {
        return SandboxOutcome {
            status: SandboxStatus::PermissionDenied,
            exit_code: -1,
            stdout: String::new(),
            stderr: "linux namespace sandbox required but bubblewrap (bwrap) unavailable".into(),
            backend: "linux_bwrap_unavailable".into(),
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        };
    }

    let (mut cmd, backend) = if has_bwrap {
        let mut c = Command::new("bwrap");
        c.args([
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
        ]);
        if Path::new("/lib64").exists() {
            c.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        c.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
        c.args(["--ro-bind", &req.ro_dir, "/sandbox/in"]);
        if let Some(rw) = &req.rw_dir {
            c.args(["--bind", rw, "/sandbox/out"]);
        }
        c.args(["--chdir", "/sandbox/in"]);
        let be = if netns_ok && req.network_disabled {
            c.args(["--unshare-net", "--unshare-pid"]);
            "linux_bwrap_netns"
        } else {
            "linux_bwrap_mountns"
        };
        c.arg(&req.bin);
        for a in &req.args {
            c.arg(a);
        }
        (c, be.to_string())
    } else {
        let mut c = Command::new(&req.bin);
        c.current_dir(&req.ro_dir);
        for a in &req.args {
            c.arg(a);
        }
        (c, "linux_rlimit_prctl".to_string())
    };

    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("LC_ALL", "C");

    // Apply PR_SET_NO_NEW_PRIVS + rlimits in child before exec.
    unsafe {
        cmd.pre_exec(move || {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            let cpu_lim = libc::rlimit {
                rlim_cur: cpu,
                rlim_max: cpu,
            };
            libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim);
            let nofile_lim = libc::rlimit {
                rlim_cur: 32,
                rlim_max: 32,
            };
            libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_lim);
            let fsize_lim = libc::rlimit {
                rlim_cur: fsize,
                rlim_max: fsize,
            };
            libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_lim);
            Ok(())
        });
    }

    match cmd.output() {
        Ok(out) => {
            let mut stdout = String::from_utf8_lossy(&out.stdout).to_string();
            if stdout.len() > req.max_output_bytes {
                stdout.truncate(req.max_output_bytes);
            }
            let mut stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if stderr.len() > req.max_output_bytes {
                stderr.truncate(req.max_output_bytes);
            }
            let code = out.status.code().unwrap_or(-1);
            SandboxOutcome {
                status: if out.status.success() {
                    SandboxStatus::Ok
                } else {
                    SandboxStatus::NonZeroExit
                },
                exit_code: code,
                stdout,
                stderr,
                backend,
                duration_us: start.elapsed().as_micros() as u64,
                fuel_consumed: None,
            }
        }
        Err(err) => SandboxOutcome {
            status: SandboxStatus::RuntimeError,
            exit_code: -1,
            stdout: String::new(),
            stderr: err.to_string(),
            backend,
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        },
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_linux_sandboxed(req: &LinuxRunRequest) -> SandboxOutcome {
    let start = Instant::now();
    if req.require_namespace || !Path::new(&req.bin).exists() {
        return SandboxOutcome {
            status: SandboxStatus::PermissionDenied,
            exit_code: -1,
            stdout: String::new(),
            stderr: "linux namespace sandbox unavailable on non-Linux host".into(),
            backend: "host_rlimit_unavailable".into(),
            duration_us: start.elapsed().as_micros() as u64,
            fuel_consumed: None,
        };
    }
    SandboxOutcome {
        status: SandboxStatus::PermissionDenied,
        exit_code: -1,
        stdout: String::new(),
        stderr: "linux_exec requires Linux sandbox host".into(),
        backend: "host_rlimit_unavailable".into(),
        duration_us: start.elapsed().as_micros() as u64,
        fuel_consumed: None,
    }
}
