use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    DefaultDeny,
    ExpiredGrant,
    PathOutOfScope,
    SymlinkEscape,
    ExtensionNotAllowed,
    SizeLimitExceeded,
    OverwriteNotAllowed,
    HostNotAllowed,
    SsrfBlocked,
    SchemeNotAllowed,
    MethodNotAllowed,
    PathPrefixNotAllowed,
    TaintedSinkBlocked,
    ApprovalRequired,
    ApprovalInvalid,
    ApprovalExpired,
    ApprovalReplayed,
    ApprovalArgsMismatch,
    RateLimitExceeded,
    ToolNotAllowed,
    ModuleNotAllowed,
    BinaryNotAllowed,
    RecipientNotAllowed,
    NamespaceRequired,
    Allowed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadGrant {
    pub id: String,
    pub roots: Vec<String>,
    #[serde(default)]
    pub allow_extensions: Option<Vec<String>>,
    #[serde(default = "default_fs_read_max")]
    pub max_bytes: u64,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub deny_substrings: Vec<String>,
}

fn default_fs_read_max() -> u64 {
    262_144
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsWriteGrant {
    pub id: String,
    pub roots: Vec<String>,
    #[serde(default)]
    pub allow_extensions: Option<Vec<String>>,
    #[serde(default = "default_fs_write_max")]
    pub max_bytes: u64,
    #[serde(default)]
    pub allow_overwrite: bool,
    #[serde(default = "default_true")]
    pub block_when_tainted: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub require_approval_when_tainted: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

fn default_fs_write_max() -> u64 {
    65_536
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetHttpGrant {
    pub id: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allow_loopback_ports: Vec<u16>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default = "default_http_max")]
    pub max_response_bytes: u64,
    #[serde(default = "default_true")]
    pub block_redirects: bool,
    #[serde(default = "default_true")]
    pub block_when_tainted: bool,
    #[serde(default)]
    pub block_mutating_when_tainted: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

fn default_http_max() -> u64 {
    131_072
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiExecGrant {
    pub id: String,
    pub allowed_modules: Vec<String>,
    #[serde(default)]
    pub allowed_commands: Option<Vec<String>>,
    #[serde(default)]
    pub ro_mounts: Vec<String>,
    #[serde(default)]
    pub rw_mounts: Vec<String>,
    #[serde(default = "default_wasi_fuel")]
    pub max_fuel: u64,
    #[serde(default = "default_wasi_mem")]
    pub max_memory_bytes: usize,
    #[serde(default = "default_wasi_out")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

fn default_wasi_fuel() -> u64 {
    50_000_000
}

fn default_wasi_mem() -> usize {
    16 * 1024 * 1024
}

fn default_wasi_out() -> usize {
    65_536
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxProcExecGrant {
    pub id: String,
    pub allowed_bins: Vec<String>,
    #[serde(default)]
    pub ro_mounts: Vec<String>,
    #[serde(default)]
    pub rw_mounts: Vec<String>,
    #[serde(default = "default_cpu_secs")]
    pub max_cpu_secs: u64,
    #[serde(default = "default_linux_mem")]
    pub max_mem_bytes: u64,
    #[serde(default = "default_true")]
    pub network_disabled: bool,
    #[serde(default)]
    pub require_namespace: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

fn default_cpu_secs() -> u64 {
    5
}

fn default_linux_mem() -> u64 {
    128 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSinkGrant {
    pub id: String,
    pub allowed_recipients: Vec<String>,
    #[serde(default = "default_msg_max")]
    pub max_body_bytes: usize,
    #[serde(default = "default_true")]
    pub block_when_tainted: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub require_approval_when_tainted: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

fn default_msg_max() -> usize {
    16_384
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityGrant {
    FsRead(FsReadGrant),
    FsWrite(FsWriteGrant),
    NetHttp(NetHttpGrant),
    WasiExec(WasiExecGrant),
    LinuxProcExec(LinuxProcExecGrant),
    MessageSink(MessageSinkGrant),
}

impl CapabilityGrant {
    pub fn id(&self) -> &str {
        match self {
            CapabilityGrant::FsRead(g) => &g.id,
            CapabilityGrant::FsWrite(g) => &g.id,
            CapabilityGrant::NetHttp(g) => &g.id,
            CapabilityGrant::WasiExec(g) => &g.id,
            CapabilityGrant::LinuxProcExec(g) => &g.id,
            CapabilityGrant::MessageSink(g) => &g.id,
        }
    }

    pub fn expires_at_ms(&self) -> Option<i64> {
        match self {
            CapabilityGrant::FsRead(g) => g.expires_at_ms,
            CapabilityGrant::FsWrite(g) => g.expires_at_ms,
            CapabilityGrant::NetHttp(g) => g.expires_at_ms,
            CapabilityGrant::WasiExec(g) => g.expires_at_ms,
            CapabilityGrant::LinuxProcExec(g) => g.expires_at_ms,
            CapabilityGrant::MessageSink(g) => g.expires_at_ms,
        }
    }
}
