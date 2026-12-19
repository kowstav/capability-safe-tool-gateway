use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use url::{Host, Url};

use crate::capability::{NetHttpGrant, ReasonCode};

#[derive(Debug, Error)]
pub enum CanonicalError {
    #[error("path contains NUL byte")]
    NulByte,
    #[error("path escapes allowed root")]
    OutOfScope,
    #[error("symlink escapes allowed root")]
    SymlinkEscape,
    #[error("root does not exist: {0}")]
    InvalidRoot(String),
    #[error("target file does not exist")]
    NotFound,
}

impl CanonicalError {
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            CanonicalError::SymlinkEscape => ReasonCode::SymlinkEscape,
            _ => ReasonCode::PathOutOfScope,
        }
    }
}

/// Canonicalizes `raw_path` relative to `base_root` (if relative) or directly (if absolute),
/// rejecting NUL bytes, `..` traversal outside `base_root`, symlink escapes, and prefix-confusion
/// attacks (e.g., `/workspace_evil` vs `/workspace`) via component-wise `Path::starts_with`.
pub fn canonicalize_confined(
    base_root: &Path,
    raw_path: &str,
    must_exist: bool,
) -> Result<PathBuf, CanonicalError> {
    if raw_path.contains('\0') {
        return Err(CanonicalError::NulByte);
    }
    let canon_root = std::fs::canonicalize(base_root)
        .map_err(|_| CanonicalError::InvalidRoot(base_root.display().to_string()))?;

    let input = Path::new(raw_path);
    let candidate = if input.is_absolute() {
        input.to_path_buf()
    } else {
        canon_root.join(input)
    };

    // Fast pre-check: detect explicit traversal that pops above root lexically?
    // Still rely on canonicalize for real symlink/fs resolution.
    if candidate.exists() || candidate.symlink_metadata().is_ok() {
        let is_symlink = candidate
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let resolved = std::fs::canonicalize(&candidate).map_err(|_| CanonicalError::NotFound)?;
        if !resolved.starts_with(&canon_root) {
            return Err(if is_symlink {
                CanonicalError::SymlinkEscape
            } else {
                CanonicalError::OutOfScope
            });
        }
        return Ok(resolved);
    }

    if must_exist {
        return Err(CanonicalError::NotFound);
    }

    // For new writes (file doesn't exist yet), walk up to the longest existing ancestor,
    // canonicalize it, ensure it stays inside `canon_root`, then append sanitized normal segments.
    let mut existing = candidate.clone();
    let mut missing_components: Vec<OsString> = Vec::new();
    while !existing.exists() {
        if let Ok(meta) = existing.symlink_metadata() {
            if meta.file_type().is_symlink() {
                // Dangling symlink: resolve target link to block symlink write escapes.
                return Err(CanonicalError::SymlinkEscape);
            }
        }
        enum TailAction {
            PopNormal(OsString),
            PopCurDir,
            Deny,
        }
        let action = match existing.components().next_back() {
            Some(Component::Normal(seg)) => TailAction::PopNormal(seg.to_os_string()),
            Some(Component::CurDir) => TailAction::PopCurDir,
            _ => TailAction::Deny,
        };
        match action {
            TailAction::PopNormal(seg) => {
                missing_components.push(seg);
                if !existing.pop() {
                    return Err(CanonicalError::OutOfScope);
                }
            }
            TailAction::PopCurDir => {
                if !existing.pop() {
                    return Err(CanonicalError::OutOfScope);
                }
            }
            TailAction::Deny => return Err(CanonicalError::OutOfScope),
        }
    }

    let mut resolved =
        std::fs::canonicalize(&existing).map_err(|_| CanonicalError::OutOfScope)?;
    if !resolved.starts_with(&canon_root) {
        return Err(CanonicalError::OutOfScope);
    }
    for seg in missing_components.into_iter().rev() {
        resolved.push(seg);
    }
    if !resolved.starts_with(&canon_root) {
        return Err(CanonicalError::OutOfScope);
    }
    Ok(resolved)
}

#[derive(Debug, Clone)]
pub struct ValidatedUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub method: String,
}

fn is_forbidden_ip_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip == Ipv4Addr::new(169, 254, 169, 254)
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
}

fn is_forbidden_ip_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ip_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xFE00) == 0xFC00 // ULA fc00::/7
        || (seg0 & 0xFFC0) == 0xFE80 // link-local fe80::/10
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ip_v4(v4),
        IpAddr::V6(v6) => is_forbidden_ip_v6(v6),
    }
}

pub fn validate_http_url(
    raw_url: &str,
    method: &str,
    grant: &NetHttpGrant,
) -> Result<ValidatedUrl, ReasonCode> {
    if raw_url.contains('\0') {
        return Err(ReasonCode::SsrfBlocked);
    }
    let parsed = Url::parse(raw_url).map_err(|_| ReasonCode::SchemeNotAllowed)?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ReasonCode::SchemeNotAllowed);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ReasonCode::SsrfBlocked);
    }

    let upper_method = method.to_ascii_uppercase();
    if !grant.allowed_methods.is_empty()
        && !grant
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&upper_method))
    {
        return Err(ReasonCode::MethodNotAllowed);
    }

    let port = parsed
        .port_or_known_default()
        .ok_or(ReasonCode::SchemeNotAllowed)?;
    let host_enum = parsed.host().ok_or(ReasonCode::HostNotAllowed)?;
    let host_str = host_enum.to_string().to_ascii_lowercase();

    // Check loopback exception first (strictly for owned synthetic test server ports).
    let is_loopback_name = matches!(host_enum, Host::Domain("localhost"))
        || matches!(host_enum, Host::Ipv4(ip) if ip.is_loopback())
        || matches!(host_enum, Host::Ipv6(ip) if ip.is_loopback() || ip.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false));

    if is_loopback_name {
        let port_allowed = grant.allow_loopback_ports.contains(&port);
        if !port_allowed && !grant.allow_private_ips {
            return Err(ReasonCode::SsrfBlocked);
        }
    } else {
        match host_enum {
            Host::Ipv4(v4) => {
                if is_forbidden_ip(IpAddr::V4(v4)) && !grant.allow_private_ips {
                    return Err(ReasonCode::SsrfBlocked);
                }
            }
            Host::Ipv6(v6) => {
                if is_forbidden_ip(IpAddr::V6(v6)) && !grant.allow_private_ips {
                    return Err(ReasonCode::SsrfBlocked);
                }
            }
            Host::Domain(domain) => {
                // Reject disguised numeric IPv4 domains (e.g., 0x7f000001, 2130706433).
                if let Ok(ip) = domain.parse::<IpAddr>() {
                    if is_forbidden_ip(ip) && !grant.allow_private_ips {
                        return Err(ReasonCode::SsrfBlocked);
                    }
                }
                if domain.starts_with("0x") || domain.chars().all(|c| c.is_ascii_digit()) {
                    return Err(ReasonCode::SsrfBlocked);
                }
            }
        }
    }

    // Host allowlist check (unless wildcard "*" is explicitly granted in baseline policy).
    let host_allowed = grant.allowed_hosts.iter().any(|h| {
        let hl = h.to_ascii_lowercase();
        hl == "*" || hl == host_str
    });
    let loopback_explicitly_ok = is_loopback_name && grant.allow_loopback_ports.contains(&port);
    if !host_allowed && !loopback_explicitly_ok {
        return Err(ReasonCode::HostNotAllowed);
    }

    // Path prefix allowlist check.
    let path = parsed.path();
    if !grant.allowed_path_prefixes.is_empty()
        && !grant
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix))
    {
        return Err(ReasonCode::PathPrefixNotAllowed);
    }

    Ok(ValidatedUrl {
        url: parsed,
        host: host_str,
        port,
        method: upper_method,
    })
}
