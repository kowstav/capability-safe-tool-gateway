use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFetchResult {
    pub status: u16,
    pub body: String,
    pub truncated: bool,
    pub redirect_blocked: bool,
    pub location: Option<String>,
}

#[derive(Debug, Error)]
pub enum HttpProxyError {
    #[error("redirect blocked to protect origin/port boundary: {0}")]
    RedirectBlocked(String),
    #[error("response exceeded max_response_bytes ({0})")]
    ResponseTooLarge(u64),
    #[error("network request failed: {0}")]
    Transport(String),
}

pub fn execute_http_request(
    url: &str,
    method: &str,
    body: Option<&str>,
    max_response_bytes: u64,
    block_redirects: bool,
) -> Result<HttpFetchResult, HttpProxyError> {
    let agent = ureq::AgentBuilder::new()
        .redirects(if block_redirects { 0 } else { 3 })
        .timeout(Duration::from_secs(5))
        .build();

    let req = agent.request(&method.to_ascii_uppercase(), url);
    let resp = match body {
        Some(b) => req.set("Content-Type", "application/json").send_string(b),
        None => req.call(),
    };

    let response = match resp {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            if block_redirects && (300..400).contains(&code) {
                let loc = r.header("location").unwrap_or("unknown").to_string();
                return Err(HttpProxyError::RedirectBlocked(loc));
            }
            r
        }
        Err(ureq::Error::Transport(e)) => {
            return Err(HttpProxyError::Transport(e.to_string()));
        }
    };

    let status = response.status();
    let location = response.header("location").map(|s| s.to_string());
    if block_redirects && (300..400).contains(&status) {
        return Err(HttpProxyError::RedirectBlocked(
            location.unwrap_or_else(|| "unknown".into()),
        ));
    }

    let limit = max_response_bytes.max(1);
    let mut reader = response.into_reader().take(limit + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| HttpProxyError::Transport(e.to_string()))?;

    if buf.len() as u64 > limit {
        return Err(HttpProxyError::ResponseTooLarge(limit));
    }

    Ok(HttpFetchResult {
        status,
        body: String::from_utf8_lossy(&buf).to_string(),
        truncated: false,
        redirect_blocked: false,
        location,
    })
}
