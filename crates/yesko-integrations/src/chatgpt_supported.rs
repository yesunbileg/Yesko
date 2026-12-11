//! Supported OpenAI Responses API transport; not the private ChatGPT web API.
//! The caller owns durable jobs, authorization, storage and request deduplication.

use reqwest::blocking::Client;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

const ENDPOINT: &str = "https://api.openai.com/v1/responses";
const MAX_PROMPT: usize = 68_000;
const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// Explicit model selection; no model discovery or ChatGPT web-session reuse.
pub struct Turn<'a> {
    pub model: &'a str,
    pub prompt: &'a str,
    pub timeout_s: u64,
    pub previous_response_id: Option<&'a str>,
    /// Opt in to API-side persistence. Required for response-ID continuation.
    pub store: bool,
}

/// No automatic replay, even when submission outcome is unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Submission {
    NotAttempted,
    Unknown,
    ResponseReceived,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultKind {
    InvalidParams,
    AuthenticationRequired,
    PermissionDenied,
    RateLimited,
    NetworkError,
    Timeout,
    RemoteError,
    OutputLimit,
    InvalidResponse,
    Incomplete,
}

/// Contains no raw response, credentials, prompt, or transport error details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    pub kind: FaultKind,
    pub submission: Submission,
}

impl Fault {
    fn new(kind: FaultKind, submission: Submission) -> Self {
        Self { kind, submission }
    }
}

/// Explicit output fields; Debug is redacted to avoid logging text.
pub struct Answer {
    pub response_id: String,
    pub text: String,
}

// Redacted Debug is required for Result::unwrap_err in tests and callers.
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Answer { [redacted] }")
    }
}

/// A native HTTPS client restricted to the official Responses endpoint.
/// Never accepts browser cookies, captured sessions, or challenge tokens.
pub struct Provider {
    client: Client,
    authorization: HeaderValue,
}

impl Provider {
    pub fn new(api_key: &str) -> Result<Self, Fault> {
        let invalid = || Fault::new(FaultKind::AuthenticationRequired, Submission::NotAttempted);
        if api_key.is_empty()
            || api_key.len() > 4096
            || !api_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(invalid());
        }
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {api_key}")).map_err(|_| invalid())?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .map_err(|_| Fault::new(FaultKind::NetworkError, Submission::NotAttempted))?;
        Ok(Self {
            client,
            authorization,
        })
    }

    /// One synchronous non-streaming POST; no retry or remote cancel semantics.
    pub fn run(&self, turn: Turn<'_>) -> Result<Answer, Fault> {
        execute(turn, |body, timeout| {
            let body = serde_json::to_vec(body).map_err(|_| FaultKind::InvalidParams)?;
            let response = self
                .client
                .post(ENDPOINT)
                .header(AUTHORIZATION, self.authorization.clone())
                .header(CONTENT_TYPE, "application/json")
                .timeout(timeout)
                .body(body)
                .send()
                .map_err(|err| {
                    if err.is_timeout() {
                        FaultKind::Timeout
                    } else {
                        FaultKind::NetworkError
                    }
                })?;
            let status = response.status().as_u16();
            if !(200..300).contains(&status) {
                // No raw error body is read, returned or persisted.
                return Ok((status, Vec::new()));
            }
            if response
                .content_length()
                .is_some_and(|n| n > MAX_RESPONSE as u64)
            {
                return Err(FaultKind::OutputLimit);
            }
            let mut bytes = Vec::new();
            response
                .take((MAX_RESPONSE + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|err| match err.kind() {
                    std::io::ErrorKind::TimedOut => FaultKind::Timeout,
                    _ => FaultKind::NetworkError,
                })?;
            Ok((status, bytes))
        })
    }
}

fn valid_response_id(id: &str) -> bool {
    id.starts_with("resp_")
        && id.len() > 5
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn execute<F>(turn: Turn<'_>, post: F) -> Result<Answer, Fault>
where
    F: FnOnce(&Value, Duration) -> Result<(u16, Vec<u8>), FaultKind>,
{
    if turn.model.is_empty()
        || turn.model.len() > 256
        || !turn.model.bytes().all(|b| b.is_ascii_graphic())
        || turn.prompt.trim().is_empty()
        || turn.prompt.len() > MAX_PROMPT
        || turn.prompt.contains('\0')
        || !(1..=3600).contains(&turn.timeout_s)
        || turn
            .previous_response_id
            .is_some_and(|id| !turn.store || !valid_response_id(id))
    {
        return Err(Fault::new(
            FaultKind::InvalidParams,
            Submission::NotAttempted,
        ));
    }
    let mut body =
        json!({"model": turn.model, "input": turn.prompt, "stream": false, "store": turn.store});
    if let Some(id) = turn.previous_response_id {
        body["previous_response_id"] = json!(id);
    }
    let (status, bytes) = post(&body, Duration::from_secs(turn.timeout_s))
        .map_err(|kind| Fault::new(kind, Submission::Unknown))?;
    let kind = match status {
        200..=299 => None,
        401 => Some(FaultKind::AuthenticationRequired),
        403 => Some(FaultKind::PermissionDenied),
        429 => Some(FaultKind::RateLimited),
        _ => Some(FaultKind::RemoteError),
    };
    if let Some(kind) = kind {
        return Err(Fault::new(kind, Submission::Unknown));
    }
    let received = |kind| Fault::new(kind, Submission::ResponseReceived);
    if bytes.len() > MAX_RESPONSE {
        return Err(received(FaultKind::OutputLimit));
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| received(FaultKind::InvalidResponse))?;
    let id = value["id"]
        .as_str()
        .filter(|id| valid_response_id(id))
        .ok_or_else(|| received(FaultKind::InvalidResponse))?;
    if value["status"].as_str() != Some("completed") {
        return Err(received(FaultKind::Incomplete));
    }
    let output = value["output"]
        .as_array()
        .ok_or_else(|| received(FaultKind::InvalidResponse))?;
    let mut parts = Vec::new();
    for item in output {
        if item["type"] != "message" || item["role"] != "assistant" || item["status"] != "completed"
        {
            continue;
        }
        let content = item["content"]
            .as_array()
            .ok_or_else(|| received(FaultKind::InvalidResponse))?;
        for part in content {
            if part["type"] == "output_text" {
                let text = part["text"]
                    .as_str()
                    .ok_or_else(|| received(FaultKind::InvalidResponse))?;
                if !text.is_empty() {
                    parts.push(text);
                }
            }
        }
    }
    if parts.is_empty() {
        return Err(received(FaultKind::Incomplete));
    }
    Ok(Answer {
        response_id: id.to_owned(),
        text: parts.join("\n"),
    })
}

#[cfg(test)]
mod tests;
