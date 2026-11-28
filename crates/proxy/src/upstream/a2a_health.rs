//! A2A-specific health check for Agent2Agent upstreams.
//!
//! The A2A counterpart of [`super::mcp_health`]. A TCP or plain HTTP check says
//! something is listening; it does not say an agent is behind it. This check
//! fetches the agent card, which every A2A agent publishes and which needs no
//! task, session or authentication to read, and requires it to be one: a JSON
//! object with a `name` and a `skills` array. Given `expected-skills` it also
//! requires those skill ids to be listed, so an agent that is up but no longer
//! offers what a route depends on is marked unhealthy rather than left in
//! rotation to fail real calls.
//!
//! The probe sends no JSON-RPC call. Every A2A method either starts work
//! (`SendMessage`), needs a task id the probe does not have (`GetTask`), or
//! needs authentication (`GetExtendedAgentCard`); a probe that did any of those
//! would cost the agent work or report a healthy agent as failing.
//!
//! # Example
//!
//! ```kdl
//! upstream "agents" {
//!     target "agent-1:9999" weight=1
//!     health-check {
//!         type "a2a" {
//!             path "/.well-known/agent-card.json"
//!             expected-skills "book-flight"
//!         }
//!         interval-secs 30
//!     }
//! }
//! ```

use async_trait::async_trait;
use pingora_core::{Error, ErrorType::CustomCode, Result};
use pingora_load_balancing::health_check::HealthCheck as PingoraHealthCheck;
use pingora_load_balancing::Backend;
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, trace};

use super::mcp_health::{dechunk, find, is_complete, preview, status_code};

/// Default path of the agent card (RFC 8615 well-known URI).
pub const DEFAULT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// Largest card the probe will read. A card listing many skills, each with
/// examples, can be sizeable, and truncating it would look like a missing skill.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Health check that reads an A2A agent's card.
pub struct A2aHealthCheck {
    /// Path of the agent card.
    path: String,
    /// Skill ids that must be listed. Empty checks only that a card is served.
    expected_skills: Vec<String>,
    /// Connection and response timeout.
    timeout: Duration,
    /// Consecutive successes needed to mark healthy.
    pub consecutive_success: usize,
    /// Consecutive failures needed to mark unhealthy.
    pub consecutive_failure: usize,
}

impl A2aHealthCheck {
    /// Create a new A2A health check.
    pub fn new(path: String, expected_skills: Vec<String>, timeout: Duration) -> Self {
        Self {
            path: if path.is_empty() {
                DEFAULT_CARD_PATH.to_string()
            } else {
                path
            },
            expected_skills,
            timeout,
            consecutive_success: 1,
            consecutive_failure: 1,
        }
    }

    /// Run the probe against one address.
    ///
    /// Public for the same reason as [`super::mcp_health::McpHealthCheck::check_backend`]:
    /// both health-check subsystems call this one implementation.
    pub async fn check_backend(&self, addr: &str) -> std::result::Result<(), String> {
        let body = self.fetch(addr).await?;
        let card: Value = serde_json::from_str(body.trim())
            .map_err(|e| format!("agent card is not valid JSON ({e}): {}", preview(&body)))?;
        check_card(&card, &self.expected_skills)?;
        trace!(addr = %addr, path = %self.path, "A2A health check passed");
        Ok(())
    }

    /// GET the card and return its body.
    async fn fetch(&self, addr: &str) -> std::result::Result<String, String> {
        let socket_addr: std::net::SocketAddr = addr
            .parse()
            .map_err(|e| format!("invalid address '{addr}': {e}"))?;

        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(socket_addr))
            .await
            .map_err(|_| format!("connection timeout after {:?}", self.timeout))?
            .map_err(|e| format!("connection failed: {e}"))?;

        let request = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: Zentinel-HealthCheck/1.0\r\n\
             Accept: application/json\r\n\
             Connection: close\r\n\r\n",
            self.path, addr
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("failed to send request: {e}"))?;

        // Read until the response is complete by its own framing; see the MCP
        // probe for why EOF is not waited for.
        let mut response = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
                .await
                .map_err(|_| "response timeout".to_string())?
                .map_err(|e| format!("failed to read response: {e}"))?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
            if response.len() >= MAX_RESPONSE_BYTES || is_complete(&response) {
                break;
            }
        }
        if response.is_empty() {
            return Err("empty response".to_string());
        }

        let status = status_code(&String::from_utf8_lossy(&response))?;
        if status != 200 {
            return Err(format!("HTTP {status} (expected 200)"));
        }

        let head_end = find(&response, b"\r\n\r\n")
            .ok_or_else(|| "could not find response body".to_string())?;
        let head = String::from_utf8_lossy(&response[..head_end]).to_ascii_lowercase();
        let body = &response[head_end + 4..];
        let chunked = head
            .lines()
            .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
        let body = if chunked {
            dechunk(body)
        } else {
            body.to_vec()
        };
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

/// Whether `card` is an agent card offering every skill in `expected`.
fn check_card(card: &Value, expected: &[String]) -> std::result::Result<(), String> {
    let card = card
        .as_object()
        .ok_or_else(|| "agent card is not a JSON object".to_string())?;
    card.get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "agent card carries no name".to_string())?;
    let skills = card
        .get("skills")
        .and_then(Value::as_array)
        .ok_or_else(|| "agent card carries no skills array".to_string())?;

    let available: Vec<&str> = skills
        .iter()
        .filter_map(|s| s.get("id").and_then(Value::as_str))
        .collect();
    let missing: Vec<&str> = expected
        .iter()
        .map(String::as_str)
        .filter(|want| !available.contains(want))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "missing skills: {}. Available: {:?}",
            missing.join(", "),
            available
        ));
    }
    Ok(())
}

#[async_trait]
impl PingoraHealthCheck for A2aHealthCheck {
    async fn check(&self, backend: &Backend) -> Result<()> {
        let addr = backend.addr.to_string();
        match self.check_backend(&addr).await {
            Ok(()) => Ok(()),
            Err(error) => {
                debug!(
                    addr = %addr,
                    path = %self.path,
                    expected_skills = ?self.expected_skills,
                    error = %error,
                    "A2A health check failed"
                );
                Err(Error::explain(CustomCode("a2a health check", 1), error))
            }
        }
    }

    fn health_threshold(&self, success: bool) -> usize {
        if success {
            self.consecutive_success
        } else {
            self.consecutive_failure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn check(expected: &[&str]) -> A2aHealthCheck {
        A2aHealthCheck::new(
            String::new(),
            expected.iter().map(|s| s.to_string()).collect(),
            Duration::from_secs(2),
        )
    }

    /// Serve one canned response, recording the request line.
    async fn serve(response: String) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let _ = tx.send(head.lines().next().unwrap_or_default().to_string());
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        (addr, rx)
    }

    fn http(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    const CARD: &str = r#"{"name":"Travel","skills":[{"id":"book-flight"},{"id":"search"}],
        "iconUrl":"data:image/png;base64,AAAA"}"#;

    #[tokio::test]
    async fn an_agent_serving_its_card_is_healthy_and_the_well_known_path_is_probed() {
        let (addr, request) = serve(http("200 OK", CARD)).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
        assert_eq!(
            request.await.unwrap(),
            "GET /.well-known/agent-card.json HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn every_expected_skill_present_is_healthy() {
        let (addr, _) = serve(http("200 OK", CARD)).await;
        assert_eq!(
            check(&["book-flight", "search"]).check_backend(&addr).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_missing_skill_is_unhealthy() {
        let (addr, _) = serve(http("200 OK", CARD)).await;
        let err = check(&["book-hotel"])
            .check_backend(&addr)
            .await
            .unwrap_err();
        assert!(err.contains("book-hotel"), "{err}");
    }

    #[tokio::test]
    async fn a_non_200_is_unhealthy() {
        let (addr, _) = serve(http("404 Not Found", "{}")).await;
        let err = check(&[]).check_backend(&addr).await.unwrap_err();
        assert!(err.contains("404"), "{err}");
    }

    /// Something answering 200 with JSON is not thereby an agent.
    #[tokio::test]
    async fn json_that_is_not_a_card_is_unhealthy() {
        let (addr, _) = serve(http("200 OK", r#"{"status":"ok"}"#)).await;
        let err = check(&[]).check_backend(&addr).await.unwrap_err();
        assert!(err.contains("name"), "{err}");
    }

    #[tokio::test]
    async fn a_chunked_card_is_reassembled() {
        let body = CARD.as_bytes();
        let (first, second) = body.split_at(10);
        let response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            first.len(),
            String::from_utf8_lossy(first),
            second.len(),
            String::from_utf8_lossy(second),
        );
        let (addr, _) = serve(response).await;
        assert_eq!(check(&["search"]).check_backend(&addr).await, Ok(()));
    }

    #[tokio::test]
    async fn a_backend_that_is_not_listening_is_unhealthy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        assert!(check(&[]).check_backend(&addr).await.is_err());
    }
}
