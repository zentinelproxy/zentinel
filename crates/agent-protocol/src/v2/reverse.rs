//! Reverse connection support for Agent Protocol v2.
//!
//! This module allows agents to connect to the proxy instead of the proxy
//! connecting to agents. This is useful for:
//!
//! - Agents behind NAT or firewalls
//! - Dynamic agent scaling (agents register on startup)
//! - Simpler agent deployment (no need to expose agent ports)
//!
//! # Protocol
//!
//! 1. Proxy starts a listener (UDS or TCP)
//! 2. Agent connects and sends a `RegistrationRequest`
//! 3. Proxy validates and responds with `RegistrationResponse`
//! 4. On success, the connection is added to the AgentPool
//! 5. The connection is used bidirectionally like a normal connection
//!
//! # Example
//!
//! ```ignore
//! use zentinel_agent_protocol::v2::{AgentPool, ReverseConnectionListener};
//!
//! let pool = AgentPool::new();
//! let listener = ReverseConnectionListener::bind_uds("/var/run/zentinel/agents.sock").await?;
//!
//! // Accept connections in background
//! listener.accept_loop(pool).await;
//! ```

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{debug, error, info, warn};

use crate::v2::client::FlowState;
use crate::v2::pending::{InFlight, PendingCalls, WaitError};
use crate::v2::pool::CHANNEL_BUFFER_SIZE;
use crate::v2::uds::{
    check_payload_size, read_message, write_message, MessageType, UdsCapabilities,
};
use crate::v2::{AgentCapabilities, AgentPool, PROTOCOL_VERSION_2};
use crate::{AgentProtocolError, AgentResponse};

/// Configuration for the reverse connection listener.
#[derive(Debug, Clone)]
pub struct ReverseConnectionConfig {
    /// Maximum number of pending connections in the accept queue
    pub backlog: u32,
    /// Timeout for the registration handshake
    pub handshake_timeout: Duration,
    /// Maximum number of connections per agent
    pub max_connections_per_agent: usize,
    /// Allowed agent IDs (empty = allow all)
    pub allowed_agents: HashSet<String>,
    /// Whether to require agent authentication.
    ///
    /// When true, [`Self::auth_tokens`] must be non-empty — binding fails
    /// otherwise, rather than accepting every connection. A registering agent
    /// must present a token in that set.
    pub require_auth: bool,
    /// Tokens accepted from registering agents.
    ///
    /// Only consulted when [`Self::require_auth`] is set. Compared in constant
    /// time: registration is a policy decision, and an attacker who can time
    /// it can otherwise recover the token a byte at a time.
    pub auth_tokens: HashSet<String>,
    /// Request timeout for accepted connections
    pub request_timeout: Duration,
}

impl Default for ReverseConnectionConfig {
    fn default() -> Self {
        Self {
            backlog: 128,
            handshake_timeout: Duration::from_secs(10),
            max_connections_per_agent: 4,
            allowed_agents: HashSet::new(),
            require_auth: false,
            auth_tokens: HashSet::new(),
            request_timeout: Duration::from_secs(30),
        }
    }
}

/// Registration request sent by agent when connecting to proxy.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegistrationRequest {
    /// Protocol version the agent supports
    pub protocol_version: u32,
    /// Agent's unique identifier
    pub agent_id: String,
    /// Agent capabilities
    pub capabilities: UdsCapabilities,
    /// Optional authentication token
    pub auth_token: Option<String>,
    /// Optional metadata
    pub metadata: Option<serde_json::Value>,
}

/// Registration response sent by proxy to agent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegistrationResponse {
    /// Whether registration was successful
    pub success: bool,
    /// Error message if registration failed
    pub error: Option<String>,
    /// Proxy identifier
    pub proxy_id: String,
    /// Proxy version
    pub proxy_version: String,
    /// Assigned connection ID (for debugging)
    pub connection_id: String,
}

/// Listener for reverse agent connections over Unix Domain Socket.
pub struct ReverseConnectionListener {
    listener: UnixListener,
    config: ReverseConnectionConfig,
    socket_path: String,
}

impl ReverseConnectionListener {
    /// Bind to a Unix Domain Socket path.
    pub async fn bind_uds(
        path: impl AsRef<Path>,
        config: ReverseConnectionConfig,
    ) -> Result<Self, AgentProtocolError> {
        let path = path.as_ref();
        let socket_path = path.to_string_lossy().to_string();

        // A listener that requires authentication but has no tokens to check
        // against would accept everything. Refusing to start is the only safe
        // reading of that configuration: it is a mistake, and the alternative
        // is a proxy that reports authentication is on while it is not.
        if config.require_auth && config.auth_tokens.is_empty() {
            return Err(AgentProtocolError::ConnectionFailed(format!(
                "Refusing to bind {socket_path}: require_auth is set but auth_tokens is \
                 empty, which would authenticate every caller. Configure at least one \
                 token, or clear require_auth to accept unauthenticated agents knowingly."
            )));
        }

        // Remove existing socket file if present
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| {
                AgentProtocolError::ConnectionFailed(format!(
                    "Failed to remove existing socket {}: {}",
                    socket_path, e
                ))
            })?;
        }

        let listener = UnixListener::bind(path).map_err(|e| {
            AgentProtocolError::ConnectionFailed(format!(
                "Failed to bind to {}: {}",
                socket_path, e
            ))
        })?;

        // Connecting to this socket means being trusted as a source of policy
        // decisions, so the socket itself is the access control. Without this
        // it lands at whatever the umask allows — commonly world-connectable.
        //
        // Set after bind rather than via umask so it holds regardless of the
        // caller's process state.
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, permissions).map_err(|e| {
                AgentProtocolError::ConnectionFailed(format!(
                    "Bound {socket_path} but could not restrict its permissions to 0600: {e}. \
                     Refusing to serve on a socket that may be world-connectable."
                ))
            })?;
        }

        info!(
            path = %socket_path,
            require_auth = config.require_auth,
            "Reverse connection listener bound"
        );

        Ok(Self {
            listener,
            config,
            socket_path,
        })
    }

    /// Get the socket path.
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Accept a single connection and register it with the pool.
    ///
    /// Returns the agent_id of the registered agent on success.
    pub async fn accept_one(&self, pool: &AgentPool) -> Result<String, AgentProtocolError> {
        let (stream, _addr) =
            self.listener.accept().await.map_err(|e| {
                AgentProtocolError::ConnectionFailed(format!("Accept failed: {}", e))
            })?;

        debug!("Accepted reverse connection");

        self.handle_connection(stream, pool).await
    }

    /// Run the accept loop, registering connections with the pool.
    ///
    /// This method runs forever, accepting connections and spawning tasks
    /// to handle them.
    pub async fn accept_loop(self: Arc<Self>, pool: Arc<AgentPool>) {
        info!(path = %self.socket_path, "Starting reverse connection accept loop");

        loop {
            match self.listener.accept().await {
                Ok((stream, _addr)) => {
                    let listener = Arc::clone(&self);
                    let pool = Arc::clone(&pool);

                    tokio::spawn(async move {
                        match listener.handle_connection(stream, &pool).await {
                            Ok(agent_id) => {
                                info!(agent_id = %agent_id, "Reverse connection registered");
                            }
                            Err(e) => {
                                warn!(error = %e, "Failed to handle reverse connection");
                            }
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "Accept failed");
                    // Brief delay before retrying
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Handle an accepted connection.
    async fn handle_connection(
        &self,
        stream: UnixStream,
        pool: &AgentPool,
    ) -> Result<String, AgentProtocolError> {
        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut writer = BufWriter::new(write_half);

        // Read registration request with timeout
        let registration = tokio::time::timeout(
            self.config.handshake_timeout,
            self.read_registration(&mut reader),
        )
        .await
        .map_err(|_| AgentProtocolError::Timeout(self.config.handshake_timeout))??;

        let agent_id = registration.agent_id.clone();

        // Validate registration
        if let Err(e) = self.validate_registration(&registration) {
            let response = RegistrationResponse {
                success: false,
                error: Some(e.to_string()),
                proxy_id: "zentinel-proxy".to_string(),
                proxy_version: env!("CARGO_PKG_VERSION").to_string(),
                connection_id: String::new(),
            };
            self.send_registration_response(&mut writer, &response)
                .await?;
            return Err(e);
        }

        // Generate connection ID
        let connection_id = format!(
            "{}-{:x}",
            agent_id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );

        // Send success response
        let response = RegistrationResponse {
            success: true,
            error: None,
            proxy_id: "zentinel-proxy".to_string(),
            proxy_version: env!("CARGO_PKG_VERSION").to_string(),
            connection_id: connection_id.clone(),
        };
        self.send_registration_response(&mut writer, &response)
            .await?;

        info!(
            agent_id = %agent_id,
            connection_id = %connection_id,
            "Agent registration successful"
        );

        // Convert capabilities
        let capabilities: AgentCapabilities = registration.capabilities.into();

        // Create the reverse connection client wrapper
        let client = ReverseConnectionClient::new(
            agent_id.clone(),
            connection_id,
            capabilities.clone(),
            reader,
            writer,
            self.config.request_timeout,
        )
        .await;

        // Add to pool
        pool.add_reverse_connection(&agent_id, client, capabilities)
            .await?;

        Ok(agent_id)
    }

    /// Read registration request from stream.
    async fn read_registration<R: AsyncReadExt + Unpin>(
        &self,
        reader: &mut R,
    ) -> Result<RegistrationRequest, AgentProtocolError> {
        let (msg_type, payload) = read_message(reader).await?;

        if msg_type != MessageType::HandshakeRequest {
            return Err(AgentProtocolError::InvalidMessage(format!(
                "Expected registration request (HandshakeRequest), got {:?}",
                msg_type
            )));
        }

        serde_json::from_slice(&payload)
            .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string()))
    }

    /// Send registration response.
    async fn send_registration_response<W: AsyncWriteExt + Unpin>(
        &self,
        writer: &mut W,
        response: &RegistrationResponse,
    ) -> Result<(), AgentProtocolError> {
        let payload = serde_json::to_vec(response)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        write_message(writer, MessageType::HandshakeResponse, &payload).await
    }

    /// Validate a registration request.
    fn validate_registration(
        &self,
        registration: &RegistrationRequest,
    ) -> Result<(), AgentProtocolError> {
        // Check protocol version
        if registration.protocol_version != PROTOCOL_VERSION_2 {
            return Err(AgentProtocolError::VersionMismatch {
                expected: PROTOCOL_VERSION_2,
                actual: registration.protocol_version,
            });
        }

        // Check agent ID is not empty
        if registration.agent_id.is_empty() {
            return Err(AgentProtocolError::InvalidMessage(
                "Agent ID cannot be empty".to_string(),
            ));
        }

        // Check if agent is in allowed list (if configured)
        if !self.config.allowed_agents.is_empty()
            && !self.config.allowed_agents.contains(&registration.agent_id)
        {
            return Err(AgentProtocolError::InvalidMessage(format!(
                "Agent '{}' is not in the allowed list",
                registration.agent_id
            )));
        }

        // Check authentication if required.
        //
        // This used to test only that a token was *present*, never that it was
        // correct, so any non-empty string authenticated. The token is now
        // compared against the configured set.
        if self.config.require_auth {
            let Some(token) = registration.auth_token.as_deref() else {
                return Err(AgentProtocolError::InvalidMessage(
                    "Authentication required but no token provided".to_string(),
                ));
            };

            if !token_is_accepted(token, &self.config.auth_tokens) {
                // Deliberately vague: telling a caller whether the agent ID or
                // the token was wrong helps them enumerate one of the two.
                return Err(AgentProtocolError::InvalidMessage(
                    "Registration rejected".to_string(),
                ));
            }
        }

        Ok(())
    }
}

/// Whether `presented` matches any accepted token, in constant time.
///
/// Every candidate is compared even after a match is found, so the work done
/// does not depend on which token matched or on how many were tried.
///
/// The comparison is constant-time with respect to token *contents*. Length is
/// not hidden — `ct_eq` requires equal-length inputs, so a mismatched length
/// is rejected without a byte comparison. That leaks the length of the
/// expected token, which is not the secret.
fn token_is_accepted(presented: &str, accepted: &HashSet<String>) -> bool {
    use subtle::ConstantTimeEq;

    let presented = presented.as_bytes();
    let mut matched = subtle::Choice::from(0u8);

    for candidate in accepted {
        let candidate = candidate.as_bytes();
        if candidate.len() == presented.len() {
            matched |= candidate.ct_eq(presented);
        }
    }

    bool::from(matched)
}

impl Drop for ReverseConnectionListener {
    fn drop(&mut self) {
        // Clean up socket file
        if let Err(e) = std::fs::remove_file(&self.socket_path) {
            debug!(path = %self.socket_path, error = %e, "Failed to remove socket file on drop");
        }
    }
}

/// Client wrapper for a reverse connection.
///
/// This wraps an accepted connection and provides the same interface
/// as AgentClientV2Uds but for inbound connections.
///
/// # Cancel Safety
///
/// Every `send_*` method is cancel safe. A call that is dropped before the
/// agent has answered, for example by an outer timeout, removes its entry from
/// the calls waiting for a response and stops counting in [`Self::in_flight`].
/// A response that arrives afterwards is discarded.
pub struct ReverseConnectionClient {
    agent_id: String,
    connection_id: String,
    capabilities: RwLock<Option<AgentCapabilities>>,
    pending: Arc<PendingCalls>,
    #[allow(clippy::type_complexity)]
    outbound_tx: Mutex<Option<mpsc::Sender<(MessageType, Vec<u8>)>>>,
    connected: RwLock<bool>,
    timeout: Duration,
    in_flight: std::sync::atomic::AtomicU64,
    /// Flow control state - tracks if agent has requested pause
    flow_state: Arc<RwLock<FlowState>>,
}

impl ReverseConnectionClient {
    /// Create a new reverse connection client from an accepted stream.
    async fn new<R, W>(
        agent_id: String,
        connection_id: String,
        capabilities: AgentCapabilities,
        mut reader: BufReader<R>,
        mut writer: BufWriter<W>,
        timeout: Duration,
    ) -> Self
    where
        R: AsyncReadExt + Unpin + Send + 'static,
        W: AsyncWriteExt + Unpin + Send + 'static,
    {
        let pending = Arc::new(PendingCalls::new());

        // Create message channel
        let (tx, mut rx) = mpsc::channel::<(MessageType, Vec<u8>)>(CHANNEL_BUFFER_SIZE);

        // Spawn writer task
        let agent_id_clone = agent_id.clone();
        tokio::spawn(async move {
            while let Some((msg_type, payload)) = rx.recv().await {
                match write_message(&mut writer, msg_type, &payload).await {
                    Ok(()) => {}
                    // Nothing of this message was written, so the stream is
                    // intact: drop it and go on with the next. The calls
                    // check the size before they queue, so a message gets
                    // here only if one of them does not; its call is not
                    // answered and ends at its timeout.
                    Err(e @ AgentProtocolError::MessageTooLarge { .. }) => {
                        error!(
                            agent_id = %agent_id_clone,
                            msg_type = ?msg_type,
                            error = %e,
                            "Message over the size limit not sent; connection kept"
                        );
                    }
                    Err(e) => {
                        error!(
                            agent_id = %agent_id_clone,
                            error = %e,
                            "Failed to write to reverse connection"
                        );
                        break;
                    }
                }
            }
            debug!(agent_id = %agent_id_clone, "Reverse connection writer ended");
        });

        // Spawn reader task
        let pending_clone = Arc::clone(&pending);
        let agent_id_clone = agent_id.clone();
        tokio::spawn(async move {
            loop {
                match read_message(&mut reader).await {
                    Ok((msg_type, payload)) => {
                        if msg_type == MessageType::AgentResponse {
                            if let Ok(response) = serde_json::from_slice::<AgentResponse>(&payload)
                            {
                                let correlation_id = response
                                    .audit
                                    .custom
                                    .get("correlation_id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();

                                // A response whose call has gone (timed out, or
                                // dropped by its caller) is discarded.
                                pending_clone.complete(&correlation_id, response);
                            }
                        }
                    }
                    Err(e) => {
                        if !matches!(e, AgentProtocolError::ConnectionClosed) {
                            error!(
                                agent_id = %agent_id_clone,
                                error = %e,
                                "Error reading from reverse connection"
                            );
                        }
                        break;
                    }
                }
            }
            debug!(agent_id = %agent_id_clone, "Reverse connection reader ended");
        });

        Self {
            agent_id,
            connection_id,
            capabilities: RwLock::new(Some(capabilities)),
            pending,
            outbound_tx: Mutex::new(Some(tx)),
            connected: RwLock::new(true),
            timeout,
            in_flight: std::sync::atomic::AtomicU64::new(0),
            flow_state: Arc::new(RwLock::new(FlowState::Normal)),
        }
    }

    /// Get the agent ID.
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Get the connection ID.
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    /// Check if connected.
    pub async fn is_connected(&self) -> bool {
        *self.connected.read().await
    }

    /// Get capabilities.
    pub async fn capabilities(&self) -> Option<AgentCapabilities> {
        self.capabilities.read().await.clone()
    }

    /// Check if the agent has requested flow control pause.
    ///
    /// Returns true if the agent sent a `FlowAction::Pause` signal,
    /// indicating it cannot accept more requests.
    pub async fn is_paused(&self) -> bool {
        matches!(*self.flow_state.read().await, FlowState::Paused)
    }

    /// Check if the transport can accept new requests.
    ///
    /// Returns false if the agent has requested a flow control pause.
    pub async fn can_accept_requests(&self) -> bool {
        !self.is_paused().await
    }

    /// Send a request headers event.
    pub async fn send_request_headers(
        &self,
        correlation_id: &str,
        event: &crate::RequestHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::RequestHeaders, correlation_id, event)
            .await
    }

    /// Send a request body chunk event.
    pub async fn send_request_body_chunk(
        &self,
        correlation_id: &str,
        event: &crate::RequestBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::RequestBodyChunk, correlation_id, event)
            .await
    }

    /// Send a response headers event.
    pub async fn send_response_headers(
        &self,
        correlation_id: &str,
        event: &crate::ResponseHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::ResponseHeaders, correlation_id, event)
            .await
    }

    /// Send a response body chunk event.
    pub async fn send_response_body_chunk(
        &self,
        correlation_id: &str,
        event: &crate::ResponseBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::ResponseBodyChunk, correlation_id, event)
            .await
    }

    /// Send a request-complete event (fire-and-forget at the proxy).
    pub async fn send_request_complete(
        &self,
        correlation_id: &str,
        event: &crate::RequestCompleteEvent,
    ) -> Result<(), AgentProtocolError> {
        self.send_event(MessageType::RequestComplete, correlation_id, event)
            .await
            .map(|_| ())
    }

    /// Send a WebSocket frame event.
    pub async fn send_websocket_frame(
        &self,
        correlation_id: &str,
        event: &crate::WebSocketFrameEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::WebSocketFrame, correlation_id, event)
            .await
    }

    /// Send an event and wait for response.
    async fn send_event<T: serde::Serialize>(
        &self,
        msg_type: MessageType,
        correlation_id: &str,
        event: &T,
    ) -> Result<AgentResponse, AgentProtocolError> {
        // Serialize event with correlation ID (before registering the pending
        // entry, so serialization failures cannot leak it)
        let mut payload = serde_json::to_value(event)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "correlation_id".to_string(),
                serde_json::Value::String(correlation_id.to_string()),
            );
        }

        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        // An event over the size limit fails this call, here, before anything
        // is registered or queued; see `check_payload_size`.
        check_payload_size(&payload_bytes)?;

        // Register the call. Dropping `call` removes the registration, whether
        // the call returns early, times out or is dropped by its caller.
        let call = self.pending.register(correlation_id);

        // Send message
        {
            let outbound = self.outbound_tx.lock().await;
            let send_result = match outbound.as_ref() {
                Some(tx) => tx
                    .send((msg_type, payload_bytes))
                    .await
                    .map_err(|_| AgentProtocolError::ConnectionClosed),
                None => Err(AgentProtocolError::ConnectionClosed),
            };
            drop(outbound);
            send_result?;
        }

        let _in_flight = InFlight::enter(&self.in_flight);

        // Wait for response with timeout
        call.wait(self.timeout).await.map_err(|e| match e {
            WaitError::TimedOut => AgentProtocolError::Timeout(self.timeout),
            WaitError::Closed => AgentProtocolError::ConnectionClosed,
        })
    }

    /// Cancel a specific request.
    pub async fn cancel_request(
        &self,
        correlation_id: &str,
        reason: super::client::CancelReason,
    ) -> Result<(), AgentProtocolError> {
        let cancel = serde_json::json!({
            "correlation_id": correlation_id,
            "reason": reason as i32,
            "timestamp_ms": now_ms(),
        });

        let payload = serde_json::to_vec(&cancel)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        let outbound = self.outbound_tx.lock().await;
        if let Some(tx) = outbound.as_ref() {
            tx.send((MessageType::Cancel, payload))
                .await
                .map_err(|_| AgentProtocolError::ConnectionClosed)?;
        }

        self.pending.remove(correlation_id);
        Ok(())
    }

    /// Cancel all in-flight requests.
    pub async fn cancel_all(
        &self,
        reason: super::client::CancelReason,
    ) -> Result<usize, AgentProtocolError> {
        let pending_ids = self.pending.correlation_ids();
        let count = pending_ids.len();

        for correlation_id in pending_ids {
            let _ = self.cancel_request(&correlation_id, reason).await;
        }

        Ok(count)
    }

    /// Close the connection.
    pub async fn close(&self) -> Result<(), AgentProtocolError> {
        *self.connected.write().await = false;
        *self.outbound_tx.lock().await = None;
        Ok(())
    }

    /// Get in-flight request count.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `require_auth` used to check only that a token was *present*, so any
    /// non-empty string authenticated. These tests exercise it with a token
    /// that should fail — which is the case the original had none of, and the
    /// reason a security control sat inert without anything noticing.
    mod registration_authentication {
        use super::*;

        fn config_with_tokens(tokens: &[&str]) -> ReverseConnectionConfig {
            ReverseConnectionConfig {
                backlog: 128,
                handshake_timeout: Duration::from_secs(10),
                max_connections_per_agent: 4,
                allowed_agents: HashSet::new(),
                require_auth: true,
                auth_tokens: tokens.iter().map(|t| t.to_string()).collect(),
                request_timeout: Duration::from_secs(30),
            }
        }

        #[test]
        fn the_correct_token_is_accepted() {
            let accepted = config_with_tokens(&["s3cret"]).auth_tokens;
            assert!(token_is_accepted("s3cret", &accepted));
        }

        /// The regression. Before the fix, every one of these authenticated.
        #[test]
        fn a_wrong_token_is_rejected() {
            let accepted = config_with_tokens(&["s3cret"]).auth_tokens;
            for wrong in ["", "hunter2", "s3cre", "s3cret ", "S3CRET", "s3cretx"] {
                assert!(
                    !token_is_accepted(wrong, &accepted),
                    "{wrong:?} must not authenticate against 's3cret'"
                );
            }
        }

        #[test]
        fn any_configured_token_is_accepted() {
            let accepted = config_with_tokens(&["first", "second", "third"]).auth_tokens;
            assert!(token_is_accepted("first", &accepted));
            assert!(token_is_accepted("second", &accepted));
            assert!(token_is_accepted("third", &accepted));
            assert!(!token_is_accepted("fourth", &accepted));
        }

        #[test]
        fn no_configured_tokens_accepts_nothing() {
            let accepted = HashSet::new();
            assert!(!token_is_accepted("", &accepted));
            assert!(!token_is_accepted("anything", &accepted));
        }

        /// A listener that demands authentication with nothing to check
        /// against would authenticate everyone. It must not start.
        #[tokio::test]
        async fn requiring_auth_without_tokens_refuses_to_bind() {
            let path = format!("/tmp/zentinel-rev-noauth-{}.sock", std::process::id());
            let _ = std::fs::remove_file(&path);

            let config = ReverseConnectionConfig {
                backlog: 128,
                handshake_timeout: Duration::from_secs(10),
                max_connections_per_agent: 4,
                allowed_agents: HashSet::new(),
                require_auth: true,
                auth_tokens: HashSet::new(),
                request_timeout: Duration::from_secs(30),
            };

            match ReverseConnectionListener::bind_uds(&path, config).await {
                Ok(_) => panic!("binding with require_auth and no tokens must fail"),
                Err(err) => assert!(
                    err.to_string().contains("would authenticate every caller"),
                    "unexpected error: {err}"
                ),
            }
            assert!(
                !std::path::Path::new(&path).exists(),
                "a refused bind should not leave a socket behind"
            );
        }

        /// Connecting to this socket means being trusted as a policy source,
        /// so the socket file is the access control.
        #[tokio::test]
        async fn the_socket_is_not_world_connectable() {
            use std::os::unix::fs::PermissionsExt;

            let path = format!("/tmp/zentinel-rev-perms-{}.sock", std::process::id());
            let _ = std::fs::remove_file(&path);

            let listener =
                ReverseConnectionListener::bind_uds(&path, ReverseConnectionConfig::default())
                    .await
                    .expect("bind should succeed");

            let mode = std::fs::metadata(&path)
                .expect("socket should exist")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "socket mode is {mode:o}, which lets other local users connect"
            );

            drop(listener);
            let _ = std::fs::remove_file(&path);
        }

        /// The permissive defaults are deliberate for a listener nothing
        /// starts, but they should be a decision rather than a surprise.
        #[test]
        fn defaults_do_not_require_auth_and_have_no_tokens() {
            let config = ReverseConnectionConfig::default();
            assert!(!config.require_auth);
            assert!(config.auth_tokens.is_empty());
            assert!(config.allowed_agents.is_empty());
        }
    }

    #[test]
    fn test_config_default() {
        let config = ReverseConnectionConfig::default();
        assert_eq!(config.backlog, 128);
        assert_eq!(config.max_connections_per_agent, 4);
        assert!(!config.require_auth);
    }

    #[test]
    fn test_registration_request_serialization() {
        let request = RegistrationRequest {
            protocol_version: 2,
            agent_id: "test-agent".to_string(),
            capabilities: UdsCapabilities {
                agent_id: "test-agent".to_string(),
                name: "Test Agent".to_string(),
                version: "1.0.0".to_string(),
                supported_events: vec![1, 2],
                features: Default::default(),
                limits: Default::default(),
            },
            auth_token: None,
            metadata: None,
        };

        let json = serde_json::to_string(&request).unwrap();
        let parsed: RegistrationRequest = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.agent_id, "test-agent");
        assert_eq!(parsed.protocol_version, 2);
    }

    #[test]
    fn test_registration_response_serialization() {
        let response = RegistrationResponse {
            success: true,
            error: None,
            proxy_id: "zentinel".to_string(),
            proxy_version: "1.0.0".to_string(),
            connection_id: "conn-123".to_string(),
        };

        let json = serde_json::to_string(&response).unwrap();
        let parsed: RegistrationResponse = serde_json::from_str(&json).unwrap();

        assert!(parsed.success);
        assert_eq!(parsed.connection_id, "conn-123");
    }

    /// A call that its caller drops while it waits for the agent must leave
    /// nothing registered and nothing counted as in flight.
    mod dropped_calls {
        use super::*;
        use crate::v2::client::CancelReason;
        use crate::RequestCompleteEvent;

        fn request_complete(correlation_id: &str) -> RequestCompleteEvent {
            RequestCompleteEvent {
                correlation_id: correlation_id.to_string(),
                status: 200,
                duration_ms: 1,
                request_body_size: 0,
                response_body_size: 0,
                upstream_attempts: 1,
                upstream: None,
                from_cache: false,
                error: None,
            }
        }

        #[tokio::test]
        async fn a_call_dropped_while_waiting_leaves_nothing_registered() {
            let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
            let (client_read, client_write) = tokio::io::split(client_io);
            let client = ReverseConnectionClient::new(
                "agent-a".to_string(),
                "conn-1".to_string(),
                AgentCapabilities::new("agent-a", "Agent A", "1.0.0"),
                BufReader::new(client_read),
                BufWriter::new(client_write),
                Duration::from_secs(30),
            )
            .await;

            // The agent reads the event and never answers.
            let (mut agent_read, _agent_write) = tokio::io::split(agent_io);
            let event = request_complete("cid-1");
            tokio::select! {
                _ = client.send_request_complete("cid-1", &event) => {
                    panic!("the agent does not answer, so the call cannot finish")
                }
                received = read_message(&mut agent_read) => {
                    let (msg_type, _) = received.expect("the agent reads the event");
                    assert_eq!(msg_type, MessageType::RequestComplete);
                }
            }

            assert_eq!(client.in_flight(), 0, "the dropped call is still in flight");
            assert_eq!(
                client.cancel_all(CancelReason::Manual).await.unwrap(),
                0,
                "the dropped call is still registered as waiting for a response"
            );
        }

        #[tokio::test]
        async fn a_call_that_times_out_is_no_longer_in_flight() {
            let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
            let (client_read, client_write) = tokio::io::split(client_io);
            let client = ReverseConnectionClient::new(
                "agent-a".to_string(),
                "conn-1".to_string(),
                AgentCapabilities::new("agent-a", "Agent A", "1.0.0"),
                BufReader::new(client_read),
                BufWriter::new(client_write),
                Duration::from_millis(50),
            )
            .await;
            let (_agent_read, _agent_write) = tokio::io::split(agent_io);

            let result = client
                .send_request_complete("cid-2", &request_complete("cid-2"))
                .await;

            assert!(matches!(result, Err(AgentProtocolError::Timeout(_))));
            assert_eq!(client.in_flight(), 0);
            assert_eq!(client.cancel_all(CancelReason::Manual).await.unwrap(), 0);
        }
    }

    /// A message over the size limit fails the call that carries it, and
    /// nothing else: the connection stays open for the calls that follow.
    ///
    /// Before, such a message was queued like any other. The writer task
    /// refused it and ended, so the call waited out its timeout and every
    /// later call on the connection failed.
    mod oversized_messages {
        use super::*;
        use crate::v2::uds::MAX_UDS_MESSAGE_SIZE;
        use crate::{RequestHeadersEvent, RequestMetadata};
        use std::collections::HashMap;
        use tokio::io::DuplexStream;

        /// An agent that answers every request headers event with an allow.
        fn answering_agent(agent_io: DuplexStream) {
            tokio::spawn(async move {
                let (mut agent_read, mut agent_write) = tokio::io::split(agent_io);
                while let Ok((msg_type, payload)) = read_message(&mut agent_read).await {
                    if msg_type != MessageType::RequestHeaders {
                        continue;
                    }
                    let event: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    let correlation_id = event["correlation_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    let mut response = AgentResponse::default_allow();
                    response.audit.custom.insert(
                        "correlation_id".to_string(),
                        serde_json::Value::String(correlation_id),
                    );
                    let sent = write_message(
                        &mut agent_write,
                        MessageType::AgentResponse,
                        &serde_json::to_vec(&response).unwrap(),
                    )
                    .await;
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }

        async fn connected_client() -> ReverseConnectionClient {
            let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
            answering_agent(agent_io);
            let (client_read, client_write) = tokio::io::split(client_io);
            ReverseConnectionClient::new(
                "agent-a".to_string(),
                "conn-1".to_string(),
                AgentCapabilities::new("agent-a", "Agent A", "1.0.0"),
                BufReader::new(client_read),
                BufWriter::new(client_write),
                Duration::from_secs(2),
            )
            .await
        }

        fn request_headers(
            correlation_id: &str,
            headers: HashMap<String, Vec<String>>,
        ) -> RequestHeadersEvent {
            RequestHeadersEvent {
                metadata: RequestMetadata {
                    correlation_id: correlation_id.to_string(),
                    request_id: "req-1".to_string(),
                    client_ip: "127.0.0.1".to_string(),
                    client_port: 40000,
                    server_name: Some("a.example".to_string()),
                    protocol: "HTTP/1.1".to_string(),
                    tls_version: None,
                    tls_cipher: None,
                    route_id: None,
                    upstream_id: None,
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    traceparent: None,
                    client_cert_chain: None,
                },
                method: "GET".to_string(),
                uri: "/".to_string(),
                headers,
            }
        }

        #[tokio::test]
        async fn an_event_over_the_limit_fails_with_the_size_error() {
            let client = connected_client().await;
            let mut headers = HashMap::new();
            headers.insert(
                "x-large".to_string(),
                vec!["a".repeat(MAX_UDS_MESSAGE_SIZE)],
            );

            let result = client
                .send_request_headers("cid-big", &request_headers("cid-big", headers))
                .await;

            match result {
                Err(AgentProtocolError::MessageTooLarge { size, max }) => {
                    assert_eq!(max, MAX_UDS_MESSAGE_SIZE);
                    assert!(size > max, "size {size} is not over the limit {max}");
                }
                other => panic!("expected MessageTooLarge, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn a_normal_event_after_an_oversized_one_still_gets_its_answer() {
            let client = connected_client().await;
            let mut headers = HashMap::new();
            headers.insert(
                "x-large".to_string(),
                vec!["a".repeat(MAX_UDS_MESSAGE_SIZE)],
            );
            let refused = client
                .send_request_headers("cid-big", &request_headers("cid-big", headers))
                .await;
            assert!(matches!(
                refused,
                Err(AgentProtocolError::MessageTooLarge { .. })
            ));

            let answer = client
                .send_request_headers("cid-small", &request_headers("cid-small", HashMap::new()))
                .await
                .expect("the connection is still usable");
            assert!(matches!(answer.decision, crate::Decision::Allow));
        }

        /// The check before queueing is the first line. This is the second: a
        /// message that reaches the writer anyway is dropped with an error in
        /// the log, and the writer carries on with the next message.
        #[tokio::test]
        async fn the_writer_goes_on_after_a_message_it_refuses() {
            let client = connected_client().await;
            {
                let outbound = client.outbound_tx.lock().await;
                outbound
                    .as_ref()
                    .unwrap()
                    .send((MessageType::Ping, vec![0u8; MAX_UDS_MESSAGE_SIZE + 1]))
                    .await
                    .unwrap();
            }

            let answer = client
                .send_request_headers("cid-small", &request_headers("cid-small", HashMap::new()))
                .await
                .expect("the writer is still running");
            assert!(matches!(answer.decision, crate::Decision::Allow));
        }
    }
}
