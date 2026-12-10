//! Unix Domain Socket transport for Agent Protocol v2.
//!
//! This module provides a binary protocol implementation for v2 over UDS,
//! supporting bidirectional streaming with connection multiplexing.
//!
//! # Wire Format
//!
//! All messages use a length-prefixed binary format:
//! ```text
//! +--------+--------+------------------+
//! | Length | Type   | Payload          |
//! | 4 bytes| 1 byte | variable         |
//! | BE u32 | u8     | MessagePack/JSON |
//! +--------+--------+------------------+
//! ```
//!
//! # Message Types
//!
//! - 0x01: Handshake Request (proxy -> agent)
//! - 0x02: Handshake Response (agent -> proxy)
//! - 0x10: Request Headers Event
//! - 0x11: Request Body Chunk Event
//! - 0x12: Response Headers Event
//! - 0x13: Response Body Chunk Event
//! - 0x14: Request Complete Event
//! - 0x15: WebSocket Frame Event
//! - 0x16: Guardrail Inspect Event
//! - 0x17: Configure Event
//! - 0x20: Agent Response
//! - 0x30: Health Status
//! - 0x31: Metrics Report
//! - 0x32: Config Update Request
//! - 0x33: Flow Control Signal
//! - 0x40: Cancel Request
//! - 0x41: Ping
//! - 0x42: Pong

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{debug, error, info, trace, warn};

use crate::v2::pool::CHANNEL_BUFFER_SIZE;
use crate::v2::{AgentCapabilities, AgentFeatures, AgentLimits, HealthConfig, PROTOCOL_VERSION_2};
use crate::{AgentProtocolError, AgentResponse, EventType};

use super::client::{
    apply_flow_action, health_accepts_requests, ConfigUpdateCallback, FlowState, MetricsCallback,
    FLOW_ACTION_PAUSE, FLOW_ACTION_RESUME, FLOW_ACTION_UPDATE_CAPACITY, HEALTH_STATE_DEGRADED,
    HEALTH_STATE_DRAINING, HEALTH_STATE_HEALTHY, HEALTH_STATE_UNHEALTHY,
};
use super::pending::{InFlight, PendingCalls, WaitError};

/// Maximum message size for UDS transport (16 MB).
///
/// The limit applies to the length prefix, which counts the type byte, so the
/// largest payload is one byte less.
pub const MAX_UDS_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Payload encoding for UDS transport.
///
/// Negotiated during handshake. The proxy sends its supported encodings,
/// and the agent responds with the chosen encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdsEncoding {
    /// JSON encoding (default, always supported)
    #[default]
    Json,
    /// MessagePack binary encoding (requires `binary-uds` feature)
    #[serde(rename = "msgpack")]
    MessagePack,
}

impl UdsEncoding {
    /// Serialize a value using this encoding.
    ///
    /// Returns the serialized bytes, or an error if serialization fails.
    #[inline]
    pub fn serialize<T: serde::Serialize>(&self, value: &T) -> Result<Vec<u8>, AgentProtocolError> {
        match self {
            UdsEncoding::Json => serde_json::to_vec(value)
                .map_err(|e| AgentProtocolError::Serialization(e.to_string())),
            #[cfg(feature = "binary-uds")]
            // `to_vec_named` encodes structs as maps, the way JSON does.
            // `to_vec` encodes them positionally as arrays, which saves a few
            // bytes and breaks every reader that deserializes a subset of the
            // fields -- the server extracts just the correlation id that way,
            // and positional encoding makes that a LengthMismatch.
            UdsEncoding::MessagePack => rmp_serde::to_vec_named(value)
                .map_err(|e| AgentProtocolError::Serialization(e.to_string())),
            #[cfg(not(feature = "binary-uds"))]
            UdsEncoding::MessagePack => {
                // Fall back to JSON if binary-uds feature is not enabled
                serde_json::to_vec(value)
                    .map_err(|e| AgentProtocolError::Serialization(e.to_string()))
            }
        }
    }

    /// Deserialize a value using this encoding.
    ///
    /// Returns the deserialized value, or an error if deserialization fails.
    #[inline]
    pub fn deserialize<'a, T: serde::Deserialize<'a>>(
        &self,
        bytes: &'a [u8],
    ) -> Result<T, AgentProtocolError> {
        match self {
            UdsEncoding::Json => serde_json::from_slice(bytes)
                .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string())),
            #[cfg(feature = "binary-uds")]
            UdsEncoding::MessagePack => rmp_serde::from_slice(bytes)
                .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string())),
            #[cfg(not(feature = "binary-uds"))]
            UdsEncoding::MessagePack => {
                // Fall back to JSON if binary-uds feature is not enabled
                serde_json::from_slice(bytes)
                    .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string()))
            }
        }
    }
}

/// Message type identifiers for the binary protocol.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    // Handshake
    HandshakeRequest = 0x01,
    HandshakeResponse = 0x02,

    // Events (proxy -> agent)
    RequestHeaders = 0x10,
    RequestBodyChunk = 0x11,
    ResponseHeaders = 0x12,
    ResponseBodyChunk = 0x13,
    RequestComplete = 0x14,
    WebSocketFrame = 0x15,
    GuardrailInspect = 0x16,
    Configure = 0x17,

    // Response (agent -> proxy)
    AgentResponse = 0x20,

    // Control messages (bidirectional)
    HealthStatus = 0x30,
    MetricsReport = 0x31,
    ConfigUpdateRequest = 0x32,
    FlowControl = 0x33,

    // Management
    Cancel = 0x40,
    Ping = 0x41,
    Pong = 0x42,
}

impl TryFrom<u8> for MessageType {
    type Error = AgentProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(MessageType::HandshakeRequest),
            0x02 => Ok(MessageType::HandshakeResponse),
            0x10 => Ok(MessageType::RequestHeaders),
            0x11 => Ok(MessageType::RequestBodyChunk),
            0x12 => Ok(MessageType::ResponseHeaders),
            0x13 => Ok(MessageType::ResponseBodyChunk),
            0x14 => Ok(MessageType::RequestComplete),
            0x15 => Ok(MessageType::WebSocketFrame),
            0x16 => Ok(MessageType::GuardrailInspect),
            0x17 => Ok(MessageType::Configure),
            0x20 => Ok(MessageType::AgentResponse),
            0x30 => Ok(MessageType::HealthStatus),
            0x31 => Ok(MessageType::MetricsReport),
            0x32 => Ok(MessageType::ConfigUpdateRequest),
            0x33 => Ok(MessageType::FlowControl),
            0x40 => Ok(MessageType::Cancel),
            0x41 => Ok(MessageType::Ping),
            0x42 => Ok(MessageType::Pong),
            _ => Err(AgentProtocolError::InvalidMessage(format!(
                "Unknown message type: 0x{:02x}",
                value
            ))),
        }
    }
}

/// Handshake request sent from proxy to agent over UDS.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UdsHandshakeRequest {
    pub supported_versions: Vec<u32>,
    pub proxy_id: String,
    pub proxy_version: String,
    pub config: Option<serde_json::Value>,
    /// Supported payload encodings (in order of preference).
    /// If empty or missing, only JSON is supported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_encodings: Vec<UdsEncoding>,
}

/// Handshake response from agent to proxy over UDS.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UdsHandshakeResponse {
    pub protocol_version: u32,
    pub capabilities: UdsCapabilities,
    pub success: bool,
    pub error: Option<String>,
    /// Negotiated encoding for subsequent messages.
    /// If missing, defaults to JSON for backwards compatibility.
    #[serde(default)]
    pub encoding: UdsEncoding,
}

/// Agent capabilities for UDS protocol.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UdsCapabilities {
    pub agent_id: String,
    pub name: String,
    pub version: String,
    pub supported_events: Vec<i32>,
    pub features: UdsFeatures,
    pub limits: UdsLimits,
}

/// Agent features.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UdsFeatures {
    pub streaming_body: bool,
    pub websocket: bool,
    pub guardrails: bool,
    pub config_push: bool,
    pub metrics_export: bool,
    pub concurrent_requests: u32,
    pub cancellation: bool,
    pub flow_control: bool,
    pub health_reporting: bool,
}

/// Agent limits.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UdsLimits {
    pub max_body_size: u64,
    pub max_concurrency: u32,
    pub preferred_chunk_size: u64,
}

impl From<UdsCapabilities> for AgentCapabilities {
    fn from(caps: UdsCapabilities) -> Self {
        AgentCapabilities {
            protocol_version: PROTOCOL_VERSION_2,
            agent_id: caps.agent_id,
            name: caps.name,
            version: caps.version,
            supported_events: caps
                .supported_events
                .into_iter()
                .filter_map(event_type_from_i32)
                .collect(),
            features: AgentFeatures {
                streaming_body: caps.features.streaming_body,
                websocket: caps.features.websocket,
                guardrails: caps.features.guardrails,
                config_push: caps.features.config_push,
                metrics_export: caps.features.metrics_export,
                concurrent_requests: caps.features.concurrent_requests,
                cancellation: caps.features.cancellation,
                flow_control: caps.features.flow_control,
                health_reporting: caps.features.health_reporting,
            },
            limits: AgentLimits {
                max_body_size: caps.limits.max_body_size as usize,
                max_concurrency: caps.limits.max_concurrency,
                preferred_chunk_size: caps.limits.preferred_chunk_size as usize,
                max_memory: None,
                max_processing_time_ms: None,
            },
            health: HealthConfig::default(),
        }
    }
}

impl From<AgentCapabilities> for UdsCapabilities {
    fn from(caps: AgentCapabilities) -> Self {
        use crate::v2::server::event_type_to_i32;
        UdsCapabilities {
            agent_id: caps.agent_id,
            name: caps.name,
            version: caps.version,
            supported_events: caps
                .supported_events
                .iter()
                .map(|e| event_type_to_i32(*e))
                .collect(),
            features: UdsFeatures {
                streaming_body: caps.features.streaming_body,
                websocket: caps.features.websocket,
                guardrails: caps.features.guardrails,
                config_push: caps.features.config_push,
                metrics_export: caps.features.metrics_export,
                concurrent_requests: caps.features.concurrent_requests,
                cancellation: caps.features.cancellation,
                flow_control: caps.features.flow_control,
                health_reporting: caps.features.health_reporting,
            },
            limits: UdsLimits {
                max_body_size: caps.limits.max_body_size as u64,
                max_concurrency: caps.limits.max_concurrency,
                preferred_chunk_size: caps.limits.preferred_chunk_size as u64,
            },
        }
    }
}

/// Convert i32 to EventType.
fn event_type_from_i32(value: i32) -> Option<EventType> {
    match value {
        0 => Some(EventType::Configure),
        1 => Some(EventType::RequestHeaders),
        2 => Some(EventType::RequestBodyChunk),
        3 => Some(EventType::ResponseHeaders),
        4 => Some(EventType::ResponseBodyChunk),
        5 => Some(EventType::RequestComplete),
        6 => Some(EventType::WebSocketFrame),
        7 => Some(EventType::GuardrailInspect),
        _ => None,
    }
}

/// v2 agent client over Unix Domain Socket.
///
/// This client maintains a single connection and multiplexes multiple requests
/// over it using correlation IDs, similar to the gRPC client.
///
/// # Cancel Safety
///
/// Every `send_*` method is cancel safe. A call that is dropped before the
/// agent has answered, for example by an outer timeout, removes its entry from
/// the calls waiting for a response and stops counting in [`Self::in_flight`].
/// A response that arrives afterwards is discarded.
pub struct AgentClientV2Uds {
    /// Agent identifier
    agent_id: String,
    /// Socket path
    socket_path: String,
    /// Request timeout
    timeout: Duration,
    /// Longest `connect` waits for the socket and the agent's handshake
    /// response (#599). See [`Self::set_connect_timeout`].
    connect_timeout: Duration,
    /// Negotiated capabilities
    capabilities: RwLock<Option<AgentCapabilities>>,
    /// Negotiated protocol version
    protocol_version: AtomicU64,
    /// Negotiated payload encoding
    encoding: RwLock<UdsEncoding>,
    /// Calls waiting for a response, by correlation ID
    pending: Arc<PendingCalls>,
    /// Sender for outbound messages
    #[allow(clippy::type_complexity)]
    outbound_tx: Mutex<Option<mpsc::Sender<(MessageType, Vec<u8>)>>>,
    /// Sequence counter for pings
    ping_sequence: AtomicU64,
    /// Connection state.
    ///
    /// Shared with the reader task, which clears it when the agent's stream
    /// ends. Before, only `close()` cleared it, so a connection whose agent had
    /// gone away kept reporting itself connected: the pool's maintenance never
    /// saw anything to repair, and a restarted agent was never reconnected
    /// (#528).
    connected: Arc<RwLock<bool>>,
    /// Flow control state.
    ///
    /// Shared with the reader task, which applies the agent's `FlowControl`
    /// messages to it. The task used to write them into a copy of its own, so
    /// a pause never reached the pool (#904).
    flow_state: Arc<RwLock<FlowState>>,
    /// Last health state the agent reported, shared with the reader task
    /// like `flow_state` (#904).
    health_state: Arc<RwLock<i32>>,
    /// In-flight request count
    in_flight: AtomicU64,
    /// Callback for metrics reports
    metrics_callback: Option<MetricsCallback>,
    /// Callback for config update requests
    config_update_callback: Option<ConfigUpdateCallback>,
    /// The agent's configuration (the `config { }` block of its KDL), sent
    /// on every connection: in the handshake, and as a Configure message
    /// right after it (#593).
    config: Option<serde_json::Value>,
}

/// Shortest time an agent is given to acknowledge its configuration.
///
/// The request timeout of an agent can be a few milliseconds, which is no
/// measure of how long applying a configuration takes (compiling rules,
/// loading keys). The acknowledgement waits for the longer of the two.
pub(crate) const MIN_CONFIGURE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long `connect` waits, by default, for the agent to accept the
/// connection and answer the handshake.
///
/// An agent that accepts a connection and never answers used to hold
/// `connect` forever, and with it the proxy's startup: the listener never
/// opened (#599).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Distinguishes the correlation ids of configure messages.
static CONFIGURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A correlation id for the configure message sent on a new connection.
pub(crate) fn configure_correlation_id(agent_id: &str) -> String {
    format!(
        "zentinel-configure-{}-{}",
        agent_id,
        CONFIGURE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

impl AgentClientV2Uds {
    /// Create a new UDS v2 client.
    pub async fn new(
        agent_id: impl Into<String>,
        socket_path: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, AgentProtocolError> {
        let agent_id = agent_id.into();
        let socket_path = socket_path.into();

        debug!(
            agent_id = %agent_id,
            socket_path = %socket_path,
            timeout_ms = timeout.as_millis(),
            "Creating UDS v2 client"
        );

        Ok(Self {
            agent_id,
            socket_path,
            timeout,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            capabilities: RwLock::new(None),
            protocol_version: AtomicU64::new(0),
            encoding: RwLock::new(UdsEncoding::Json),
            pending: Arc::new(PendingCalls::new()),
            outbound_tx: Mutex::new(None),
            ping_sequence: AtomicU64::new(0),
            connected: Arc::new(RwLock::new(false)),
            flow_state: Arc::new(RwLock::new(FlowState::Normal)),
            health_state: Arc::new(RwLock::new(HEALTH_STATE_HEALTHY)),
            in_flight: AtomicU64::new(0),
            metrics_callback: None,
            config_update_callback: None,
            config: None,
        })
    }

    /// Set the configuration delivered to the agent on every connection.
    ///
    /// `connect` puts it into the handshake and then sends it as a Configure
    /// message, which `UdsAgentServerV2` hands to `AgentHandlerV2::on_configure`.
    /// The connection only counts as established once the agent has accepted
    /// it: a rejection, or no answer within the configure timeout, fails
    /// `connect`, so an agent never serves requests without the configuration
    /// it was given. `None` (the default) sends nothing.
    pub fn set_config(&mut self, config: Option<serde_json::Value>) {
        self.config = config;
    }

    /// Set how long `connect` waits for the socket to accept and for the
    /// agent's handshake response, together ([`DEFAULT_CONNECT_TIMEOUT`]
    /// unless set). An agent that does not answer in time fails `connect`
    /// with [`AgentProtocolError::Timeout`]. Delivering the configuration
    /// afterwards has its own wait, the longer of the request timeout and
    /// five seconds.
    pub fn set_connect_timeout(&mut self, timeout: Duration) {
        self.connect_timeout = timeout;
    }

    /// Returns the list of supported encodings for this client.
    ///
    /// When compiled with `binary-uds` feature, MessagePack is preferred.
    fn supported_encodings() -> Vec<UdsEncoding> {
        #[cfg(feature = "binary-uds")]
        {
            vec![UdsEncoding::MessagePack, UdsEncoding::Json]
        }
        #[cfg(not(feature = "binary-uds"))]
        {
            vec![UdsEncoding::Json]
        }
    }

    /// Get the current negotiated encoding.
    pub async fn encoding(&self) -> UdsEncoding {
        *self.encoding.read().await
    }

    /// Set the metrics callback.
    pub fn set_metrics_callback(&mut self, callback: MetricsCallback) {
        self.metrics_callback = Some(callback);
    }

    /// Set the config update callback.
    pub fn set_config_update_callback(&mut self, callback: ConfigUpdateCallback) {
        self.config_update_callback = Some(callback);
    }

    /// Open the socket, send the handshake and read its response.
    #[allow(clippy::type_complexity)]
    async fn open_and_handshake(
        &self,
    ) -> Result<
        (
            BufReader<tokio::net::unix::OwnedReadHalf>,
            BufWriter<tokio::net::unix::OwnedWriteHalf>,
            UdsHandshakeResponse,
        ),
        AgentProtocolError,
    > {
        // Connect to Unix socket
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            error!(
                agent_id = %self.agent_id,
                socket_path = %self.socket_path,
                error = %e,
                "Failed to connect to agent via UDS"
            );
            AgentProtocolError::ConnectionFailed(e.to_string())
        })?;

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut writer = BufWriter::new(write_half);

        // Send handshake request with supported encodings
        let handshake_req = UdsHandshakeRequest {
            supported_versions: vec![PROTOCOL_VERSION_2],
            proxy_id: "zentinel-proxy".to_string(),
            proxy_version: env!("CARGO_PKG_VERSION").to_string(),
            config: self.config.clone(),
            supported_encodings: Self::supported_encodings(),
        };

        // Handshake always uses JSON (before encoding is negotiated)
        let payload = serde_json::to_vec(&handshake_req)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        write_message(&mut writer, MessageType::HandshakeRequest, &payload).await?;

        // Read handshake response (always JSON)
        let (msg_type, response_bytes) = read_message(&mut reader).await?;

        if msg_type != MessageType::HandshakeResponse {
            return Err(AgentProtocolError::InvalidMessage(format!(
                "Expected HandshakeResponse, got {:?}",
                msg_type
            )));
        }

        let response: UdsHandshakeResponse = serde_json::from_slice(&response_bytes)
            .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string()))?;

        Ok((reader, writer, response))
    }

    /// Connect and perform handshake.
    pub async fn connect(&self) -> Result<(), AgentProtocolError> {
        info!(
            agent_id = %self.agent_id,
            socket_path = %self.socket_path,
            "Connecting to agent via UDS v2"
        );

        // The socket and the handshake are bounded together: an agent that
        // accepts the connection and never answers held this forever, and
        // with it the proxy's startup (#599).
        let (mut reader, mut writer, response) =
            match tokio::time::timeout(self.connect_timeout, self.open_and_handshake()).await {
                Ok(result) => result?,
                Err(_) => {
                    error!(
                        agent_id = %self.agent_id,
                        socket_path = %self.socket_path,
                        timeout_ms = self.connect_timeout.as_millis(),
                        "Agent did not answer the handshake in time; connection not used"
                    );
                    return Err(AgentProtocolError::Timeout(self.connect_timeout));
                }
            };

        if !response.success {
            return Err(AgentProtocolError::ConnectionFailed(
                response
                    .error
                    .unwrap_or_else(|| "Unknown handshake error".to_string()),
            ));
        }

        // Store capabilities and negotiated encoding
        let capabilities: AgentCapabilities = response.capabilities.into();
        *self.capabilities.write().await = Some(capabilities);
        self.protocol_version
            .store(response.protocol_version as u64, Ordering::SeqCst);

        // Store the negotiated encoding for subsequent messages
        let negotiated_encoding = response.encoding;
        *self.encoding.write().await = negotiated_encoding;

        info!(
            agent_id = %self.agent_id,
            protocol_version = response.protocol_version,
            encoding = ?negotiated_encoding,
            "UDS v2 handshake successful"
        );

        // Create message channel
        let (tx, mut rx) = mpsc::channel::<(MessageType, Vec<u8>)>(CHANNEL_BUFFER_SIZE);
        *self.outbound_tx.lock().await = Some(tx);
        *self.connected.write().await = true;

        // Spawn writer task
        let agent_id_clone = self.agent_id.clone();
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
                            "Failed to write message to UDS"
                        );
                        break;
                    }
                }
            }
            debug!(agent_id = %agent_id_clone, "UDS writer task ended");
        });

        // Spawn reader task with the negotiated encoding
        let pending = Arc::clone(&self.pending);
        let agent_id = self.agent_id.clone();
        // This client's own state, so that what the agent reports reaches
        // `can_accept_requests` and the pool (#904).
        let flow_state = Arc::clone(&self.flow_state);
        let health_state = Arc::clone(&self.health_state);
        let metrics_callback = self.metrics_callback.clone();
        let config_update_callback = self.config_update_callback.clone();
        // Encoding is fixed after handshake, so we can copy it
        let reader_encoding = negotiated_encoding;
        let connected = Arc::clone(&self.connected);

        tokio::spawn(async move {
            loop {
                match read_message(&mut reader).await {
                    Ok((msg_type, payload)) => {
                        match msg_type {
                            MessageType::AgentResponse => {
                                match reader_encoding.deserialize::<AgentResponse>(&payload) {
                                    Ok(response) => {
                                        // Extract correlation ID from the response
                                        // For UDS, we include correlation_id in the response
                                        let correlation_id = response
                                            .audit
                                            .custom
                                            .get("correlation_id")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string();
                                        // A response whose call has gone (timed out,
                                        // or dropped by its caller) is discarded.
                                        pending.complete(&correlation_id, response);
                                    }
                                    Err(e) => {
                                        warn!(
                                            agent_id = %agent_id,
                                            error = %e,
                                            encoding = ?reader_encoding,
                                            "Failed to parse agent response"
                                        );
                                    }
                                }
                            }
                            MessageType::HealthStatus => {
                                match parse_health_state(reader_encoding, &payload) {
                                    Some(state) => {
                                        trace!(
                                            agent_id = %agent_id,
                                            state = state,
                                            "Received health status"
                                        );
                                        *health_state.write().await = state;
                                    }
                                    None => {
                                        warn!(
                                            agent_id = %agent_id,
                                            encoding = ?reader_encoding,
                                            "Ignored a health status without a readable state"
                                        );
                                    }
                                }
                            }
                            MessageType::MetricsReport => {
                                if let Some(ref callback) = metrics_callback {
                                    if let Ok(report) = reader_encoding.deserialize(&payload) {
                                        callback(report);
                                    }
                                }
                            }
                            MessageType::FlowControl => {
                                match parse_flow_action(reader_encoding, &payload) {
                                    Some(action) => {
                                        debug!(
                                            agent_id = %agent_id,
                                            action = action,
                                            "Received flow control signal"
                                        );
                                        let mut state = flow_state.write().await;
                                        *state = apply_flow_action(*state, action);
                                    }
                                    None => {
                                        warn!(
                                            agent_id = %agent_id,
                                            encoding = ?reader_encoding,
                                            "Ignored a flow control signal without a readable action"
                                        );
                                    }
                                }
                            }
                            MessageType::ConfigUpdateRequest => {
                                if let Some(ref callback) = config_update_callback {
                                    if let Ok(request) = reader_encoding.deserialize(&payload) {
                                        let _response = callback(agent_id.clone(), request);
                                    }
                                }
                            }
                            MessageType::Pong => {
                                trace!(agent_id = %agent_id, "Received pong");
                            }
                            _ => {
                                trace!(
                                    agent_id = %agent_id,
                                    msg_type = ?msg_type,
                                    "Received unhandled message type"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        if !matches!(e, AgentProtocolError::ConnectionClosed) {
                            error!(
                                agent_id = %agent_id,
                                error = %e,
                                "Error reading from UDS"
                            );
                        }
                        break;
                    }
                }
            }
            // See the gRPC client: mark the connection dead so the pool
            // replaces it, and fail requests still waiting on it.
            *connected.write().await = false;
            pending.clear();
            warn!(agent_id = %agent_id, "Agent socket closed; connection marked disconnected");
        });

        if let Some(config) = &self.config {
            if let Err(e) = self.deliver_config(config).await {
                let _ = self.close().await;
                return Err(e);
            }
        }

        Ok(())
    }

    /// Send the agent its configuration and wait for it to be accepted.
    ///
    /// Runs on every connection, so a pooled connection, and one made after
    /// the agent restarted, is configured like the first. The handshake
    /// carries the configuration too, but the SDK's server does not pass the
    /// handshake's to `on_configure`; this message is what reaches it, on
    /// every released SDK.
    async fn deliver_config(&self, config: &serde_json::Value) -> Result<(), AgentProtocolError> {
        let correlation_id = configure_correlation_id(&self.agent_id);
        let envelope = serde_json::json!({
            "config": config,
            "config_version": serde_json::Value::Null,
        });
        let timeout = self.timeout.max(MIN_CONFIGURE_TIMEOUT);
        let response = self
            .send_configure_with_timeout(&correlation_id, &envelope, timeout)
            .await
            .map_err(|e| {
                error!(
                    agent_id = %self.agent_id,
                    error = %e,
                    "Agent did not acknowledge its configuration; connection not used"
                );
                AgentProtocolError::ConnectionFailed(format!(
                    "agent did not acknowledge its configuration: {e}"
                ))
            })?;

        if !matches!(response.decision, crate::Decision::Allow) {
            let reason = match &response.decision {
                crate::Decision::Block { body, status, .. } => {
                    body.clone().unwrap_or_else(|| format!("status {status}"))
                }
                other => format!("{other:?}"),
            };
            error!(
                agent_id = %self.agent_id,
                reason = %reason,
                "Agent rejected its configuration; connection not used"
            );
            return Err(AgentProtocolError::ConnectionFailed(format!(
                "agent rejected its configuration: {reason}"
            )));
        }

        info!(agent_id = %self.agent_id, "Agent accepted its configuration");
        Ok(())
    }

    /// Get negotiated capabilities.
    pub async fn capabilities(&self) -> Option<AgentCapabilities> {
        self.capabilities.read().await.clone()
    }

    /// Check if connected.
    pub async fn is_connected(&self) -> bool {
        *self.connected.read().await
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

    /// Send a request complete event.
    pub async fn send_request_complete(
        &self,
        correlation_id: &str,
        event: &crate::RequestCompleteEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::RequestComplete, correlation_id, event)
            .await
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

    /// Send a guardrail inspect event.
    pub async fn send_guardrail_inspect(
        &self,
        correlation_id: &str,
        event: &crate::GuardrailInspectEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event(MessageType::GuardrailInspect, correlation_id, event)
            .await
    }

    /// Send a configure event.
    ///
    /// Unlike the typed events, a configure payload is arbitrary operator
    /// configuration with no correlation id of its own, so one is added here.
    /// The server needs it to address its reply, and `send_event` no longer
    /// injects one.
    pub async fn send_configure(
        &self,
        correlation_id: &str,
        event: &serde_json::Value,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_configure_with_timeout(correlation_id, event, self.timeout)
            .await
    }

    async fn send_configure_with_timeout(
        &self,
        correlation_id: &str,
        event: &serde_json::Value,
        timeout: Duration,
    ) -> Result<AgentResponse, AgentProtocolError> {
        let mut payload = event.clone();
        match payload.as_object_mut() {
            Some(obj) => {
                obj.insert(
                    "correlation_id".to_string(),
                    serde_json::Value::String(correlation_id.to_string()),
                );
            }
            // A non-object payload has nowhere to put the id. Wrapping it would
            // change the shape agents are told to expect, so send it as-is and
            // let the server fall back to an empty id rather than silently
            // reshaping an operator's configuration.
            None => {
                warn!(
                    correlation_id = %correlation_id,
                    "Configure payload is not a JSON object; sending without a correlation id"
                );
            }
        }
        self.send_event_with_timeout(MessageType::Configure, correlation_id, &payload, timeout)
            .await
    }

    /// Send a binary request body chunk event (zero-copy path).
    ///
    /// This method avoids base64 encoding when using MessagePack encoding,
    /// sending raw bytes directly over the wire for better throughput.
    ///
    /// # Performance
    ///
    /// When MessagePack encoding is negotiated:
    /// - Bytes are serialized directly (no base64 encode/decode)
    /// - Reduces CPU usage and latency for large bodies
    ///
    /// When JSON encoding is used:
    /// - Falls back to base64 encoding for JSON compatibility
    pub async fn send_request_body_chunk_binary(
        &self,
        event: &crate::BinaryRequestBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        let correlation_id = &event.correlation_id;
        self.send_binary_body_chunk(
            MessageType::RequestBodyChunk,
            correlation_id,
            &event.data,
            event.is_last,
            event.total_size,
            event.chunk_index,
            Some(event.bytes_received),
            None,
        )
        .await
    }

    /// Send a binary response body chunk event (zero-copy path).
    ///
    /// This method avoids base64 encoding when using MessagePack encoding,
    /// sending raw bytes directly over the wire for better throughput.
    pub async fn send_response_body_chunk_binary(
        &self,
        event: &crate::BinaryResponseBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        let correlation_id = &event.correlation_id;
        self.send_binary_body_chunk(
            MessageType::ResponseBodyChunk,
            correlation_id,
            &event.data,
            event.is_last,
            event.total_size,
            event.chunk_index,
            None,
            Some(event.bytes_sent),
        )
        .await
    }

    /// Internal helper to send binary body chunks with encoding-aware serialization.
    #[allow(clippy::too_many_arguments)]
    async fn send_binary_body_chunk(
        &self,
        msg_type: MessageType,
        correlation_id: &str,
        data: &bytes::Bytes,
        is_last: bool,
        total_size: Option<usize>,
        chunk_index: u32,
        bytes_received: Option<usize>,
        bytes_sent: Option<usize>,
    ) -> Result<AgentResponse, AgentProtocolError> {
        // Get the current encoding
        let encoding = *self.encoding.read().await;

        // Serialize body chunk using encoding-optimized format
        let payload_bytes = match encoding {
            UdsEncoding::Json => {
                // JSON path: must use base64 encoding for binary data
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                let json = serde_json::json!({
                    "correlation_id": correlation_id,
                    "data": STANDARD.encode(data),
                    "is_last": is_last,
                    "total_size": total_size,
                    "chunk_index": chunk_index,
                    "bytes_received": bytes_received,
                    "bytes_sent": bytes_sent,
                });
                serde_json::to_vec(&json)
                    .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?
            }
            UdsEncoding::MessagePack => {
                // MessagePack path: raw bytes via serde_bytes for zero-copy serialization
                #[derive(serde::Serialize)]
                struct BinaryBodyChunk<'a> {
                    correlation_id: &'a str,
                    #[serde(with = "serde_bytes")]
                    data: &'a [u8],
                    is_last: bool,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    total_size: Option<usize>,
                    chunk_index: u32,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    bytes_received: Option<usize>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    bytes_sent: Option<usize>,
                }
                let chunk = BinaryBodyChunk {
                    correlation_id,
                    data: data.as_ref(),
                    is_last,
                    total_size,
                    chunk_index,
                    bytes_received,
                    bytes_sent,
                };
                encoding.serialize(&chunk)?
            }
        };

        // A chunk over the size limit fails this call, here, before anything
        // is registered or queued; see `check_payload_size`.
        check_payload_size(&payload_bytes)?;

        // Register the call. Dropping `call` removes the registration, whether
        // the call returns early, times out or is dropped by its caller.
        let call = self.pending.register(correlation_id);

        // The reader marks the connection closed before it ends the waiting
        // calls, so a call that registers after that has nobody to answer it:
        // fail it now rather than at its timeout. Serializing took time since
        // the connection was last seen to be open.
        if !*self.connected.read().await {
            return Err(AgentProtocolError::ConnectionClosed);
        }

        // Send message
        {
            let outbound = self.outbound_tx.lock().await;
            if let Some(tx) = outbound.as_ref() {
                tx.send((msg_type, payload_bytes))
                    .await
                    .map_err(|_| AgentProtocolError::ConnectionClosed)?;
            } else {
                return Err(AgentProtocolError::ConnectionClosed);
            }
        }

        let _in_flight = InFlight::enter(&self.in_flight);

        // Wait for response with timeout
        call.wait(self.timeout)
            .await
            .map_err(|e| wait_error(e, self.timeout))
    }

    /// Send an event and wait for response.
    async fn send_event<T: serde::Serialize>(
        &self,
        msg_type: MessageType,
        correlation_id: &str,
        event: &T,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.send_event_with_timeout(msg_type, correlation_id, event, self.timeout)
            .await
    }

    /// Send an event and wait up to `timeout` for its response.
    async fn send_event_with_timeout<T: serde::Serialize>(
        &self,
        msg_type: MessageType,
        correlation_id: &str,
        event: &T,
        timeout: Duration,
    ) -> Result<AgentResponse, AgentProtocolError> {
        // Once the reader has seen the socket close, nothing will answer: fail
        // now rather than queue the event and wait out the full timeout.
        if !*self.connected.read().await {
            return Err(AgentProtocolError::ConnectionClosed);
        }

        // Get the current encoding
        let encoding = *self.encoding.read().await;

        // Serialize event using negotiated encoding
        let payload_bytes = match encoding {
            UdsEncoding::Json => {
                // JSON path: use Value mutation for backwards compatibility
                let mut payload = serde_json::to_value(event)
                    .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert(
                        "correlation_id".to_string(),
                        serde_json::Value::String(correlation_id.to_string()),
                    );
                }
                serde_json::to_vec(&payload)
                    .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?
            }
            UdsEncoding::MessagePack => {
                // The event is serialized as it stands. This used to go through
                // a wrapper struct that added `correlation_id` alongside a
                // `#[serde(flatten)]`ed event, which emitted the key *twice*
                // for the six event types that already carry one of their own.
                // JSON never showed it, because the branch above mutates a
                // `Value` and the second insert overwrites the first; a
                // MessagePack map keeps both entries, and the server's derived
                // `Deserialize` rejects the payload with "duplicate field". The
                // correlation id is part of every typed event already —
                // `send_configure` puts one into its untyped payload before
                // handing it over.
                encoding.serialize(event)?
            }
        };

        // An event over the size limit fails this call, here, before anything
        // is registered or queued; see `check_payload_size`.
        check_payload_size(&payload_bytes)?;

        // Register the call. Dropping `call` removes the registration, whether
        // the call returns early, times out or is dropped by its caller.
        let call = self.pending.register(correlation_id);

        // The reader marks the connection closed before it ends the waiting
        // calls, so a call that registers after that has nobody to answer it:
        // fail it now rather than at its timeout. Serializing took time since
        // the connection was last seen to be open.
        if !*self.connected.read().await {
            return Err(AgentProtocolError::ConnectionClosed);
        }

        // Send message
        {
            let outbound = self.outbound_tx.lock().await;
            if let Some(tx) = outbound.as_ref() {
                tx.send((msg_type, payload_bytes))
                    .await
                    .map_err(|_| AgentProtocolError::ConnectionClosed)?;
            } else {
                return Err(AgentProtocolError::ConnectionClosed);
            }
        }

        let _in_flight = InFlight::enter(&self.in_flight);

        // Wait for response with timeout
        call.wait(timeout).await.map_err(|e| wait_error(e, timeout))
    }

    /// Send a cancel request for a specific correlation ID.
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

        // Remove pending request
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

    /// Send a ping.
    pub async fn ping(&self) -> Result<(), AgentProtocolError> {
        let seq = self.ping_sequence.fetch_add(1, Ordering::Relaxed);
        let ping = serde_json::json!({
            "sequence": seq,
            "timestamp_ms": now_ms(),
        });

        let payload = serde_json::to_vec(&ping)
            .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;

        let outbound = self.outbound_tx.lock().await;
        if let Some(tx) = outbound.as_ref() {
            tx.send((MessageType::Ping, payload))
                .await
                .map_err(|_| AgentProtocolError::ConnectionClosed)?;
        }

        Ok(())
    }

    /// Close the connection.
    pub async fn close(&self) -> Result<(), AgentProtocolError> {
        *self.connected.write().await = false;
        *self.outbound_tx.lock().await = None;
        Ok(())
    }

    /// Get in-flight request count.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Get agent ID.
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Check if the agent has requested flow control pause.
    ///
    /// Returns true if the agent sent a `FlowAction::Pause` signal,
    /// indicating it cannot accept more requests.
    pub async fn is_paused(&self) -> bool {
        matches!(*self.flow_state.read().await, FlowState::Paused)
    }

    /// Last health state the agent reported, as the protocol's numeric
    /// `HealthState`: 1 healthy, 2 degraded, 3 draining, 4 unhealthy.
    pub async fn health_state(&self) -> i32 {
        *self.health_state.read().await
    }

    /// Check if the agent last reported itself healthy.
    pub async fn is_healthy(&self) -> bool {
        *self.health_state.read().await == HEALTH_STATE_HEALTHY
    }

    /// Check if the transport can accept new requests.
    ///
    /// Returns false if the agent has requested a flow control pause, or
    /// last reported itself draining or unhealthy.
    pub async fn can_accept_requests(&self) -> bool {
        !self.is_paused().await && health_accepts_requests(*self.health_state.read().await)
    }
}

/// The health state in a `HealthStatus` message, as the protocol's numeric
/// `HealthState`.
///
/// The state may be the number the gRPC protocol uses, or a
/// [`HealthState`](super::HealthState) as this crate serializes it
/// (`{"status": "unhealthy", ...}`). Only the number used to be read, so
/// a [`HealthStatus`](super::HealthStatus) sent as is was ignored.
fn parse_health_state(encoding: UdsEncoding, payload: &[u8]) -> Option<i32> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum WireState {
        Code(i64),
        State(super::HealthState),
    }
    #[derive(serde::Deserialize)]
    struct HealthStatusMsg {
        state: Option<WireState>,
    }
    let message = encoding.deserialize::<HealthStatusMsg>(payload).ok()?;
    Some(match message.state? {
        WireState::Code(code) => i32::try_from(code).ok()?,
        WireState::State(super::HealthState::Healthy) => HEALTH_STATE_HEALTHY,
        WireState::State(super::HealthState::Degraded { .. }) => HEALTH_STATE_DEGRADED,
        WireState::State(super::HealthState::Draining { .. }) => HEALTH_STATE_DRAINING,
        WireState::State(super::HealthState::Unhealthy { .. }) => HEALTH_STATE_UNHEALTHY,
    })
}

/// The action in a `FlowControl` message, as the protocol's numeric
/// `FlowAction`.
///
/// Like the health state, the action may be a number or a
/// [`FlowAction`](super::FlowAction) as this crate serializes it
/// (`{"type": "pause"}`).
fn parse_flow_action(encoding: UdsEncoding, payload: &[u8]) -> Option<i32> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum WireAction {
        Code(i64),
        Action(super::FlowAction),
    }
    #[derive(serde::Deserialize)]
    struct FlowControlMsg {
        action: Option<WireAction>,
    }
    let message = encoding.deserialize::<FlowControlMsg>(payload).ok()?;
    Some(match message.action? {
        WireAction::Code(code) => i32::try_from(code).ok()?,
        WireAction::Action(super::FlowAction::Pause) => FLOW_ACTION_PAUSE,
        WireAction::Action(super::FlowAction::Resume) => FLOW_ACTION_RESUME,
        // A capacity update is not a pause or a resume.
        WireAction::Action(super::FlowAction::UpdateCapacity { .. }) => FLOW_ACTION_UPDATE_CAPACITY,
    })
}

/// The error for a call that ended without a response.
fn wait_error(error: WaitError, timeout: Duration) -> AgentProtocolError {
    match error {
        WaitError::TimedOut => AgentProtocolError::Timeout(timeout),
        WaitError::Closed => AgentProtocolError::ConnectionClosed,
    }
}

/// Check that a payload is small enough to be sent as one message.
///
/// The message is the payload and its type byte, which is what [`read_message`]
/// holds to [`MAX_UDS_MESSAGE_SIZE`], so the payload must be one byte smaller.
///
/// [`write_message`] makes this check, and so does every call that sends an
/// event, before it queues the event for a writer task. A payload that is
/// refused only at the writer has no way to tell its call, which waits for a
/// response that cannot come; refused where the call is made, it fails that
/// call and nothing else.
///
/// # Errors
///
/// Returns [`AgentProtocolError::MessageTooLarge`] if the message would be
/// larger than [`MAX_UDS_MESSAGE_SIZE`]. Its `size` is that of the message,
/// the payload plus the type byte, as [`read_message`] reports it.
pub(crate) fn check_payload_size(payload: &[u8]) -> Result<(), AgentProtocolError> {
    let message_len = payload.len() + 1;
    if message_len > MAX_UDS_MESSAGE_SIZE {
        return Err(AgentProtocolError::MessageTooLarge {
            size: message_len,
            max: MAX_UDS_MESSAGE_SIZE,
        });
    }
    Ok(())
}

/// Write a message to the stream.
///
/// # Errors
///
/// Returns [`AgentProtocolError::MessageTooLarge`], before anything is
/// written, if the message (the payload and its type byte) is larger than
/// [`MAX_UDS_MESSAGE_SIZE`]; the largest payload is one byte less. Returns
/// [`AgentProtocolError::Io`] if the stream cannot be written to or flushed.
pub async fn write_message<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg_type: MessageType,
    payload: &[u8],
) -> Result<(), AgentProtocolError> {
    check_payload_size(payload)?;

    // Write length (4 bytes, big-endian) - includes type byte
    let total_len = (payload.len() + 1) as u32;
    writer.write_all(&total_len.to_be_bytes()).await?;

    // Write message type (1 byte)
    writer.write_all(&[msg_type as u8]).await?;

    // Write payload
    writer.write_all(payload).await?;
    writer.flush().await?;

    Ok(())
}

/// Read a message from the stream.
pub async fn read_message<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(MessageType, Vec<u8>), AgentProtocolError> {
    // Read length (4 bytes, big-endian)
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(AgentProtocolError::ConnectionClosed);
        }
        Err(e) => return Err(e.into()),
    }

    let total_len = u32::from_be_bytes(len_bytes) as usize;

    if total_len == 0 {
        return Err(AgentProtocolError::InvalidMessage(
            "Zero-length message".to_string(),
        ));
    }

    if total_len > MAX_UDS_MESSAGE_SIZE {
        return Err(AgentProtocolError::MessageTooLarge {
            size: total_len,
            max: MAX_UDS_MESSAGE_SIZE,
        });
    }

    // Read message type (1 byte)
    let mut type_byte = [0u8; 1];
    reader.read_exact(&mut type_byte).await?;
    let msg_type = MessageType::try_from(type_byte[0])?;

    // Read payload
    let payload_len = total_len - 1;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    Ok((msg_type, payload))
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

    #[test]
    fn test_message_type_roundtrip() {
        let types = [
            MessageType::HandshakeRequest,
            MessageType::HandshakeResponse,
            MessageType::RequestHeaders,
            MessageType::AgentResponse,
            MessageType::HealthStatus,
            MessageType::Ping,
            MessageType::Pong,
        ];

        for msg_type in types {
            let byte = msg_type as u8;
            let parsed = MessageType::try_from(byte).unwrap();
            assert_eq!(parsed, msg_type);
        }
    }

    #[test]
    fn test_invalid_message_type() {
        let result = MessageType::try_from(0xFF);
        assert!(result.is_err());
    }

    #[test]
    fn test_handshake_serialization() {
        let req = UdsHandshakeRequest {
            supported_versions: vec![2],
            proxy_id: "test-proxy".to_string(),
            proxy_version: "1.0.0".to_string(),
            config: None,
            supported_encodings: vec![],
        };

        let json = serde_json::to_string(&req).unwrap();
        let parsed: UdsHandshakeRequest = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.supported_versions, vec![2]);
        assert_eq!(parsed.proxy_id, "test-proxy");
    }

    #[tokio::test]
    async fn test_write_read_message() {
        use tokio::io::duplex;

        let (mut client, mut server) = duplex(1024);

        // Write from client
        let payload = b"test payload";
        write_message(&mut client, MessageType::Ping, payload)
            .await
            .unwrap();

        // Read from server
        let (msg_type, data) = read_message(&mut server).await.unwrap();
        assert_eq!(msg_type, MessageType::Ping);
        assert_eq!(data, payload);
    }

    #[test]
    fn test_binary_body_chunk_json_serialization() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let data = bytes::Bytes::from_static(b"test binary data with \x00 null bytes");
        let correlation_id = "test-123";

        // JSON encoding must use base64
        let json = serde_json::json!({
            "correlation_id": correlation_id,
            "data": STANDARD.encode(&data),
            "is_last": true,
            "total_size": 100usize,
            "chunk_index": 0u32,
            "bytes_received": 100usize,
        });

        let serialized = serde_json::to_vec(&json).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&serialized).unwrap();

        // Verify base64 can be decoded back to original
        let data_field = parsed["data"].as_str().unwrap();
        let decoded = STANDARD.decode(data_field).unwrap();
        assert_eq!(decoded, data.as_ref());
    }

    #[test]
    #[cfg(feature = "binary-uds")]
    fn test_binary_body_chunk_msgpack_serialization() {
        let data = bytes::Bytes::from_static(b"test binary data with \x00 null bytes");
        let correlation_id = "test-123";

        // MessagePack uses serde_bytes for efficient serialization
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct BinaryBodyChunk {
            correlation_id: String,
            #[serde(with = "serde_bytes")]
            data: Vec<u8>,
            is_last: bool,
            chunk_index: u32,
        }

        let chunk = BinaryBodyChunk {
            correlation_id: correlation_id.to_string(),
            data: data.to_vec(),
            is_last: true,
            chunk_index: 0,
        };

        // Serialize with MessagePack
        let serialized = rmp_serde::to_vec(&chunk).unwrap();

        // Deserialize and verify
        let parsed: BinaryBodyChunk = rmp_serde::from_slice(&serialized).unwrap();
        assert_eq!(parsed.correlation_id, correlation_id);
        assert_eq!(parsed.data, data.as_ref());
        assert!(parsed.is_last);

        // Verify MessagePack is more compact than JSON+base64 for binary data
        use base64::Engine as _;
        let json_size = serde_json::to_vec(&serde_json::json!({
            "correlation_id": correlation_id,
            "data": base64::engine::general_purpose::STANDARD.encode(&data),
            "is_last": true,
            "chunk_index": 0u32,
        }))
        .unwrap()
        .len();

        // MessagePack should be smaller (raw bytes vs base64 ~33% overhead)
        assert!(
            serialized.len() < json_size,
            "MessagePack ({}) should be smaller than JSON+base64 ({})",
            serialized.len(),
            json_size
        );
    }

    #[test]
    fn test_uds_encoding_default() {
        assert_eq!(UdsEncoding::default(), UdsEncoding::Json);
    }

    #[test]
    fn test_uds_encoding_serialize_json() {
        let encoding = UdsEncoding::Json;
        let value = serde_json::json!({"key": "value"});
        let serialized = encoding.serialize(&value).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(parsed, value);
    }

    #[test]
    #[cfg(feature = "binary-uds")]
    fn test_uds_encoding_serialize_msgpack() {
        let encoding = UdsEncoding::MessagePack;
        let value = serde_json::json!({"key": "value"});
        let serialized = encoding.serialize(&value).unwrap();
        // Verify it's valid MessagePack by deserializing
        let parsed: serde_json::Value = rmp_serde::from_slice(&serialized).unwrap();
        assert_eq!(parsed, value);
    }
}

#[cfg(all(test, feature = "binary-uds"))]
mod messagepack_partial_deserialize {
    use super::*;

    /// The server reads only the correlation id out of an event payload,
    /// without deserializing the whole event. That works with JSON because a
    /// map can be read field by field, and it works with MessagePack only if
    /// structs are encoded as maps too.
    ///
    /// `rmp_serde::to_vec` encodes them positionally as arrays, which saves a
    /// few bytes and makes a subset struct fail with `LengthMismatch`. The
    /// symptom was not an error anyone saw: the server fell back to an empty
    /// correlation id, answered with it, and the proxy — which matches
    /// responses by correlation id — waited until its timeout. Enabling
    /// `binary-uds` made every agent call hang.
    ///
    /// The existing round-trip test did not catch it because it deserializes
    /// the *whole* struct, which positional encoding handles fine.
    #[test]
    fn a_subset_of_fields_can_be_read_from_an_encoded_event() {
        #[derive(serde::Serialize)]
        struct FullEvent {
            correlation_id: String,
            method: String,
            uri: String,
            headers: Vec<(String, String)>,
        }

        #[derive(serde::Deserialize)]
        struct CorrelationIdOnly {
            #[serde(default)]
            correlation_id: String,
        }

        let event = FullEvent {
            correlation_id: "cid-42".to_string(),
            method: "GET".to_string(),
            uri: "/x".to_string(),
            headers: vec![("host".to_string(), "example.com".to_string())],
        };

        let encoded = UdsEncoding::MessagePack
            .serialize(&event)
            .expect("event should serialize");

        let partial: CorrelationIdOnly = UdsEncoding::MessagePack
            .deserialize(&encoded)
            .expect("a subset of fields must be readable from the encoding");

        assert_eq!(partial.correlation_id, "cid-42");
    }

    /// The same property for JSON, so the test above is not passing merely
    /// because both encodings changed together.
    #[test]
    fn json_supports_the_same_partial_read() {
        #[derive(serde::Serialize)]
        struct FullEvent {
            correlation_id: String,
            method: String,
        }
        #[derive(serde::Deserialize)]
        struct CorrelationIdOnly {
            #[serde(default)]
            correlation_id: String,
        }

        let encoded = UdsEncoding::Json
            .serialize(&FullEvent {
                correlation_id: "cid-7".to_string(),
                method: "POST".to_string(),
            })
            .unwrap();
        let partial: CorrelationIdOnly = UdsEncoding::Json.deserialize(&encoded).unwrap();
        assert_eq!(partial.correlation_id, "cid-7");
    }
}

/// An in-process agent on a Unix socket, for tests that need the agent to
/// send control messages of its own.
#[cfg(test)]
pub(crate) mod test_agent {
    use super::*;
    use tokio::net::UnixListener;
    use tokio::sync::broadcast;

    /// Accepts any number of connections, completes each handshake (JSON),
    /// answers every request headers event with an allow, and sends every
    /// message given to [`Self::send`] on every open connection.
    pub(crate) struct ControlAgent {
        _dir: tempfile::TempDir,
        pub(crate) socket_path: String,
        outbound: broadcast::Sender<(MessageType, Vec<u8>)>,
        server: tokio::task::JoinHandle<()>,
    }

    impl ControlAgent {
        pub(crate) async fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("agent.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let (outbound, _) = broadcast::channel::<(MessageType, Vec<u8>)>(64);
            let to_connections = outbound.clone();

            let server = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut control = to_connections.subscribe();
                    tokio::spawn(async move {
                        let (read_half, write_half) = stream.into_split();
                        let mut reader = BufReader::new(read_half);
                        let mut writer = BufWriter::new(write_half);

                        let Ok((MessageType::HandshakeRequest, _)) =
                            read_message(&mut reader).await
                        else {
                            return;
                        };
                        let handshake = UdsHandshakeResponse {
                            protocol_version: PROTOCOL_VERSION_2,
                            capabilities: UdsCapabilities {
                                agent_id: "control-agent".to_string(),
                                name: "Control Agent".to_string(),
                                version: "1.0.0".to_string(),
                                supported_events: vec![1],
                                features: UdsFeatures::default(),
                                limits: UdsLimits::default(),
                            },
                            success: true,
                            error: None,
                            encoding: UdsEncoding::Json,
                        };
                        if write_message(
                            &mut writer,
                            MessageType::HandshakeResponse,
                            &serde_json::to_vec(&handshake).unwrap(),
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }

                        loop {
                            tokio::select! {
                                message = control.recv() => {
                                    let Ok((msg_type, payload)) = message else { return };
                                    if write_message(&mut writer, msg_type, &payload).await.is_err() {
                                        return;
                                    }
                                }
                                event = read_message(&mut reader) => {
                                    let Ok((msg_type, payload)) = event else { return };
                                    if msg_type != MessageType::RequestHeaders {
                                        continue;
                                    }
                                    let event: serde_json::Value =
                                        serde_json::from_slice(&payload).unwrap();
                                    let correlation_id = event["correlation_id"]
                                        .as_str()
                                        .unwrap_or_default()
                                        .to_string();
                                    let mut response = AgentResponse::default_allow();
                                    response.audit.custom.insert(
                                        "correlation_id".to_string(),
                                        serde_json::Value::String(correlation_id),
                                    );
                                    if write_message(
                                        &mut writer,
                                        MessageType::AgentResponse,
                                        &serde_json::to_vec(&response).unwrap(),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                }
            });

            Self {
                socket_path: socket_path.display().to_string(),
                _dir: dir,
                outbound,
                server,
            }
        }

        /// Send a message, JSON-encoded, on every open connection.
        pub(crate) fn send(&self, msg_type: MessageType, message: &impl serde::Serialize) {
            let _ = self
                .outbound
                .send((msg_type, serde_json::to_vec(message).unwrap()));
        }
    }

    impl Drop for ControlAgent {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    /// Wait, up to two seconds, until `condition` holds.
    pub(crate) async fn eventually<F, Fut>(what: &str, mut condition: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !condition().await {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// #904: what the agent reports about itself reaches the client's own state.
#[cfg(test)]
mod agent_reported_state {
    use super::test_agent::{eventually, ControlAgent};
    use super::*;
    use crate::v2::{FlowControlSignal, HealthStatus};

    async fn connected_client(agent: &ControlAgent) -> AgentClientV2Uds {
        let client = AgentClientV2Uds::new(
            "control-agent",
            agent.socket_path.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        client.connect().await.unwrap();
        client
    }

    #[tokio::test]
    async fn a_pause_stops_requests_and_a_resume_lets_them_through_again() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;
        assert!(client.can_accept_requests().await);

        agent.send(MessageType::FlowControl, &FlowControlSignal::pause_all());
        eventually("the client sees the pause", || client.is_paused()).await;
        assert!(!client.can_accept_requests().await);

        agent.send(MessageType::FlowControl, &FlowControlSignal::resume_all());
        eventually("the client sees the resume", || {
            client.can_accept_requests()
        })
        .await;
        assert!(!client.is_paused().await);
    }

    #[tokio::test]
    async fn an_unhealthy_report_stops_requests_and_a_healthy_one_restores_them() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;
        assert!(client.is_healthy().await);

        agent.send(
            MessageType::HealthStatus,
            &HealthStatus::unhealthy("control-agent", "out of memory", true),
        );
        eventually("the client sees the agent unhealthy", || async {
            !client.is_healthy().await
        })
        .await;
        assert_eq!(client.health_state().await, 4);
        assert!(!client.can_accept_requests().await);

        agent.send(
            MessageType::HealthStatus,
            &HealthStatus::healthy("control-agent"),
        );
        eventually("the client sees the agent healthy", || client.is_healthy()).await;
        assert!(client.can_accept_requests().await);
    }

    #[tokio::test]
    async fn numeric_states_as_in_the_grpc_protocol_are_understood_too() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

        agent.send(
            MessageType::HealthStatus,
            &serde_json::json!({"agent_id": "control-agent", "state": 4}),
        );
        eventually("the client sees the agent unhealthy", || async {
            client.health_state().await == 4
        })
        .await;
        agent.send(
            MessageType::HealthStatus,
            &serde_json::json!({"agent_id": "control-agent", "state": 1}),
        );
        eventually("the client sees the agent healthy", || client.is_healthy()).await;

        agent.send(MessageType::FlowControl, &serde_json::json!({"action": 1}));
        eventually("the client sees the pause", || client.is_paused()).await;
        agent.send(MessageType::FlowControl, &serde_json::json!({"action": 2}));
        eventually("the client sees the resume", || {
            client.can_accept_requests()
        })
        .await;
    }

    #[tokio::test]
    async fn a_degraded_agent_still_takes_requests() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

        agent.send(
            MessageType::HealthStatus,
            &HealthStatus::degraded("control-agent", vec!["ml".to_string()], 2.0),
        );
        eventually("the client sees the agent degraded", || async {
            client.health_state().await == 2
        })
        .await;
        assert!(client.can_accept_requests().await);
    }

    #[test]
    fn health_and_flow_messages_are_read_in_both_shapes() {
        let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
        let enc = UdsEncoding::Json;

        let unhealthy = serde_json::to_vec(&HealthStatus::unhealthy("a", "x", false)).unwrap();
        assert_eq!(parse_health_state(enc, &unhealthy), Some(4));
        let draining = json(serde_json::json!({"state": {"status": "draining", "eta_ms": null}}));
        assert_eq!(parse_health_state(enc, &draining), Some(3));
        assert_eq!(
            parse_health_state(enc, &json(serde_json::json!({"state": 2}))),
            Some(2)
        );
        assert_eq!(parse_health_state(enc, &json(serde_json::json!({}))), None);
        assert_eq!(parse_health_state(enc, b"not json"), None);

        let pause = serde_json::to_vec(&FlowControlSignal::pause_all()).unwrap();
        assert_eq!(parse_flow_action(enc, &pause), Some(FLOW_ACTION_PAUSE));
        let resume = serde_json::to_vec(&FlowControlSignal::resume_all()).unwrap();
        assert_eq!(parse_flow_action(enc, &resume), Some(FLOW_ACTION_RESUME));
        let capacity = json(serde_json::json!({
            "action": {"type": "update_capacity", "buffer_available": 10}
        }));
        assert_eq!(
            parse_flow_action(enc, &capacity),
            Some(FLOW_ACTION_UPDATE_CAPACITY)
        );
        assert_eq!(
            parse_flow_action(enc, &json(serde_json::json!({"action": 1}))),
            Some(1)
        );
    }

    #[cfg(feature = "binary-uds")]
    #[test]
    fn health_and_flow_messages_are_read_from_messagepack() {
        let enc = UdsEncoding::MessagePack;
        let unhealthy = enc
            .serialize(&HealthStatus::unhealthy("a", "x", false))
            .unwrap();
        assert_eq!(parse_health_state(enc, &unhealthy), Some(4));
        let pause = enc.serialize(&FlowControlSignal::pause_all()).unwrap();
        assert_eq!(parse_flow_action(enc, &pause), Some(FLOW_ACTION_PAUSE));
    }

    #[test]
    fn flow_actions_move_between_normal_and_paused_only() {
        use FlowState::*;
        assert_eq!(apply_flow_action(Normal, FLOW_ACTION_PAUSE), Paused);
        assert_eq!(apply_flow_action(Paused, FLOW_ACTION_RESUME), Normal);
        assert_eq!(
            apply_flow_action(Paused, FLOW_ACTION_UPDATE_CAPACITY),
            Paused
        );
        assert_eq!(apply_flow_action(Paused, 99), Paused);
        assert_eq!(apply_flow_action(Draining, FLOW_ACTION_RESUME), Draining);
    }
}

/// A message over the size limit fails the call that carries it, and nothing
/// else: the connection stays open for the calls that follow.
///
/// Before, such a message was queued like any other. The writer task refused
/// it, ended, and closed its half of the socket, so the call waited for a
/// connection that was going away and every other call on the connection
/// failed with it.
#[cfg(test)]
mod oversized_messages {
    use super::test_agent::ControlAgent;
    use super::*;
    use crate::{AgentProtocolError, RequestHeadersEvent, RequestMetadata};
    use std::collections::HashMap;
    use std::future::Future;
    use std::task::Poll;

    async fn connected_client(agent: &ControlAgent) -> AgentClientV2Uds {
        connected_client_with_timeout(agent, Duration::from_secs(5)).await
    }

    async fn connected_client_with_timeout(
        agent: &ControlAgent,
        timeout: Duration,
    ) -> AgentClientV2Uds {
        let client = AgentClientV2Uds::new("control-agent", agent.socket_path.clone(), timeout)
            .await
            .unwrap();
        client.connect().await.unwrap();
        client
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

    /// An event whose JSON is just over `MAX_UDS_MESSAGE_SIZE`.
    fn oversized_request_headers(correlation_id: &str) -> RequestHeadersEvent {
        let mut headers = HashMap::new();
        headers.insert(
            "x-large".to_string(),
            vec!["a".repeat(MAX_UDS_MESSAGE_SIZE)],
        );
        request_headers(correlation_id, headers)
    }

    fn assert_too_large(result: Result<AgentResponse, AgentProtocolError>) {
        match result {
            Err(AgentProtocolError::MessageTooLarge { size, max }) => {
                assert_eq!(max, MAX_UDS_MESSAGE_SIZE);
                assert!(size > max, "size {size} is not over the limit {max}");
            }
            other => panic!("expected MessageTooLarge, got {other:?}"),
        }
    }

    /// The type byte counts toward the limit, as `read_message` counts it:
    /// a payload of `MAX_UDS_MESSAGE_SIZE` bytes makes a message that the
    /// reading side refuses, so the writing side must too.
    #[test]
    fn the_size_check_counts_the_type_byte() {
        let payload = vec![0u8; MAX_UDS_MESSAGE_SIZE];

        assert!(check_payload_size(&payload[..MAX_UDS_MESSAGE_SIZE - 1]).is_ok());
        match check_payload_size(&payload) {
            Err(AgentProtocolError::MessageTooLarge { size, max }) => {
                assert_eq!(size, MAX_UDS_MESSAGE_SIZE + 1);
                assert_eq!(max, MAX_UDS_MESSAGE_SIZE);
            }
            other => panic!("expected MessageTooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_largest_payload_that_is_written_is_read() {
        let payload = vec![7u8; MAX_UDS_MESSAGE_SIZE - 1];
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);

        let (written, read) = tokio::join!(
            write_message(&mut writer, MessageType::Ping, &payload),
            read_message(&mut reader),
        );

        written.expect("the largest payload is written");
        let (msg_type, received) = read.expect("and read");
        assert_eq!(msg_type, MessageType::Ping);
        assert_eq!(received.len(), payload.len());

        // One byte more is refused, and nothing of it is written.
        let too_large = vec![7u8; MAX_UDS_MESSAGE_SIZE];
        assert!(matches!(
            write_message(&mut writer, MessageType::Ping, &too_large).await,
            Err(AgentProtocolError::MessageTooLarge { .. })
        ));
        drop(writer);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "{} bytes of a refused message", rest.len());
    }

    #[tokio::test]
    async fn an_event_over_the_limit_fails_with_the_size_error() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

        let result = client
            .send_request_headers("cid-big", &oversized_request_headers("cid-big"))
            .await;

        assert_too_large(result);
    }

    #[tokio::test]
    async fn a_normal_event_after_an_oversized_one_still_gets_its_answer() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

        let refused = client
            .send_request_headers("cid-big", &oversized_request_headers("cid-big"))
            .await;
        assert_too_large(refused);

        let answer = client
            .send_request_headers("cid-small", &request_headers("cid-small", HashMap::new()))
            .await
            .expect("the connection is still usable");
        assert!(matches!(answer.decision, crate::Decision::Allow));
        assert!(client.is_connected().await);
    }

    /// A refused call registers nothing, so it cannot replace the call that
    /// waits under the same correlation id (a registration replaces the one
    /// before it, and ends that call's wait).
    #[tokio::test]
    async fn a_refused_call_leaves_a_live_call_with_the_same_id_alone() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;
        let live = client.pending.register("cid-same");

        let refused = client
            .send_request_headers("cid-same", &oversized_request_headers("cid-same"))
            .await;
        assert_too_large(refused);

        assert!(
            client
                .pending
                .complete("cid-same", AgentResponse::default_allow()),
            "the live call lost its registration"
        );
        live.wait(Duration::from_secs(1))
            .await
            .expect("the live call is answered");
    }

    /// A body chunk of `size` bytes of data.
    fn body_chunk(correlation_id: &str, size: usize) -> crate::BinaryRequestBodyChunkEvent {
        crate::BinaryRequestBodyChunkEvent {
            correlation_id: correlation_id.to_string(),
            data: bytes::Bytes::from(vec![0u8; size]),
            is_last: false,
            total_size: None,
            chunk_index: 0,
            bytes_received: 0,
        }
    }

    /// The agent negotiated JSON, so a chunk is sent base64-encoded, which is
    /// a third larger than the data: 12 MiB of data is over the limit once
    /// encoded.
    const OVERSIZED_CHUNK: usize = 12 * 1024 * 1024;

    /// The same for the chunk path, which has its own registration.
    #[tokio::test]
    async fn a_refused_body_chunk_leaves_a_live_call_with_the_same_id_alone() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;
        let live = client.pending.register("cid-chunk");

        let refused = client
            .send_request_body_chunk_binary(&body_chunk("cid-chunk", OVERSIZED_CHUNK))
            .await;
        assert_too_large(refused);

        assert!(
            client
                .pending
                .complete("cid-chunk", AgentResponse::default_allow()),
            "the live call lost its registration"
        );
        live.wait(Duration::from_secs(1))
            .await
            .expect("the live call is answered");
    }

    /// The reader marks the connection closed and then ends the waiting
    /// calls. A call that registers after that has nobody to answer it, so it
    /// checks once more after it registers and fails at once.
    ///
    /// The test plays the reader's part itself, and holds the encoding so
    /// that the call is between its first check and its registration.
    #[tokio::test]
    async fn an_event_that_registers_after_the_reader_closed_the_connection_fails_at_once() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;
        let encoding = client.encoding.write().await;
        let event = request_headers("cid-1", HashMap::new());
        let call = client.send_request_headers("cid-1", &event);
        tokio::pin!(call);
        let first = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the call is waiting for the encoding");

        *client.connected.write().await = false;
        client.pending.clear();
        drop(encoding);

        assert!(matches!(
            call.await,
            Err(AgentProtocolError::ConnectionClosed)
        ));
    }

    /// A body chunk checks `connected` only once it has registered.
    #[tokio::test]
    async fn a_body_chunk_on_a_connection_the_reader_closed_fails_at_once() {
        let agent = ControlAgent::start().await;
        // The agent ignores body chunks: without the check the call would
        // end at this timeout.
        let client = connected_client_with_timeout(&agent, Duration::from_millis(300)).await;
        *client.connected.write().await = false;

        let result = client
            .send_request_body_chunk_binary(&body_chunk("cid-chunk", 16))
            .await;

        assert!(
            matches!(result, Err(AgentProtocolError::ConnectionClosed)),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_body_chunk_over_the_limit_fails_with_the_size_error() {
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

        let event = body_chunk("cid-body", OVERSIZED_CHUNK);
        assert_too_large(client.send_request_body_chunk_binary(&event).await);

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
        let agent = ControlAgent::start().await;
        let client = connected_client(&agent).await;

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
