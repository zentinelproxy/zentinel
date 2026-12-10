//! Unix Domain Socket server for Agent Protocol v2.
//!
//! Provides a UDS-based v2 server that speaks the same binary wire format as
//! [`AgentClientV2Uds`](super::uds::AgentClientV2Uds). Agents implement
//! [`AgentHandlerV2`] and pass it to this server.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use futures::FutureExt;
use tokio::io::{BufReader, BufWriter};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, error, info, trace, warn};

use crate::v2::server::AgentHandlerV2;
use crate::v2::uds::{
    read_message, write_message, MessageType, UdsCapabilities, UdsEncoding, UdsHandshakeRequest,
    UdsHandshakeResponse,
};
use crate::v2::HandshakeRequest;
use crate::{
    AgentProtocolError, AgentResponse, RequestBodyChunkEvent, RequestCompleteEvent,
    RequestHeadersEvent, ResponseBodyChunkEvent, ResponseHeadersEvent, WebSocketFrameEvent,
};

/// Unix Domain Socket agent server implementation for Protocol v2.
///
/// `UdsAgentServerV2` provides a high-performance local transport for agents running
/// on the same machine as the Zentinel proxy. It uses Unix Domain Sockets for
/// inter-process communication with minimal overhead.
///
/// This transport is recommended for agents that need the lowest possible latency
/// and are co-located with the proxy process.
///
/// # Features
///
/// - **High performance**: Minimal overhead for local communication
/// - **Binary protocol**: Efficient binary encoding for reduced CPU usage
/// - **File system permissions**: Uses Unix socket permissions for access control
/// - **Socket cleanup**: Removes stale socket files on startup
///
/// # Example
///
/// ```rust,ignore
/// use zentinel_agent_protocol::v2::UdsAgentServerV2;
/// use std::path::Path;
///
/// // Create server with your handler
/// let handler = Box::new(MyAgent::new());
/// let server = UdsAgentServerV2::new(
///     "my-agent",
///     Path::new("/var/run/my-agent.sock"),
///     handler
/// );
///
/// // Start listening
/// server.run().await?;
/// ```
///
/// # Socket Management
///
/// The server automatically:
/// - Creates the socket file with appropriate permissions
/// - Removes stale socket files on startup
/// - Handles multiple concurrent proxy connections
///
/// # Errors
///
/// May return errors for:
/// - Permission issues creating/accessing the socket file
/// - Invalid socket paths or filesystem issues
/// - Handler implementation errors
///
/// # Events the server cannot decode
///
/// For most events the proxy acts on the decision in the reply, whichever one
/// it is given, so an event that cannot be decoded is not answered with a
/// decision: it would be taken for the agent's own, and the agent's
/// `failure-mode` could not apply. The failure is logged at `error` with the
/// agent id, the event, the event's correlation id and the size of its payload,
/// and the connection is closed, so that the proxy sees a failed call. The
/// calls of other requests waiting on that connection fail with it. What the
/// proxy does with the failure depends on the event:
///
/// - Request headers, request body chunk, response headers, response body
///   chunk: with `failure-mode "closed"` the proxy blocks (503, or 504 for a
///   timeout); with `"open"` it carries on without that agent's decision.
/// - WebSocket frame: with `"closed"` the proxy closes the WebSocket with
///   code 1011 ("Agent error"); with `"open"` the frame is passed on.
/// - Configure: the connection is not used, as for a configuration the agent
///   rejects.
///
/// Request complete is the exception. The proxy does not use the reply, so the
/// failure is logged at `error` in the same form and the connection is kept
/// open. When the payload holds a correlation id the proxy's call is answered
/// with an `Allow` at once. That `Allow` is not a decision: it only ends the
/// call, and the proxy discards it. Otherwise there is nothing to address a
/// reply to, and the call ends at the proxy's own time limit.
///
/// Calls to a closed connection keep failing until the pool marks it
/// unhealthy. A handler that panics ends its connection the same way.
pub struct UdsAgentServerV2 {
    id: String,
    socket_path: PathBuf,
    handler: Arc<dyn AgentHandlerV2>,
}

impl UdsAgentServerV2 {
    /// Create a new UDS v2 agent server.
    pub fn new(
        id: impl Into<String>,
        socket_path: impl Into<PathBuf>,
        handler: Box<dyn AgentHandlerV2>,
    ) -> Self {
        let id = id.into();
        let socket_path = socket_path.into();

        debug!(
            agent_id = %id,
            socket_path = %socket_path.display(),
            "Creating UDS agent server v2"
        );

        Self {
            id,
            socket_path,
            handler: Arc::from(handler),
        }
    }

    /// Start the server.
    ///
    /// Removes any stale socket file, binds, and enters an accept loop that
    /// spawns a task per connection.
    pub async fn run(&self) -> Result<(), AgentProtocolError> {
        // Remove existing socket file if it exists
        if self.socket_path.exists() {
            trace!(
                agent_id = %self.id,
                socket_path = %self.socket_path.display(),
                "Removing existing socket file"
            );
            std::fs::remove_file(&self.socket_path)?;
        }

        let listener = UnixListener::bind(&self.socket_path)?;

        info!(
            agent_id = %self.id,
            socket_path = %self.socket_path.display(),
            "UDS agent server v2 listening"
        );

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    trace!(agent_id = %self.id, "Accepted new connection");
                    let handler = Arc::clone(&self.handler);
                    let agent_id = self.id.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(handler, stream, agent_id.clone()).await {
                            if !matches!(e, AgentProtocolError::ConnectionClosed) {
                                error!(
                                    agent_id = %agent_id,
                                    error = %e,
                                    "Error handling UDS v2 connection"
                                );
                            }
                        }
                    });
                }
                Err(e) => {
                    error!(
                        agent_id = %self.id,
                        error = %e,
                        "Failed to accept connection"
                    );
                }
            }
        }
    }
}

/// Handle a single connection: handshake then event loop.
async fn handle_connection(
    handler: Arc<dyn AgentHandlerV2>,
    stream: UnixStream,
    agent_id: String,
) -> Result<(), AgentProtocolError> {
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);

    // ── Handshake (always JSON) ──────────────────────────────────────────

    let (msg_type, payload) = read_message(&mut reader).await?;
    if msg_type != MessageType::HandshakeRequest {
        return Err(AgentProtocolError::InvalidMessage(format!(
            "Expected HandshakeRequest, got {:?}",
            msg_type
        )));
    }

    let uds_req: UdsHandshakeRequest = serde_json::from_slice(&payload)
        .map_err(|e| AgentProtocolError::InvalidMessage(e.to_string()))?;

    // Convert to domain-level HandshakeRequest
    let handshake_req = HandshakeRequest {
        supported_versions: uds_req.supported_versions,
        proxy_id: uds_req.proxy_id,
        proxy_version: uds_req.proxy_version,
        config: uds_req.config.unwrap_or(serde_json::Value::Null),
    };

    let handshake_resp = handler.on_handshake(handshake_req).await;
    let success = handshake_resp.success;

    // Negotiate encoding: pick the first proxy-preferred encoding we support
    let negotiated_encoding = negotiate_encoding(&uds_req.supported_encodings);

    // Build UDS-level response
    let uds_resp = UdsHandshakeResponse {
        protocol_version: handshake_resp.protocol_version,
        capabilities: UdsCapabilities::from(handshake_resp.capabilities),
        success,
        error: handshake_resp.error,
        encoding: negotiated_encoding,
    };

    let resp_bytes = serde_json::to_vec(&uds_resp)
        .map_err(|e| AgentProtocolError::Serialization(e.to_string()))?;
    write_message(&mut writer, MessageType::HandshakeResponse, &resp_bytes).await?;

    if !success {
        debug!(agent_id = %agent_id, "Handshake rejected, closing connection");
        return Ok(());
    }

    info!(
        agent_id = %agent_id,
        encoding = ?negotiated_encoding,
        "UDS v2 handshake completed"
    );

    // ── Event loop (uses negotiated encoding) ────────────────────────────
    //
    // The proxy multiplexes many requests over one connection and matches
    // replies by correlation id, so events are handled concurrently: each one
    // runs in its own task and its reply goes to a single writer task. Events
    // for one request still reach the handler in order, because the proxy
    // waits for the reply to an event before it sends that request's next
    // one. Handling them one at a time let a single slow event hold up every
    // request on the connection.

    let (out_tx, mut out_rx) = mpsc::channel::<Outbound>(MAX_IN_FLIGHT_PER_CONNECTION);
    let mut writer_task = tokio::spawn(async move {
        while let Some(outbound) = out_rx.recv().await {
            match outbound {
                Outbound::Reply(reply) => {
                    write_response(&mut writer, &negotiated_encoding, reply).await?
                }
                Outbound::Pong(payload) => {
                    write_message(&mut writer, MessageType::Pong, &payload).await?
                }
                Outbound::Close(e) => return Err(e),
            }
        }
        Ok(())
    });
    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT_PER_CONNECTION));

    loop {
        let (msg_type, payload) = tokio::select! {
            message = read_message(&mut reader) => message?,
            // The writer stops only on a write error or an event that could
            // not be decoded; either ends the connection.
            ended = &mut writer_task => {
                return match ended {
                    Ok(result) => result.and(Err(AgentProtocolError::ConnectionClosed)),
                    Err(join_error) => Err(AgentProtocolError::InvalidMessage(format!(
                        "connection writer failed: {join_error}"
                    ))),
                };
            }
        };

        match msg_type {
            MessageType::Ping => {
                trace!(agent_id = %agent_id, "Received ping, sending pong");
                // Echo the payload back as pong
                send(&out_tx, Outbound::Pong(payload)).await?;
            }
            MessageType::Cancel => {
                // Extract correlation_id for logging
                let cid = extract_correlation_id(&negotiated_encoding, &payload);
                debug!(
                    agent_id = %agent_id,
                    correlation_id = %cid,
                    "Request cancelled"
                );
            }
            MessageType::RequestHeaders
            | MessageType::RequestBodyChunk
            | MessageType::ResponseHeaders
            | MessageType::ResponseBodyChunk
            | MessageType::RequestComplete
            | MessageType::WebSocketFrame => {
                // Waits while the connection has its limit of events in
                // flight, which stops reading and pushes back on the proxy.
                let permit = Arc::clone(&in_flight)
                    .acquire_owned()
                    .await
                    .map_err(|_| AgentProtocolError::ConnectionClosed)?;
                let handler = Arc::clone(&handler);
                let agent_id = agent_id.clone();
                let out_tx = out_tx.clone();
                tokio::spawn(async move {
                    // A handler that panics must reach the proxy as a failed
                    // call, never as a reply: it ends the connection, as it
                    // did when events were handled in the connection's task.
                    let outbound = AssertUnwindSafe(handle_event(
                        &handler,
                        &agent_id,
                        negotiated_encoding,
                        msg_type,
                        &payload,
                    ))
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|_| {
                        error!(
                            agent_id = %agent_id,
                            msg_type = ?msg_type,
                            "Agent handler panicked; closing the connection"
                        );
                        Some(Outbound::Close(AgentProtocolError::ConnectionClosed))
                    });
                    drop(permit);
                    if let Some(outbound) = outbound {
                        // A send fails only once the writer has stopped, and
                        // the connection is closing then.
                        let _ = out_tx.send(outbound).await;
                    }
                });
            }
            MessageType::Configure => {
                // Handled before the next event is read, so the events after
                // a configure see the configuration it set.
                let outbound =
                    match handle_configure(&handler, &agent_id, &negotiated_encoding, &payload)
                        .await
                    {
                        Ok(reply) => Outbound::Reply(reply),
                        Err(e) => Outbound::Close(e),
                    };
                send(&out_tx, outbound).await?;
            }
            _ => {
                warn!(
                    agent_id = %agent_id,
                    msg_type = ?msg_type,
                    "Received unhandled message type"
                );
            }
        }
    }
}

/// The most events one connection handles at a time. The proxy's pool sends
/// at most `max_concurrent_per_connection` (100 by default) per connection.
const MAX_IN_FLIGHT_PER_CONNECTION: usize = 256;

/// What the connection's writer task sends, or why it stops.
enum Outbound {
    Reply(Reply),
    Pong(Vec<u8>),
    /// An event could not be decoded: end the connection, see [`decode_event`].
    Close(AgentProtocolError),
}

/// Queue `outbound` for the writer; fails once the writer has stopped.
async fn send(
    out_tx: &mpsc::Sender<Outbound>,
    outbound: Outbound,
) -> Result<(), AgentProtocolError> {
    out_tx
        .send(outbound)
        .await
        .map_err(|_| AgentProtocolError::ConnectionClosed)
}

/// Handle one request or response event and say what to write back.
async fn handle_event(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: UdsEncoding,
    msg_type: MessageType,
    payload: &[u8],
) -> Option<Outbound> {
    let result = match msg_type {
        MessageType::RequestHeaders => {
            handle_request_headers(handler, agent_id, &encoding, payload).await
        }
        MessageType::RequestBodyChunk => {
            handle_request_body_chunk(handler, agent_id, &encoding, payload).await
        }
        MessageType::ResponseHeaders => {
            handle_response_headers(handler, agent_id, &encoding, payload).await
        }
        MessageType::ResponseBodyChunk => {
            handle_response_body_chunk(handler, agent_id, &encoding, payload).await
        }
        MessageType::WebSocketFrame => {
            handle_websocket_frame(handler, agent_id, &encoding, payload).await
        }
        MessageType::RequestComplete => {
            return handle_request_complete(handler, agent_id, &encoding, payload)
                .await
                .map(Outbound::Reply);
        }
        _ => return None,
    };
    Some(match result {
        Ok(reply) => Outbound::Reply(reply),
        Err(e) => Outbound::Close(e),
    })
}

// ─── Encoding negotiation ────────────────────────────────────────────────────

/// Pick the first proxy-preferred encoding that we support. Falls back to JSON.
fn negotiate_encoding(proxy_encodings: &[UdsEncoding]) -> UdsEncoding {
    for enc in proxy_encodings {
        match enc {
            UdsEncoding::Json => return UdsEncoding::Json,
            UdsEncoding::MessagePack if cfg!(feature = "binary-uds") => {
                return UdsEncoding::MessagePack;
            }
            _ => continue,
        }
    }
    UdsEncoding::Json
}

// ─── Event handlers ──────────────────────────────────────────────────────────

/// What a handled event yields: the correlation id the reply is addressed to,
/// the agent's response, and how long the handler took in milliseconds.
type Reply = (String, AgentResponse, u64);

/// What the server does with the connection after an event it cannot decode.
#[derive(Clone, Copy)]
enum AfterDecodeFailure {
    CloseConnection,
    KeepConnection,
}

/// Log that `payload` could not be decoded as `event`, and return the
/// correlation id found in it (empty when there is none).
///
/// The decoder's message can quote a value from the payload, a header's say,
/// so it is logged at `debug` only. The error line has the same fields for
/// every event: the agent id, the event, the correlation id and the size of the
/// payload.
fn log_decode_failure(
    agent_id: &str,
    event: &'static str,
    encoding: &UdsEncoding,
    payload: &[u8],
    decode_error: &AgentProtocolError,
    after: AfterDecodeFailure,
) -> String {
    let correlation_id = extract_correlation_id(encoding, payload);
    match after {
        AfterDecodeFailure::CloseConnection => error!(
            agent_id = %agent_id,
            correlation_id = %correlation_id,
            event = event,
            payload_bytes = payload.len(),
            "Could not decode an event from the proxy; closing the connection"
        ),
        AfterDecodeFailure::KeepConnection => error!(
            agent_id = %agent_id,
            correlation_id = %correlation_id,
            event = event,
            payload_bytes = payload.len(),
            "Could not decode an event from the proxy; keeping the connection"
        ),
    }
    debug!(
        agent_id = %agent_id,
        correlation_id = %correlation_id,
        event = event,
        error = %decode_error,
        "Why the event could not be decoded"
    );
    correlation_id
}

/// Decode an event whose reply the proxy acts on.
///
/// An `AgentResponse` is a decision, and the proxy acts on whichever one it is
/// given, so there is no response that means "this event could not be read".
/// Answering with `Allow` made an event the agent never saw look like one it
/// had inspected and cleared, and the agent's `failure-mode` could not apply to
/// it. An error is returned instead and ends the connection, as
/// [`GrpcAgentServerV2`](super::server::GrpcAgentServerV2) ends its stream for
/// a configuration it cannot accept. The proxy then fails the calls waiting on
/// the connection and applies the filter's `failure-mode`.
///
/// `RequestComplete` is the exception, because the proxy does not use its
/// reply: see [`handle_request_complete`].
fn decode_event<T: serde::de::DeserializeOwned>(
    agent_id: &str,
    event: &'static str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<T, AgentProtocolError> {
    encoding.deserialize(payload).map_err(|decode_error| {
        log_decode_failure(
            agent_id,
            event,
            encoding,
            payload,
            &decode_error,
            AfterDecodeFailure::CloseConnection,
        );
        AgentProtocolError::InvalidMessage(format!("could not decode a {event} event"))
    })
}

async fn handle_request_headers(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    let event: RequestHeadersEvent = decode_event(agent_id, "RequestHeaders", encoding, payload)?;
    let cid = event.metadata.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_request_headers(event).await;
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

async fn handle_request_body_chunk(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    let event: RequestBodyChunkEvent =
        decode_event(agent_id, "RequestBodyChunk", encoding, payload)?;
    let cid = event.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_request_body_chunk(event).await;
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

async fn handle_response_headers(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    let event: ResponseHeadersEvent = decode_event(agent_id, "ResponseHeaders", encoding, payload)?;
    let cid = event.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_response_headers(event).await;
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

async fn handle_response_body_chunk(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    let event: ResponseBodyChunkEvent =
        decode_event(agent_id, "ResponseBodyChunk", encoding, payload)?;
    let cid = event.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_response_body_chunk(event).await;
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

/// Handle a `RequestComplete`.
///
/// The proxy waits for the reply to this event, up to a limit of its own, but
/// does not read it. The connection also carries the calls of other requests,
/// and closing it fails all of them, so an event that cannot be decoded is
/// logged at `error` and the connection is kept. When the payload holds a
/// correlation id, the call is still answered, with an `Allow` the proxy does
/// not read, so that it ends at once and not at its own time limit. Without an
/// id no reply could be matched to the call, so there is none, and the call
/// ends at that limit.
async fn handle_request_complete(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Option<Reply> {
    let event: RequestCompleteEvent = match encoding.deserialize(payload) {
        Ok(event) => event,
        Err(decode_error) => {
            let correlation_id = log_decode_failure(
                agent_id,
                "RequestComplete",
                encoding,
                payload,
                &decode_error,
                AfterDecodeFailure::KeepConnection,
            );
            return (!correlation_id.is_empty())
                .then(|| (correlation_id, AgentResponse::default_allow(), 0));
        }
    };
    let cid = event.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_request_complete(event).await;
    Some((cid, resp, start.elapsed().as_millis() as u64))
}

async fn handle_websocket_frame(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    let event: WebSocketFrameEvent = decode_event(agent_id, "WebSocketFrame", encoding, payload)?;
    let cid = event.correlation_id.clone();
    let start = Instant::now();
    let resp = handler.on_websocket_frame(event).await;
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

async fn handle_configure(
    handler: &Arc<dyn AgentHandlerV2>,
    agent_id: &str,
    encoding: &UdsEncoding,
    payload: &[u8],
) -> Result<Reply, AgentProtocolError> {
    // Configure payloads carry config + optional version
    #[derive(serde::Deserialize)]
    struct ConfigurePayload {
        #[serde(default)]
        correlation_id: String,
        #[serde(default)]
        config: serde_json::Value,
        #[serde(default)]
        config_version: Option<String>,
    }

    // The proxy takes `Allow` here to mean the configuration was accepted, so a
    // payload that could not be read must not be answered at all.
    let parsed: ConfigurePayload = decode_event(agent_id, "Configure", encoding, payload)?;

    let cid = parsed.correlation_id;
    let start = Instant::now();
    let accepted = handler
        .on_configure(parsed.config, parsed.config_version)
        .await;
    let resp = if accepted {
        AgentResponse::default_allow()
    } else {
        AgentResponse::block(500, Some("Configuration rejected".to_string()))
    };
    Ok((cid, resp, start.elapsed().as_millis() as u64))
}

// ─── Response serialization ──────────────────────────────────────────────────

/// Serialize and write an agent response, injecting the correlation ID into
/// `audit.custom` so the multiplexing client can route it.
async fn write_response<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut W,
    encoding: &UdsEncoding,
    (correlation_id, mut response, _processing_time_ms): (String, AgentResponse, u64),
) -> Result<(), AgentProtocolError> {
    // Inject correlation_id so the client can route the response
    response.audit.custom.insert(
        "correlation_id".to_string(),
        serde_json::Value::String(correlation_id),
    );

    let resp_bytes = encoding.serialize(&response)?;
    write_message(writer, MessageType::AgentResponse, &resp_bytes).await
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Best-effort extraction of `correlation_id` from a payload (for error paths).
///
/// Used to tie a log line to the request it concerns when the payload could
/// not be decoded. Returns an empty string only when the payload holds no
/// usable id at all, so every reasonable effort to find one is worth making:
/// without it the failure cannot be traced to a request.
fn extract_correlation_id(encoding: &UdsEncoding, payload: &[u8]) -> String {
    if let Ok(parsed) = encoding.deserialize::<CidOnly>(payload) {
        return parsed.0;
    }
    String::new()
}

/// A payload reduced to just its correlation id, taken either from the top
/// level or from a nested `metadata` object.
///
/// The `Deserialize` implementation is written out by hand rather than derived
/// because this type runs *after* a derived implementation has already failed
/// on the same bytes. A derived one shares too many of its failure modes to be
/// a useful fallback — notably, it rejects a duplicate key outright, and a
/// payload with two `correlation_id` entries is precisely the sort this needs
/// to salvage an id from. Unrecognised fields are skipped without being
/// interpreted.
struct CidOnly(String);

impl<'de> serde::Deserialize<'de> for CidOnly {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, Visitor};

        struct CidVisitor;

        impl<'de> Visitor<'de> for CidVisitor {
            type Value = CidOnly;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an agent event payload")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CidOnly, A::Error> {
                let mut direct: Option<String> = None;
                let mut nested: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        // First writer wins, so a duplicate key cannot
                        // overwrite an id already found with a later empty one.
                        "correlation_id" => {
                            let value: String = map.next_value()?;
                            if direct.is_none() && !value.is_empty() {
                                direct = Some(value);
                            }
                        }
                        // `metadata` is itself a map with a correlation id in
                        // it, so the same visitor handles it one level down.
                        "metadata" => {
                            let inner: CidOnly = map.next_value()?;
                            if nested.is_none() && !inner.0.is_empty() {
                                nested = Some(inner.0);
                            }
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(CidOnly(direct.or(nested).unwrap_or_default()))
            }

            // `metadata` is optional; absent or null is not an error here, it
            // just means there is no id to be had at that level.
            fn visit_unit<E>(self) -> Result<CidOnly, E> {
                Ok(CidOnly(String::new()))
            }

            fn visit_none<E>(self) -> Result<CidOnly, E> {
                Ok(CidOnly(String::new()))
            }

            fn visit_some<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<CidOnly, D::Error> {
                deserializer.deserialize_any(CidVisitor)
            }
        }

        deserializer.deserialize_any(CidVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::AgentCapabilities;
    use crate::RequestMetadata;
    use async_trait::async_trait;

    struct TestHandler;

    #[async_trait]
    impl AgentHandlerV2 for TestHandler {
        fn capabilities(&self) -> AgentCapabilities {
            AgentCapabilities::new("test-uds-v2", "Test UDS V2 Agent", "1.0.0")
                .with_event(crate::EventType::RequestHeaders)
        }

        async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
            AgentResponse::default_allow().add_request_header(crate::HeaderOp::Set {
                name: "x-test-agent".to_string(),
                value: event.metadata.correlation_id.clone(),
            })
        }
    }

    /// Every event type, driven through a real client and server over the
    /// negotiated encoding.
    ///
    /// The bug this guards against (#360) reached only one event type through
    /// its test: `RequestHeadersEvent` is the sole event that keeps its
    /// correlation id in a nested `metadata` object, and so the sole one that
    /// survived a client which emitted the key a second time at the top level.
    /// The other six carry the id directly, ended up with it twice under
    /// MessagePack, and were rejected by the server as a duplicate field —
    /// every call hanging until it timed out.
    ///
    /// Asserting `Ok` is not enough on its own: a server that could not decode
    /// an event used to answer it with `Allow`, which looks healthy. So the
    /// handler records what it was actually handed, and the test checks that
    /// every event arrived decoded.
    mod every_event_type {
        use super::*;
        use crate::v2::uds::AgentClientV2Uds;
        use std::sync::Mutex;
        use std::time::Duration;

        #[derive(Default)]
        struct RecordingHandler {
            seen: Arc<Mutex<Vec<String>>>,
        }

        impl RecordingHandler {
            fn record(&self, what: &str, cid: &str) {
                self.seen
                    .lock()
                    .expect("recording handler lock")
                    .push(format!("{what}:{cid}"));
            }
        }

        #[async_trait]
        impl AgentHandlerV2 for RecordingHandler {
            fn capabilities(&self) -> AgentCapabilities {
                AgentCapabilities::new("recording", "Recording Agent", "1.0.0")
                    .with_event(crate::EventType::RequestHeaders)
                    .with_event(crate::EventType::RequestBodyChunk)
                    .with_event(crate::EventType::ResponseHeaders)
                    .with_event(crate::EventType::ResponseBodyChunk)
                    .with_event(crate::EventType::RequestComplete)
                    .with_event(crate::EventType::WebSocketFrame)
            }

            async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
                self.record("request_headers", &event.metadata.correlation_id);
                AgentResponse::default_allow()
            }

            async fn on_request_body_chunk(
                &self,
                event: crate::RequestBodyChunkEvent,
            ) -> AgentResponse {
                self.record("request_body_chunk", &event.correlation_id);
                AgentResponse::default_allow()
            }

            async fn on_response_headers(
                &self,
                event: crate::ResponseHeadersEvent,
            ) -> AgentResponse {
                self.record("response_headers", &event.correlation_id);
                AgentResponse::default_allow()
            }

            async fn on_response_body_chunk(
                &self,
                event: crate::ResponseBodyChunkEvent,
            ) -> AgentResponse {
                self.record("response_body_chunk", &event.correlation_id);
                AgentResponse::default_allow()
            }

            async fn on_request_complete(
                &self,
                event: crate::RequestCompleteEvent,
            ) -> AgentResponse {
                self.record("request_complete", &event.correlation_id);
                AgentResponse::default_allow()
            }

            async fn on_websocket_frame(&self, event: WebSocketFrameEvent) -> AgentResponse {
                self.record("websocket_frame", &event.correlation_id);
                AgentResponse::websocket_allow()
            }

            // A configure payload is an envelope: the correlation id sits
            // beside the config rather than inside it, so what is recorded
            // here is the config itself — enough to show it arrived decoded.
            async fn on_configure(
                &self,
                config: serde_json::Value,
                _version: Option<String>,
            ) -> bool {
                let setting = config
                    .get("some-setting")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<missing>");
                self.record("configure", setting);
                true
            }
        }

        fn metadata(cid: &str) -> RequestMetadata {
            RequestMetadata {
                correlation_id: cid.to_string(),
                request_id: "req-1".to_string(),
                client_ip: "127.0.0.1".to_string(),
                client_port: 12345,
                server_name: None,
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: None,
                upstream_id: None,
                timestamp: "0".to_string(),
                traceparent: None,
                client_cert_chain: None,
            }
        }

        /// Sends one of every event and returns what the handler saw.
        async fn exercise_every_event(socket_suffix: &str) -> Vec<String> {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let handler = RecordingHandler {
                seen: Arc::clone(&seen),
            };

            let socket_path = format!(
                "/tmp/zentinel-every-event-{}-{}.sock",
                std::process::id(),
                socket_suffix
            );
            let _ = std::fs::remove_file(&socket_path);

            let server = UdsAgentServerV2::new("every-event", &socket_path, Box::new(handler));
            let server_handle = tokio::spawn(async move {
                let _ = server.run().await;
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            let client = AgentClientV2Uds::new("client", &socket_path, Duration::from_secs(5))
                .await
                .expect("client connects");
            client.connect().await.expect("handshake succeeds");

            // Each call blocks until the server's reply is matched back to it
            // by correlation id, so a mismatched id shows up as a timeout.
            client
                .send_request_headers(
                    "cid-headers",
                    &RequestHeadersEvent {
                        metadata: metadata("cid-headers"),
                        method: "GET".to_string(),
                        uri: "/test".to_string(),
                        headers: std::collections::HashMap::new(),
                    },
                )
                .await
                .expect("request headers");

            client
                .send_request_body_chunk(
                    "cid-req-body",
                    &crate::RequestBodyChunkEvent {
                        correlation_id: "cid-req-body".to_string(),
                        data: "aGk=".to_string(),
                        is_last: true,
                        total_size: Some(2),
                        chunk_index: 0,
                        bytes_received: 2,
                    },
                )
                .await
                .expect("request body chunk");

            client
                .send_response_headers(
                    "cid-resp-headers",
                    &crate::ResponseHeadersEvent {
                        correlation_id: "cid-resp-headers".to_string(),
                        status: 200,
                        headers: std::collections::HashMap::new(),
                    },
                )
                .await
                .expect("response headers");

            client
                .send_response_body_chunk(
                    "cid-resp-body",
                    &crate::ResponseBodyChunkEvent {
                        correlation_id: "cid-resp-body".to_string(),
                        data: "aGk=".to_string(),
                        is_last: true,
                        total_size: Some(2),
                        chunk_index: 0,
                        bytes_sent: 2,
                    },
                )
                .await
                .expect("response body chunk");

            client
                .send_request_complete(
                    "cid-complete",
                    &crate::RequestCompleteEvent {
                        correlation_id: "cid-complete".to_string(),
                        status: 200,
                        duration_ms: 1,
                        request_body_size: 2,
                        response_body_size: 2,
                        upstream_attempts: 1,
                        upstream: None,
                        from_cache: false,
                        error: None,
                    },
                )
                .await
                .expect("request complete");

            client
                .send_websocket_frame(
                    "cid-ws",
                    &WebSocketFrameEvent {
                        correlation_id: "cid-ws".to_string(),
                        opcode: "text".to_string(),
                        data: "aGk=".to_string(),
                        client_to_server: true,
                        frame_index: 0,
                        fin: true,
                        route_id: None,
                        client_ip: "127.0.0.1".to_string(),
                    },
                )
                .await
                .expect("websocket frame");

            client
                .send_configure(
                    "cid-configure",
                    &serde_json::json!({ "config": { "some-setting": "value" } }),
                )
                .await
                .expect("configure");

            server_handle.abort();
            let _ = std::fs::remove_file(&socket_path);

            let recorded = seen.lock().expect("recording handler lock").clone();
            recorded
        }

        fn expected() -> Vec<String> {
            vec![
                "request_headers:cid-headers".to_string(),
                "request_body_chunk:cid-req-body".to_string(),
                "response_headers:cid-resp-headers".to_string(),
                "response_body_chunk:cid-resp-body".to_string(),
                "request_complete:cid-complete".to_string(),
                "websocket_frame:cid-ws".to_string(),
                "configure:value".to_string(),
            ]
        }

        #[tokio::test]
        async fn every_event_type_round_trips_over_json() {
            assert_eq!(exercise_every_event("json").await, expected());
        }

        /// The regression test for #360. Without the fix this hangs on the
        /// second event and fails on the first `expect` after it.
        #[cfg(feature = "binary-uds")]
        #[tokio::test]
        async fn every_event_type_round_trips_over_messagepack() {
            assert_eq!(exercise_every_event("msgpack").await, expected());
        }
    }

    #[test]
    fn test_negotiate_encoding_json() {
        let encodings = vec![UdsEncoding::Json];
        assert_eq!(negotiate_encoding(&encodings), UdsEncoding::Json);
    }

    #[test]
    fn test_negotiate_encoding_empty() {
        let encodings: Vec<UdsEncoding> = vec![];
        assert_eq!(negotiate_encoding(&encodings), UdsEncoding::Json);
    }

    #[test]
    fn test_create_server() {
        let server = UdsAgentServerV2::new("test", "/tmp/test-uds-v2.sock", Box::new(TestHandler));
        assert_eq!(server.id, "test");
    }

    #[tokio::test]
    async fn test_handshake_and_request_roundtrip() {
        use crate::v2::uds::AgentClientV2Uds;
        use std::time::Duration;

        let socket_path = format!("/tmp/test-uds-v2-{}.sock", std::process::id());
        let socket_path_clone = socket_path.clone();

        // Start server in background
        let server = UdsAgentServerV2::new("test-roundtrip", &socket_path, Box::new(TestHandler));

        let server_handle = tokio::spawn(async move {
            let _ = server.run().await;
        });

        // Give server time to bind
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Connect client
        let client =
            AgentClientV2Uds::new("test-agent", &socket_path_clone, Duration::from_secs(5))
                .await
                .unwrap();
        client.connect().await.unwrap();

        assert!(client.is_connected().await);

        // Send a request headers event
        let event = RequestHeadersEvent {
            metadata: RequestMetadata {
                correlation_id: "test-cid-1".to_string(),
                request_id: "req-1".to_string(),
                client_ip: "127.0.0.1".to_string(),
                client_port: 12345,
                server_name: None,
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: None,
                upstream_id: None,
                timestamp: "0".to_string(),
                traceparent: None,
                client_cert_chain: None,
            },
            method: "GET".to_string(),
            uri: "/test".to_string(),
            headers: std::collections::HashMap::new(),
        };

        let response = client
            .send_request_headers("test-cid-1", &event)
            .await
            .unwrap();

        // Verify handler was called and response returned
        assert!(matches!(response.decision, crate::Decision::Allow));
        assert!(response.request_headers.iter().any(|h| matches!(
            h,
            crate::HeaderOp::Set { name, value }
                if name == "x-test-agent" && value == "test-cid-1"
        )));

        // Cleanup
        client.close().await.unwrap();
        server_handle.abort();
        let _ = std::fs::remove_file(&socket_path_clone);
    }

    fn test_request(correlation_id: &str) -> RequestHeadersEvent {
        RequestHeadersEvent {
            metadata: RequestMetadata {
                correlation_id: correlation_id.to_string(),
                request_id: "req".to_string(),
                client_ip: "127.0.0.1".to_string(),
                client_port: 12345,
                server_name: None,
                protocol: "HTTP/1.1".to_string(),
                tls_version: None,
                tls_cipher: None,
                route_id: None,
                upstream_id: None,
                timestamp: "0".to_string(),
                traceparent: None,
                client_cert_chain: None,
            },
            method: "GET".to_string(),
            uri: "/".to_string(),
            headers: std::collections::HashMap::new(),
        }
    }

    /// Run an agent on its own runtime, so that stopping it closes every
    /// connection it accepted -- as an agent process exiting does. Aborting a
    /// server task is not enough: its per-connection tasks would keep running.
    fn start_agent_process(
        name: &'static str,
        socket_path: &str,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let _ = std::fs::remove_file(socket_path);
        let socket_path = socket_path.to_string();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let server = UdsAgentServerV2::new(name, &socket_path, Box::new(TestHandler));
                tokio::select! {
                    _ = server.run() => {}
                    _ = stop_rx => {}
                }
            });
            // Dropping the runtime here ends the connection tasks too.
        });
        (stop_tx, thread)
    }

    async fn wait_for_socket(socket_path: &str) {
        for _ in 0..100 {
            if std::path::Path::new(socket_path).exists() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("agent never bound {socket_path}");
    }

    /// #528: when the agent went away, the client kept reporting itself
    /// connected, because only `close()` ever cleared the flag. The pool
    /// therefore never replaced the connection, and a restarted agent was not
    /// reconnected until the proxy restarted.
    #[tokio::test]
    async fn client_notices_when_its_agent_goes_away() {
        use crate::v2::uds::AgentClientV2Uds;
        use std::time::Duration;

        let socket_path = format!("/tmp/zt-gone-{}.sock", std::process::id());
        let (stop, agent) = start_agent_process("gone", &socket_path);
        wait_for_socket(&socket_path).await;

        let client = AgentClientV2Uds::new("gone", &socket_path, Duration::from_secs(5))
            .await
            .unwrap();
        client.connect().await.unwrap();
        assert!(client.is_connected().await);

        stop.send(()).unwrap();
        agent.join().unwrap();

        let mut connected = true;
        for _ in 0..200 {
            connected = client.is_connected().await;
            if !connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !connected,
            "client still reports connected after its agent exited"
        );

        // And a request fails promptly rather than waiting out the 5 s timeout.
        let started = std::time::Instant::now();
        let result = client
            .send_request_headers("after-exit", &test_request("after-exit"))
            .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));

        let _ = std::fs::remove_file(&socket_path);
    }

    /// #528 end to end: the agent restarts on the same socket while the pool
    /// keeps running, and the pool must recover on its own. Multi-threaded, as
    /// in the proxy: connection selection may block briefly on a lock that
    /// maintenance holds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_reconnects_an_agent_that_restarted() {
        use crate::v2::pool::{AgentPool, AgentPoolConfig};
        use std::sync::Arc;
        use std::time::Duration;

        let socket_path = format!("/tmp/zt-restart-{}.sock", std::process::id());
        let (stop, agent) = start_agent_process("restart", &socket_path);
        wait_for_socket(&socket_path).await;

        let pool = Arc::new(AgentPool::with_config(AgentPoolConfig {
            connections_per_agent: 1,
            health_check_interval: Duration::from_millis(50),
            reconnect_interval: Duration::from_millis(50),
            request_timeout: Duration::from_secs(1),
            ..Default::default()
        }));
        let maintenance = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.run_maintenance().await })
        };
        pool.add_agent("restart", format!("unix:{socket_path}"))
            .await
            .unwrap();
        pool.send_request_headers("restart", "before", &test_request("before"))
            .await
            .expect("agent answers before the restart");

        // The agent exits and comes back on the same socket.
        stop.send(()).unwrap();
        agent.join().unwrap();
        let (stop, agent) = start_agent_process("restart", &socket_path);
        wait_for_socket(&socket_path).await;

        // Send nothing while the agent is away. In the proxy that is what an
        // open circuit breaker does, and it is why this went unnoticed: with no
        // traffic, the pool's consecutive-error count never reached the point
        // that marks a connection unhealthy, and the connection itself kept
        // claiming to be connected. Maintenance alone has to repair it.
        tokio::time::sleep(Duration::from_millis(500)).await;

        pool.send_request_headers("restart", "after", &test_request("after"))
            .await
            .expect("first request after the restart reaches the new agent");

        maintenance.abort();
        stop.send(()).unwrap();
        agent.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }

    /// What an agent server does with an event it cannot use.
    ///
    /// The protocol has no frame for "the agent could not read this": an
    /// `AgentResponse` is a decision, and the proxy acts on whichever one it
    /// is given. A server that answered an undecodable event with `Allow` was
    /// therefore indistinguishable from an agent that had inspected the
    /// request and cleared it, and the agent's `failure-mode` never applied.
    /// The server now closes the connection instead, which the proxy sees as
    /// a failed call. The exception is `RequestComplete`, whose reply the
    /// proxy does not read: the connection stays open.
    mod events_the_server_cannot_use {
        use super::*;
        use crate::v2::uds::AgentClientV2Uds;
        use std::time::Duration;
        use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

        /// A payload that parses as JSON and carries a correlation id, but is
        /// not any of the typed events.
        const NOT_AN_EVENT: &[u8] = br#"{"correlation_id":"cid-undecodable"}"#;

        /// A `Configure` payload whose fields are all optional, so it needs a
        /// field of the wrong type to be undecodable.
        const NOT_A_CONFIGURE: &[u8] =
            br#"{"correlation_id":"cid-undecodable","config_version":5}"#;

        struct PanickingHandler;

        #[async_trait]
        impl AgentHandlerV2 for PanickingHandler {
            fn capabilities(&self) -> AgentCapabilities {
                AgentCapabilities::new("panicking", "Panicking Agent", "1.0.0")
                    .with_event(crate::EventType::RequestHeaders)
            }

            async fn on_request_headers(&self, _event: RequestHeadersEvent) -> AgentResponse {
                panic!("the handler failed");
            }
        }

        /// Run `handler` on a server in a fresh directory.
        async fn start_server(
            handler: Box<dyn AgentHandlerV2>,
        ) -> (tempfile::TempDir, String, tokio::task::JoinHandle<()>) {
            let dir = tempfile::tempdir().expect("temporary directory");
            let socket_path = dir
                .path()
                .join("agent.sock")
                .to_str()
                .expect("socket path is UTF-8")
                .to_string();
            let server = UdsAgentServerV2::new("cannot-use", &socket_path, handler);
            let handle = tokio::spawn(async move {
                let _ = server.run().await;
            });
            wait_for_socket(&socket_path).await;
            (dir, socket_path, handle)
        }

        /// Connect the way the proxy does and complete the handshake, leaving
        /// the caller to write events by hand.
        async fn connect_by_hand(
            socket_path: &str,
        ) -> (BufReader<OwnedReadHalf>, BufWriter<OwnedWriteHalf>) {
            let stream = UnixStream::connect(socket_path)
                .await
                .expect("connect to the agent");
            let (read_half, write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut writer = BufWriter::new(write_half);

            let handshake = UdsHandshakeRequest {
                supported_versions: vec![2],
                proxy_id: "test-proxy".to_string(),
                proxy_version: "0.0.0".to_string(),
                config: None,
                supported_encodings: vec![],
            };
            write_message(
                &mut writer,
                MessageType::HandshakeRequest,
                &serde_json::to_vec(&handshake).expect("handshake serializes"),
            )
            .await
            .expect("send the handshake");
            let (msg_type, _) = read_message(&mut reader).await.expect("handshake reply");
            assert_eq!(msg_type, MessageType::HandshakeResponse);
            (reader, writer)
        }

        /// What came back for one event: the decision of the response, or
        /// `None` when the server closed the connection without answering.
        async fn decision_for(
            socket_path: &str,
            msg_type: MessageType,
            payload: &[u8],
        ) -> Option<crate::Decision> {
            let (mut reader, mut writer) = connect_by_hand(socket_path).await;
            write_message(&mut writer, msg_type, payload)
                .await
                .expect("send the event");

            let reply = tokio::time::timeout(Duration::from_secs(5), read_message(&mut reader))
                .await
                .unwrap_or_else(|_| {
                    panic!("{msg_type:?}: the server neither answered nor closed the connection")
                });
            match reply {
                Ok((MessageType::AgentResponse, bytes)) => {
                    let response: AgentResponse =
                        serde_json::from_slice(&bytes).expect("the response decodes");
                    Some(response.decision)
                }
                Ok((other, _)) => panic!("{msg_type:?}: unexpected reply {other:?}"),
                Err(AgentProtocolError::ConnectionClosed) => None,
                Err(e) => panic!("{msg_type:?}: unexpected error {e}"),
            }
        }

        #[tokio::test]
        async fn an_event_that_cannot_be_decoded_is_not_answered_with_allow() {
            let (_dir, socket_path, server) = start_server(Box::new(TestHandler)).await;

            let cases: [(MessageType, &[u8]); 6] = [
                (MessageType::RequestHeaders, NOT_AN_EVENT),
                (MessageType::RequestBodyChunk, NOT_AN_EVENT),
                (MessageType::ResponseHeaders, NOT_AN_EVENT),
                (MessageType::ResponseBodyChunk, NOT_AN_EVENT),
                (MessageType::WebSocketFrame, NOT_AN_EVENT),
                (MessageType::Configure, NOT_A_CONFIGURE),
            ];
            let mut answered = Vec::new();
            for (msg_type, payload) in cases {
                if let Some(decision) = decision_for(&socket_path, msg_type, payload).await {
                    answered.push(format!("{msg_type:?} -> {decision:?}"));
                }
            }
            assert!(
                answered.is_empty(),
                "events the server could not decode were answered: {answered:?}"
            );

            server.abort();
        }

        #[tokio::test]
        async fn a_connection_that_failed_to_decode_does_not_stop_the_server() {
            let (_dir, socket_path, server) = start_server(Box::new(TestHandler)).await;

            assert_eq!(
                decision_for(&socket_path, MessageType::RequestHeaders, NOT_AN_EVENT).await,
                None
            );

            // A good event on a new connection is answered as before.
            let good = serde_json::to_vec(&test_request("cid-good")).expect("event serializes");
            assert_eq!(
                decision_for(&socket_path, MessageType::RequestHeaders, &good).await,
                Some(crate::Decision::Allow)
            );

            server.abort();
        }

        /// The next reply on a connection: the correlation id it is addressed
        /// to and its decision, or `None` when the server closed the
        /// connection instead.
        async fn read_reply(
            reader: &mut BufReader<OwnedReadHalf>,
        ) -> Option<(String, crate::Decision)> {
            let reply = tokio::time::timeout(Duration::from_secs(5), read_message(reader))
                .await
                .expect("the server neither answered nor closed the connection");
            match reply {
                Ok((MessageType::AgentResponse, bytes)) => {
                    let response: AgentResponse =
                        serde_json::from_slice(&bytes).expect("the response decodes");
                    let correlation_id = response
                        .audit
                        .custom
                        .get("correlation_id")
                        .and_then(|id| id.as_str())
                        .unwrap_or_default()
                        .to_string();
                    Some((correlation_id, response.decision))
                }
                Ok((other, _)) => panic!("unexpected reply {other:?}"),
                Err(AgentProtocolError::ConnectionClosed) => None,
                Err(e) => panic!("unexpected error {e}"),
            }
        }

        /// A `RequestComplete` the server cannot decode is a notification the
        /// proxy never reads the reply to, so it must not take the connection
        /// down with it: the proxy keeps one connection per agent busy with
        /// many requests' calls, and closing it fails all of them.
        #[tokio::test]
        async fn an_undecodable_request_complete_is_answered_and_the_connection_is_kept() {
            let (_dir, socket_path, server) = start_server(Box::new(TestHandler)).await;
            let (mut reader, mut writer) = connect_by_hand(&socket_path).await;

            // Three calls on the one connection, written before any is read:
            // the middle one is the `RequestComplete`.
            let before = serde_json::to_vec(&test_request("cid-before")).expect("event serializes");
            let after = serde_json::to_vec(&test_request("cid-after")).expect("event serializes");
            write_message(&mut writer, MessageType::RequestHeaders, &before)
                .await
                .expect("send the first event");
            write_message(&mut writer, MessageType::RequestComplete, NOT_AN_EVENT)
                .await
                .expect("send the undecodable event");
            write_message(&mut writer, MessageType::RequestHeaders, &after)
                .await
                .expect("send the last event");

            let mut replies = Vec::new();
            while replies.len() < 3 {
                let Some(reply) = read_reply(&mut reader).await else {
                    break;
                };
                replies.push(reply);
            }
            assert_eq!(
                replies,
                vec![
                    ("cid-before".to_string(), crate::Decision::Allow),
                    ("cid-undecodable".to_string(), crate::Decision::Allow),
                    ("cid-after".to_string(), crate::Decision::Allow),
                ],
                "the connection ended before every call on it was answered"
            );

            server.abort();
        }

        /// With no correlation id to address a reply to there is nothing to
        /// send: the client matches replies to calls by that id. The
        /// connection is kept all the same.
        #[tokio::test]
        async fn an_undecodable_request_complete_with_no_correlation_id_keeps_the_connection() {
            let (_dir, socket_path, server) = start_server(Box::new(TestHandler)).await;
            let (mut reader, mut writer) = connect_by_hand(&socket_path).await;

            write_message(
                &mut writer,
                MessageType::RequestComplete,
                br#"{"status":"not a number"}"#,
            )
            .await
            .expect("send the undecodable event");
            let after = serde_json::to_vec(&test_request("cid-after")).expect("event serializes");
            write_message(&mut writer, MessageType::RequestHeaders, &after)
                .await
                .expect("send the next event");

            // The first reply is the next event's: nothing answered the other.
            assert_eq!(
                read_reply(&mut reader).await,
                Some(("cid-after".to_string(), crate::Decision::Allow)),
                "the connection was closed, or the undecodable event was answered"
            );

            server.abort();
        }

        /// A `Configure` the agent could not read must not be taken for one
        /// it accepted: the proxy uses that reply to decide whether to send
        /// requests to a connection at all.
        #[tokio::test]
        async fn a_configure_that_cannot_be_decoded_is_not_accepted() {
            let (_dir, socket_path, server) = start_server(Box::new(TestHandler)).await;

            let client = AgentClientV2Uds::new("configure", &socket_path, Duration::from_secs(5))
                .await
                .expect("client");
            client.connect().await.expect("handshake succeeds");

            let result = client
                .send_configure("cid-configure", &serde_json::json!({ "config_version": 5 }))
                .await;
            assert!(
                matches!(result, Err(AgentProtocolError::ConnectionClosed)),
                "expected the call to fail, got {result:?}"
            );

            server.abort();
        }

        /// A handler that panics must reach the proxy as a failed call. It
        /// does so because the connection's task ends and the socket closes;
        /// this keeps it from ever becoming a reply.
        #[tokio::test]
        async fn a_handler_that_panics_is_a_failed_call_not_an_allow() {
            let (_dir, socket_path, server) = start_server(Box::new(PanickingHandler)).await;

            let client = AgentClientV2Uds::new("panicking", &socket_path, Duration::from_secs(5))
                .await
                .expect("client");
            client.connect().await.expect("handshake succeeds");

            let result = client
                .send_request_headers("cid-panic", &test_request("cid-panic"))
                .await;
            assert!(
                matches!(result, Err(AgentProtocolError::ConnectionClosed)),
                "expected the call to fail, got {result:?}"
            );

            server.abort();
        }
    }

    /// Events on one connection are handled concurrently: a slow event does
    /// not hold up the others sent over the same connection.
    #[tokio::test]
    async fn events_on_one_connection_are_handled_concurrently() {
        use crate::v2::uds::AgentClientV2Uds;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct SlowHandler {
            running: Arc<AtomicUsize>,
            most_at_once: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl AgentHandlerV2 for SlowHandler {
            fn capabilities(&self) -> AgentCapabilities {
                AgentCapabilities::new("slow", "Slow", "1.0.0")
            }

            async fn on_request_headers(&self, _event: RequestHeadersEvent) -> AgentResponse {
                let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
                self.most_at_once.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(300)).await;
                self.running.fetch_sub(1, Ordering::SeqCst);
                AgentResponse::default_allow()
            }
        }

        let most_at_once = Arc::new(AtomicUsize::new(0));
        let socket_path = format!("/tmp/test-uds-v2-concurrent-{}.sock", std::process::id());
        let server = UdsAgentServerV2::new(
            "slow",
            &socket_path,
            Box::new(SlowHandler {
                running: Arc::new(AtomicUsize::new(0)),
                most_at_once: Arc::clone(&most_at_once),
            }),
        );
        let server_handle = tokio::spawn(async move {
            let _ = server.run().await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = Arc::new(
            AgentClientV2Uds::new("client", &socket_path, Duration::from_secs(5))
                .await
                .expect("client connects"),
        );
        client.connect().await.expect("handshake succeeds");

        let started = std::time::Instant::now();
        let calls: Vec<_> = (0..8)
            .map(|i| {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    let cid = format!("cid-{i}");
                    let event = RequestHeadersEvent {
                        metadata: RequestMetadata {
                            correlation_id: cid.clone(),
                            request_id: cid.clone(),
                            client_ip: "127.0.0.1".to_string(),
                            client_port: 12345,
                            server_name: None,
                            protocol: "HTTP/1.1".to_string(),
                            tls_version: None,
                            tls_cipher: None,
                            route_id: None,
                            upstream_id: None,
                            timestamp: "0".to_string(),
                            traceparent: None,
                            client_cert_chain: None,
                        },
                        method: "GET".to_string(),
                        uri: "/".to_string(),
                        headers: std::collections::HashMap::new(),
                    };
                    client.send_request_headers(&cid, &event).await
                })
            })
            .collect();
        for call in calls {
            call.await.expect("call task").expect("reply");
        }
        let elapsed = started.elapsed();

        // One at a time, eight 300 ms events take 2.4 s.
        assert!(
            elapsed < Duration::from_millis(1200),
            "eight events on one connection took {elapsed:?}"
        );
        assert!(most_at_once.load(Ordering::SeqCst) > 1);

        server_handle.abort();
        let _ = std::fs::remove_file(&socket_path);
    }
}
