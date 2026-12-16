//! HAProxy's PROXY protocol, v1 (text) and v2 (binary), on the listeners with
//! `proxy-protocol` set.
//!
//! A load balancer that forwards TCP connections sends one header ahead of the
//! client's bytes, naming the client's address and the address it connected
//! to. Zentinel reads it before anything else reads the connection: on TLS
//! listeners in Pingora's pre-TLS step, before the handshake
//! ([`ReadProxyHeaderBeforeTls`]); on cleartext listeners, which Pingora hands
//! to the app without such a step, at the start of
//! [`ConnectionLimitedApp`](crate::connection_limit::ConnectionLimitedApp)'s
//! `process_new` ([`ProxyProtocolListeners::accept_cleartext`]). Either way no
//! byte of the header reaches rustls or the HTTP parser, and bytes read past
//! it are put back on the stream.
//!
//! The header's source address replaces the peer address of the connection's
//! socket digest, which is where Pingora's `client_addr()` comes from: access
//! logs, `trusted-proxies`, rate limits, agents and the connection limits all
//! see the client the header names. Its destination address is recorded as
//! the digest's `original_dst`. The local address is kept as the socket's own,
//! since it identifies the listener. A v1 `UNKNOWN` or a v2 `LOCAL` header
//! (a balancer's health check), and a v2 header for a family other than TCP
//! over IPv4 or IPv6, leave the digest as it was.
//!
//! The parser ([`parse`]) borrows the bytes it is given and does not allocate.
//! Reading a header ([`read_header`]) uses a stack buffer, and the heap only
//! for a v2 header too long for it.
//!
//! Specification: <https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt>.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora_core::listeners::PreTlsProcess;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use pingora_core::protocols::{GetSocketDigest, SocketDigest, Stream};
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::{debug, warn};

use zentinel_config::{ListenerConfig, ProxyProtocolMode};

use crate::connection_limit::HandshakeTracker;
use crate::proxy::listener_addr::listener_for_addr;

/// What a v1 header starts with.
pub const V1_PREFIX: &[u8; 6] = b"PROXY ";

/// The longest v1 header a receiver has to take, CRLF included. The longest
/// one with addresses (`TCP6`) is 104 bytes.
pub const V1_MAX_LEN: usize = 107;

/// What a v2 header starts with.
pub const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// The fixed part of a v2 header: the signature, the version and command,
/// the family and transport, and the length of the rest.
const V2_FIXED_LEN: usize = 16;

/// Which version of the protocol a header is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyVersion {
    V1,
    V2,
}

impl std::fmt::Display for ProxyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        })
    }
}

/// A parsed PROXY protocol header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeader {
    pub version: ProxyVersion,
    /// The connection the balancer forwarded. `None` for a v1 `UNKNOWN`, a v2
    /// `LOCAL` (the balancer's own connection, such as a health check), and a
    /// v2 `PROXY` for anything but TCP over IPv4 or IPv6: the connection's own
    /// addresses stand.
    pub addresses: Option<ProxiedAddresses>,
}

/// The addresses of the connection a balancer forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxiedAddresses {
    /// The client.
    pub source: SocketAddr,
    /// The address the client connected to.
    pub destination: SocketAddr,
}

/// What [`parse`] made of the start of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    /// A whole header, `len` bytes long.
    Complete { header: ProxyHeader, len: usize },
    /// The start of a header, or too few bytes to tell: read more.
    Incomplete,
    /// The connection does not start with a header.
    NotProxy,
}

/// Why a connection's PROXY protocol header was refused.
#[derive(Debug, thiserror::Error)]
pub enum ProxyHeaderError {
    #[error("the connection did not start with a PROXY protocol header")]
    Missing,
    #[error("PROXY protocol {got} header on a listener that accepts {expected} only")]
    WrongVersion {
        expected: ProxyVersion,
        got: ProxyVersion,
    },
    #[error("PROXY protocol v1 header has no CRLF within {V1_MAX_LEN} bytes")]
    V1TooLong,
    #[error("malformed PROXY protocol v1 header: {0}")]
    V1Malformed(&'static str),
    #[error("PROXY protocol v2 header has version {0}; only 2 is defined")]
    V2Version(u8),
    #[error(
        "PROXY protocol v2 header has command {0:#x}; only LOCAL (0x0) and PROXY (0x1) are defined"
    )]
    V2Command(u8),
    #[error(
        "PROXY protocol v2 header has address family and transport {0:#04x}, which are not defined"
    )]
    V2Family(u8),
    #[error(
        "PROXY protocol v2 header has {got} bytes of addresses and TLVs, fewer than the {need} \
         its address family needs"
    )]
    V2AddressTooShort { got: usize, need: usize },
    #[error("PROXY protocol v2 header has a TLV that runs past the end of the header")]
    V2TlvTruncated,
    #[error(
        "the connection closed after {0} bytes, before the PROXY protocol header was complete"
    )]
    Truncated(usize),
    #[error("no complete PROXY protocol header within {0:?}")]
    Timeout(Duration),
    #[error("reading the PROXY protocol header: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T, E = ProxyHeaderError> = std::result::Result<T, E>;

/// Which header `buf` is the start of, as far as its first bytes tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prefix {
    NeedMore,
    V1,
    V2,
    NotProxy,
}

fn classify(buf: &[u8]) -> Prefix {
    let starts_like = |pattern: &[u8]| {
        let n = buf.len().min(pattern.len());
        buf[..n] == pattern[..n]
    };
    // The two prefixes differ in their first byte, so an empty buffer is
    // the only one that starts like both.
    if starts_like(V2_SIGNATURE) {
        if buf.len() >= V2_SIGNATURE.len() {
            Prefix::V2
        } else {
            Prefix::NeedMore
        }
    } else if starts_like(V1_PREFIX) {
        if buf.len() >= V1_PREFIX.len() {
            Prefix::V1
        } else {
            Prefix::NeedMore
        }
    } else {
        Prefix::NotProxy
    }
}

/// Parse the PROXY protocol header at the start of `buf`, the first bytes
/// read from a connection. Bytes after the header are not looked at.
pub fn parse(buf: &[u8]) -> Result<Parsed> {
    match classify(buf) {
        Prefix::NeedMore => Ok(Parsed::Incomplete),
        Prefix::NotProxy => Ok(Parsed::NotProxy),
        Prefix::V1 => parse_v1(buf),
        Prefix::V2 => parse_v2(buf),
    }
}

/// `buf` starts with [`V1_PREFIX`].
fn parse_v1(buf: &[u8]) -> Result<Parsed> {
    let window = &buf[..buf.len().min(V1_MAX_LEN)];
    let Some(lf) = window.iter().position(|&b| b == b'\n') else {
        return if buf.len() >= V1_MAX_LEN {
            Err(ProxyHeaderError::V1TooLong)
        } else {
            Ok(Parsed::Incomplete)
        };
    };
    if window[lf - 1] != b'\r' {
        return Err(ProxyHeaderError::V1Malformed(
            "the line does not end in CRLF",
        ));
    }
    let line = std::str::from_utf8(&window[V1_PREFIX.len()..lf - 1])
        .ok()
        .filter(|line| line.is_ascii())
        .ok_or(ProxyHeaderError::V1Malformed("the line is not ASCII"))?;
    let mut fields = line.split(' ');
    let addresses = match fields.next() {
        // What follows UNKNOWN, if anything, is to be ignored.
        Some("UNKNOWN") => None,
        Some(protocol @ ("TCP4" | "TCP6")) => {
            let [Some(source), Some(destination), Some(source_port), Some(destination_port), None] = [
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ] else {
                return Err(ProxyHeaderError::V1Malformed(
                    "expected a source and a destination address and port, each after one space",
                ));
            };
            let ip = |s: &str| -> Result<IpAddr> {
                if protocol == "TCP4" {
                    s.parse::<Ipv4Addr>().map(IpAddr::V4).map_err(|_| {
                        ProxyHeaderError::V1Malformed("an address of TCP4 is not an IPv4 address")
                    })
                } else {
                    s.parse::<Ipv6Addr>().map(IpAddr::V6).map_err(|_| {
                        ProxyHeaderError::V1Malformed("an address of TCP6 is not an IPv6 address")
                    })
                }
            };
            Some(ProxiedAddresses {
                source: SocketAddr::new(ip(source)?, v1_port(source_port)?),
                destination: SocketAddr::new(ip(destination)?, v1_port(destination_port)?),
            })
        }
        _ => {
            return Err(ProxyHeaderError::V1Malformed(
                "the protocol is not TCP4, TCP6 or UNKNOWN",
            ))
        }
    };
    Ok(Parsed::Complete {
        header: ProxyHeader {
            version: ProxyVersion::V1,
            addresses,
        },
        len: lf + 1,
    })
}

/// A v1 port: decimal digits only (no sign), at most 65535.
fn v1_port(s: &str) -> Result<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyHeaderError::V1Malformed(
            "a port is not a number from 0 to 65535",
        ));
    }
    s.parse()
        .map_err(|_| ProxyHeaderError::V1Malformed("a port is not a number from 0 to 65535"))
}

/// The fixed part of a v2 header, checked.
#[derive(Debug, Clone, Copy)]
struct V2Fixed {
    /// `false` for LOCAL, `true` for PROXY.
    proxy: bool,
    /// The family (high nibble) and transport (low nibble).
    family: u8,
    /// The length of the addresses and TLVs that follow.
    len: usize,
}

/// Address family and transport bytes of a v2 header.
const V2_TCP4: u8 = 0x11;
const V2_TCP6: u8 = 0x21;

/// Check the fixed part of a v2 header, which starts with [`V2_SIGNATURE`].
fn v2_fixed(fixed: &[u8; V2_FIXED_LEN]) -> Result<V2Fixed> {
    let version = fixed[12] >> 4;
    if version != 2 {
        return Err(ProxyHeaderError::V2Version(version));
    }
    let proxy = match fixed[12] & 0x0f {
        0x0 => false,
        0x1 => true,
        command => return Err(ProxyHeaderError::V2Command(command)),
    };
    let family = fixed[13];
    // A LOCAL header's family is to be ignored; a PROXY header's must be one
    // the specification defines.
    if proxy && (family >> 4 > 3 || family & 0x0f > 2) {
        return Err(ProxyHeaderError::V2Family(family));
    }
    Ok(V2Fixed {
        proxy,
        family,
        len: usize::from(u16::from_be_bytes([fixed[14], fixed[15]])),
    })
}

/// The addresses of a v2 header, from the `fixed.len` bytes that follow its
/// fixed part. The TLVs after them are checked to fit and otherwise skipped.
fn v2_addresses(fixed: V2Fixed, rest: &[u8]) -> Result<Option<ProxiedAddresses>> {
    debug_assert_eq!(rest.len(), fixed.len);
    if !fixed.proxy {
        // LOCAL: the receiver uses the connection's own addresses and
        // discards the rest of the header.
        return Ok(None);
    }
    let address_len = match fixed.family >> 4 {
        // UNSPEC: no address of a known layout, so where TLVs would start
        // is unknown too.
        0x0 => return Ok(None),
        0x1 => 12,
        0x2 => 36,
        _ => 216, // UNIX: two 108-byte paths
    };
    if rest.len() < address_len {
        return Err(ProxyHeaderError::V2AddressTooShort {
            got: rest.len(),
            need: address_len,
        });
    }
    let (block, mut tlvs) = rest.split_at(address_len);
    while !tlvs.is_empty() {
        let [_, hi, lo, ..] = *tlvs else {
            return Err(ProxyHeaderError::V2TlvTruncated);
        };
        let value_len = usize::from(u16::from_be_bytes([hi, lo]));
        tlvs = tlvs
            .get(3 + value_len..)
            .ok_or(ProxyHeaderError::V2TlvTruncated)?;
    }
    let port = |at: usize| u16::from_be_bytes([block[at], block[at + 1]]);
    Ok(match fixed.family {
        V2_TCP4 => {
            let ip = |at: usize| {
                IpAddr::V4(Ipv4Addr::new(
                    block[at],
                    block[at + 1],
                    block[at + 2],
                    block[at + 3],
                ))
            };
            Some(ProxiedAddresses {
                source: SocketAddr::new(ip(0), port(8)),
                destination: SocketAddr::new(ip(4), port(10)),
            })
        }
        V2_TCP6 => {
            let ip = |at: usize| {
                let octets: [u8; 16] = block[at..at + 16].try_into().expect("16 bytes");
                IpAddr::V6(Ipv6Addr::from(octets))
            };
            Some(ProxiedAddresses {
                source: SocketAddr::new(ip(0), port(32)),
                destination: SocketAddr::new(ip(16), port(34)),
            })
        }
        // UDP, or a Unix socket: not a TCP client this connection stands for.
        _ => None,
    })
}

/// `buf` starts with [`V2_SIGNATURE`].
fn parse_v2(buf: &[u8]) -> Result<Parsed> {
    let Some(fixed) = buf.first_chunk::<V2_FIXED_LEN>() else {
        return Ok(Parsed::Incomplete);
    };
    let fixed = v2_fixed(fixed)?;
    let len = V2_FIXED_LEN + fixed.len;
    let Some(rest) = buf.get(V2_FIXED_LEN..len) else {
        return Ok(Parsed::Incomplete);
    };
    Ok(Parsed::Complete {
        header: ProxyHeader {
            version: ProxyVersion::V2,
            addresses: v2_addresses(fixed, rest)?,
        },
        len,
    })
}

/// What [`read_header`] read from a connection.
#[derive(Debug)]
pub struct HeaderRead {
    /// The header; `None` when the mode is `optional` and the connection
    /// does not start with one.
    pub header: Option<ProxyHeader>,
    /// Bytes read past the header (without one, all the bytes read). They
    /// are the start of the TLS handshake or of the request, and must be put
    /// back on the stream.
    pub unread: Vec<u8>,
}

/// Fill `buf[*filled..end]` with at least one more byte.
async fn read_more<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    filled: &mut usize,
    end: usize,
) -> Result<()> {
    let n = reader.read(&mut buf[*filled..end]).await?;
    if n == 0 {
        return Err(ProxyHeaderError::Truncated(*filled));
    }
    *filled += n;
    Ok(())
}

/// Read the PROXY protocol header `mode` expects from the start of `reader`.
///
/// A v2 header is read exactly: its fixed part tells its length. A v1 header
/// ends at a CRLF, so up to [`V1_MAX_LEN`] bytes may be read and those past
/// it are returned in [`HeaderRead::unread`]. In `optional` mode as few bytes
/// are read as tell a header from anything else, at most 16. With `off`
/// nothing is read.
pub async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    mode: ProxyProtocolMode,
) -> Result<HeaderRead> {
    if mode == ProxyProtocolMode::Off {
        return Ok(HeaderRead {
            header: None,
            unread: Vec::new(),
        });
    }
    let mut buf = [0u8; V1_MAX_LEN];
    let mut filled = 0;
    // No more than the fixed part of a v2 header until the version is known.
    let version = loop {
        match classify(&buf[..filled]) {
            Prefix::V1 => break ProxyVersion::V1,
            Prefix::V2 => break ProxyVersion::V2,
            Prefix::NotProxy if mode.requires_header() => return Err(ProxyHeaderError::Missing),
            Prefix::NotProxy => {
                return Ok(HeaderRead {
                    header: None,
                    unread: buf[..filled].to_vec(),
                })
            }
            Prefix::NeedMore => read_more(reader, &mut buf, &mut filled, V2_FIXED_LEN).await?,
        }
    };
    let expected = match mode {
        ProxyProtocolMode::V1 => Some(ProxyVersion::V1),
        ProxyProtocolMode::V2 => Some(ProxyVersion::V2),
        _ => None,
    };
    if let Some(expected) = expected.filter(|&expected| expected != version) {
        return Err(ProxyHeaderError::WrongVersion {
            expected,
            got: version,
        });
    }
    match version {
        ProxyVersion::V1 => loop {
            if let Parsed::Complete { header, len } = parse_v1(&buf[..filled])? {
                return Ok(HeaderRead {
                    header: Some(header),
                    unread: buf[len..filled].to_vec(),
                });
            }
            // `parse_v1` fails rather than ask for more once V1_MAX_LEN bytes
            // are in, so there is room.
            read_more(reader, &mut buf, &mut filled, V1_MAX_LEN).await?;
        },
        ProxyVersion::V2 => {
            while filled < V2_FIXED_LEN {
                read_more(reader, &mut buf, &mut filled, V2_FIXED_LEN).await?;
            }
            let fixed = v2_fixed(buf.first_chunk().expect("V2_FIXED_LEN bytes"))?;
            let mut heap;
            let rest = if fixed.len <= buf.len() - V2_FIXED_LEN {
                &mut buf[V2_FIXED_LEN..V2_FIXED_LEN + fixed.len]
            } else {
                heap = vec![0u8; fixed.len];
                &mut heap[..]
            };
            reader.read_exact(rest).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    ProxyHeaderError::Truncated(V2_FIXED_LEN)
                } else {
                    ProxyHeaderError::Io(e)
                }
            })?;
            Ok(HeaderRead {
                header: Some(ProxyHeader {
                    version: ProxyVersion::V2,
                    addresses: v2_addresses(fixed, rest)?,
                }),
                unread: Vec::new(),
            })
        }
    }
}

/// The listeners bound at startup, for finding the `proxy-protocol` mode and
/// header timeout of the one a connection arrived on. Like the rest of a
/// listener's settings, these are not changed by a reload.
pub struct ProxyProtocolListeners {
    listeners: Vec<ListenerConfig>,
}

impl ProxyProtocolListeners {
    /// `None` when none of `listeners` has `proxy-protocol` set.
    pub fn new(listeners: &[ListenerConfig]) -> Option<Arc<Self>> {
        listeners
            .iter()
            .any(|l| l.proxy_protocol != ProxyProtocolMode::Off)
            .then(|| {
                Arc::new(Self {
                    listeners: listeners.to_vec(),
                })
            })
    }

    /// The listener with `proxy-protocol` set that a connection with socket
    /// digest `digest` arrived on, if it arrived on one.
    fn listener_for(&self, digest: &SocketDigest) -> Option<&ListenerConfig> {
        let local = digest.local_addr()?.as_inet().copied()?;
        listener_for_addr(&self.listeners, local)
            .filter(|l| l.proxy_protocol != ProxyProtocolMode::Off)
    }

    /// Whether [`Self::accept_cleartext`] reads a header from `stream`: a
    /// cleartext connection on a listener with `proxy-protocol` set.
    pub fn reads_cleartext_header(&self, stream: &Stream) -> bool {
        stream.as_any().is::<L4Stream>()
            && stream
                .get_socket_digest()
                .is_some_and(|digest| self.listener_for(&digest).is_some())
    }

    /// Read the header of a connection accepted on a listener with
    /// `proxy-protocol` set, put back what was read past it, and make the
    /// client it names the connection's peer. A connection on any other
    /// listener is not read.
    ///
    /// The header has the listener's `header-timeout-secs` to arrive (no
    /// limit when that is `0`).
    pub async fn accept(&self, stream: &mut L4Stream) -> Result<Option<ProxyHeader>> {
        let Some(digest) = stream.get_socket_digest() else {
            return Ok(None);
        };
        let Some(listener) = self.listener_for(&digest) else {
            return Ok(None);
        };
        let read = read_header(stream, listener.proxy_protocol);
        let read = match listener.header_timeout_secs {
            0 => read.await?,
            secs => {
                let limit = Duration::from_secs(secs);
                tokio::time::timeout(limit, read)
                    .await
                    .map_err(|_| ProxyHeaderError::Timeout(limit))??
            }
        };
        stream.rewind(&read.unread);
        if let Some(addresses) = read.header.and_then(|h| h.addresses) {
            let proxied = SocketDigest::from_raw_fd(stream.as_raw_fd());
            let _ = proxied
                .peer_addr
                .set(Some(PingoraSocketAddr::Inet(addresses.source)));
            let _ = proxied.local_addr.set(digest.local_addr().cloned());
            let _ = proxied
                .original_dst
                .set(Some(PingoraSocketAddr::Inet(addresses.destination)));
            stream.set_socket_digest(proxied);
        }
        debug!(
            listener_id = %listener.id,
            peer = ?digest.peer_addr(),
            header = ?read.header,
            "PROXY protocol header read"
        );
        Ok(read.header)
    }

    /// [`Self::accept`] for a connection Pingora hands to the app as it is,
    /// which is a cleartext (`http`, `h2c`) one: Pingora's pre-TLS step runs
    /// on TLS listeners only. A TLS connection, whose header that step has
    /// read already, is returned unread. `None` when the connection is to be
    /// closed.
    ///
    /// Called once per connection: the HTTP app serves every request of a
    /// connection before it returns, and never hands it back for reuse.
    pub async fn accept_cleartext(&self, stream: Stream) -> Option<Stream> {
        if !stream.as_any().is::<L4Stream>() {
            return Some(stream);
        }
        let mut l4 = stream.into_any().downcast::<L4Stream>().ok()?;
        match self.accept(&mut l4).await {
            Ok(_) => Some(l4),
            Err(error) => {
                let peer = l4
                    .get_socket_digest()
                    .and_then(|d| d.peer_addr().map(ToString::to_string))
                    .unwrap_or_default();
                match error {
                    ProxyHeaderError::Truncated(_) | ProxyHeaderError::Io(_) => {
                        debug!(peer = %peer, error = %error, "Connection closed: PROXY protocol")
                    }
                    _ => warn!(peer = %peer, error = %error, "Connection closed: PROXY protocol"),
                }
                None
            }
        }
    }
}

/// Pingora's pre-TLS step for the TLS listeners: reads the PROXY protocol
/// header of a connection on a listener with `proxy-protocol` set, and enters
/// every connection in the handshake tracker.
///
/// A connection is entered before its header is read, so that one waiting for
/// the header counts as a handshake in progress, as it is for the graceful
/// shutdown's drain. Once the header is read the entry moves to the socket
/// digest that names the client, which is the one `process_new` sees, and the
/// handshake's duration is counted from there. An error closes the connection
/// before the handshake; Pingora logs it.
pub struct ReadProxyHeaderBeforeTls {
    listeners: Arc<ProxyProtocolListeners>,
    handshakes: Arc<HandshakeTracker>,
}

impl ReadProxyHeaderBeforeTls {
    pub fn new(
        listeners: Arc<ProxyProtocolListeners>,
        handshakes: Arc<HandshakeTracker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            listeners,
            handshakes,
        })
    }
}

#[async_trait]
impl PreTlsProcess for ReadProxyHeaderBeforeTls {
    async fn process(&self, stream: &mut L4Stream) -> pingora_core::Result<()> {
        // Held until the entry has moved: the entry counts only while its
        // digest is alive, and reading the header may replace the stream's.
        let accepted = stream.get_socket_digest();
        if let Some(digest) = &accepted {
            self.handshakes.began(digest);
        }
        self.listeners.accept(stream).await.map_err(|e| {
            pingora_core::Error::explain(pingora_core::ErrorType::HandshakeError, e.to_string())
        })?;
        if let (Some(before), Some(after)) = (&accepted, stream.get_socket_digest()) {
            self.handshakes.header_read(before, &after);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(buf: &[u8]) -> (ProxyHeader, usize) {
        match parse(buf).unwrap() {
            Parsed::Complete { header, len } => (header, len),
            other => panic!("expected a complete header, got {other:?}"),
        }
    }

    fn addrs(source: &str, destination: &str) -> Option<ProxiedAddresses> {
        Some(ProxiedAddresses {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
        })
    }

    /// A v2 header: `ver_cmd`, `family`, then `rest` (addresses and TLVs).
    fn v2(ver_cmd: u8, family: u8, rest: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.push(ver_cmd);
        out.push(family);
        out.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        out.extend_from_slice(rest);
        out
    }

    fn v2_tcp4_block() -> Vec<u8> {
        let mut block = vec![192, 0, 2, 1, 198, 51, 100, 7];
        block.extend_from_slice(&56324u16.to_be_bytes());
        block.extend_from_slice(&443u16.to_be_bytes());
        block
    }

    // ---- v1 ----

    #[test]
    fn v1_tcp4() {
        let buf = b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 443\r\nGET / HTTP/1.1\r\n";
        let (header, len) = complete(buf);
        assert_eq!(header.version, ProxyVersion::V1);
        assert_eq!(
            header.addresses,
            addrs("192.0.2.1:56324", "198.51.100.7:443")
        );
        assert_eq!(&buf[len..], b"GET / HTTP/1.1\r\n");
    }

    #[test]
    fn v1_tcp6() {
        let buf = b"PROXY TCP6 2001:db8::1 2001:db8::2 65535 0\r\n";
        let (header, len) = complete(buf);
        assert_eq!(
            header.addresses,
            addrs("[2001:db8::1]:65535", "[2001:db8::2]:0")
        );
        assert_eq!(len, buf.len());
    }

    #[test]
    fn v1_longest_headers_fit() {
        // The longest TCP6 header is 104 bytes.
        let buf = b"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
        assert_eq!(buf.len(), 104);
        assert_eq!(complete(buf).1, buf.len());
        // Receivers take lines of up to 107 bytes.
        let mut buf = b"PROXY UNKNOWN ".to_vec();
        buf.resize(V1_MAX_LEN - 2, b'x');
        buf.extend_from_slice(b"\r\n");
        assert_eq!(complete(&buf).1, V1_MAX_LEN);
    }

    #[test]
    fn v1_unknown() {
        for buf in [
            &b"PROXY UNKNOWN\r\n"[..],
            b"PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n",
        ] {
            let (header, len) = complete(buf);
            assert_eq!(header.addresses, None);
            assert_eq!(len, buf.len());
        }
    }

    #[test]
    fn v1_incomplete() {
        for buf in [
            &b""[..],
            b"P",
            b"PROX",
            b"PROXY ",
            b"PROXY TCP4 192.0.2.1",
            b"PROXY UNKNOWN\r",
        ] {
            assert_eq!(parse(buf).unwrap(), Parsed::Incomplete, "{buf:?}");
        }
    }

    #[test]
    fn v1_malformed() {
        for buf in [
            &b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 443\n"[..], // LF without CR
            b"PROXY TCP5 192.0.2.1 198.51.100.7 56324 443\r\n",
            b"PROXY tcp4 192.0.2.1 198.51.100.7 56324 443\r\n",
            b"PROXY \r\n",
            b"PROXY TCP4 2001:db8::1 198.51.100.7 56324 443\r\n", // family mismatch
            b"PROXY TCP6 192.0.2.1 2001:db8::2 56324 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.7 65536 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.7 +5632 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.7 56324\r\n", // a field short
            b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 443 1\r\n", // a field over
            b"PROXY TCP4  192.0.2.1 198.51.100.7 56324 443\r\n", // two spaces
            b"PROXY TCP4 192.0.2.01 198.51.100.7 56324 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 443 \r\n",
            b"PROXY UNKNOWN \xff\r\n",
        ] {
            assert!(
                matches!(parse(buf), Err(ProxyHeaderError::V1Malformed(_))),
                "{:?}: {:?}",
                String::from_utf8_lossy(buf),
                parse(buf)
            );
        }
    }

    #[test]
    fn v1_without_crlf_within_the_limit() {
        let mut buf = b"PROXY UNKNOWN ".to_vec();
        buf.resize(V1_MAX_LEN, b'x');
        assert!(matches!(parse(&buf), Err(ProxyHeaderError::V1TooLong)));
        // A CRLF just past the limit does not help.
        buf.extend_from_slice(b"\r\n");
        assert!(matches!(parse(&buf), Err(ProxyHeaderError::V1TooLong)));
    }

    // ---- v2 ----

    #[test]
    fn v2_tcp4() {
        let mut buf = v2(0x21, V2_TCP4, &v2_tcp4_block());
        let header_len = buf.len();
        buf.extend_from_slice(b"\x16\x03\x01"); // a TLS ClientHello follows
        let (header, len) = complete(&buf);
        assert_eq!(header.version, ProxyVersion::V2);
        assert_eq!(
            header.addresses,
            addrs("192.0.2.1:56324", "198.51.100.7:443")
        );
        assert_eq!(len, header_len);
    }

    #[test]
    fn v2_tcp6() {
        let mut block = Vec::new();
        block.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        block.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        block.extend_from_slice(&40000u16.to_be_bytes());
        block.extend_from_slice(&8443u16.to_be_bytes());
        let (header, len) = complete(&v2(0x21, V2_TCP6, &block));
        assert_eq!(
            header.addresses,
            addrs("[2001:db8::1]:40000", "[2001:db8::2]:8443")
        );
        assert_eq!(len, V2_FIXED_LEN + 36);
    }

    #[test]
    fn v2_local_keeps_the_connection_addresses() {
        // A health check: LOCAL, UNSPEC, nothing after the fixed part.
        let (header, len) = complete(&v2(0x20, 0x00, &[]));
        assert_eq!(header.addresses, None);
        assert_eq!(len, V2_FIXED_LEN);
        // LOCAL ignores whatever family and block come with it.
        let (header, _) = complete(&v2(0x20, 0xff, &[1, 2, 3]));
        assert_eq!(header.addresses, None);
    }

    #[test]
    fn v2_proxy_without_tcp_addresses() {
        // UNSPEC, UDP over IPv4, and a Unix stream socket.
        let unix = vec![0u8; 216];
        for (family, block) in [
            (0x00, &[][..]),
            (0x12, &v2_tcp4_block()[..]),
            (0x31, &unix[..]),
        ] {
            let (header, _) = complete(&v2(0x21, family, block));
            assert_eq!(header.addresses, None, "family {family:#04x}");
        }
    }

    #[test]
    fn v2_tlvs_are_skipped() {
        let mut rest = v2_tcp4_block();
        rest.extend_from_slice(&[0x01, 0x00, 0x02, b'h', b'2']); // ALPN
        rest.extend_from_slice(&[0x04, 0x00, 0x00]); // NOOP, empty
        rest.extend_from_slice(&[0x02, 0x00, 0x0b]); // AUTHORITY
        rest.extend_from_slice(b"example.com");
        let buf = v2(0x21, V2_TCP4, &rest);
        let (header, len) = complete(&buf);
        assert_eq!(
            header.addresses,
            addrs("192.0.2.1:56324", "198.51.100.7:443")
        );
        assert_eq!(len, buf.len());
    }

    #[test]
    fn v2_truncated_tlvs_are_refused() {
        for tlvs in [&[0x01][..], &[0x01, 0x00], &[0x01, 0x00, 0x03, b'h', b'2']] {
            let mut rest = v2_tcp4_block();
            rest.extend_from_slice(tlvs);
            assert!(
                matches!(
                    parse(&v2(0x21, V2_TCP4, &rest)),
                    Err(ProxyHeaderError::V2TlvTruncated)
                ),
                "{tlvs:?}"
            );
        }
    }

    #[test]
    fn v2_malformed() {
        let block = v2_tcp4_block();
        assert!(matches!(
            parse(&v2(0x11, V2_TCP4, &block)),
            Err(ProxyHeaderError::V2Version(1))
        ));
        assert!(matches!(
            parse(&v2(0x22, V2_TCP4, &block)),
            Err(ProxyHeaderError::V2Command(2))
        ));
        for family in [0x41, 0x13, 0xf1] {
            assert!(
                matches!(
                    parse(&v2(0x21, family, &block)),
                    Err(ProxyHeaderError::V2Family(_))
                ),
                "{family:#04x}"
            );
        }
        assert!(matches!(
            parse(&v2(0x21, V2_TCP4, &block[..11])),
            Err(ProxyHeaderError::V2AddressTooShort { got: 11, need: 12 })
        ));
        assert!(matches!(
            parse(&v2(0x21, V2_TCP6, &block)),
            Err(ProxyHeaderError::V2AddressTooShort { got: 12, need: 36 })
        ));
    }

    #[test]
    fn v2_incomplete() {
        let buf = v2(0x21, V2_TCP4, &v2_tcp4_block());
        for end in 0..buf.len() {
            assert_eq!(
                parse(&buf[..end]).unwrap(),
                Parsed::Incomplete,
                "{end} bytes"
            );
        }
        // The fixed part is checked as soon as it is in.
        let bad = v2(0x31, V2_TCP4, &v2_tcp4_block());
        assert!(parse(&bad[..V2_FIXED_LEN]).is_err());
    }

    #[test]
    fn not_proxy() {
        for buf in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PUT /",
            b"PROPFIND /",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"\x16\x03\x01\x02\x00",
            b"\r\n\r\n\0\r\nQUIX\n",
            b"proxy TCP4",
        ] {
            assert_eq!(parse(buf).unwrap(), Parsed::NotProxy, "{buf:?}");
        }
    }

    // ---- reading from a stream ----

    /// A reader that hands out `chunks` one per read call (less when the
    /// caller asks for less), then end of stream.
    struct Chunked(std::collections::VecDeque<Vec<u8>>);

    impl Chunked {
        fn new(chunks: &[&[u8]]) -> Self {
            Self(chunks.iter().map(|c| c.to_vec()).collect())
        }

        fn remaining(&self) -> Vec<u8> {
            self.0.iter().flatten().copied().collect()
        }
    }

    impl AsyncRead for Chunked {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if let Some(chunk) = self.0.front_mut() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                chunk.drain(..n);
                if chunk.is_empty() {
                    self.0.pop_front();
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn read(chunks: &[&[u8]], mode: ProxyProtocolMode) -> Result<HeaderRead> {
        read_header(&mut Chunked::new(chunks), mode).await
    }

    #[tokio::test]
    async fn reads_v1_byte_by_byte_and_returns_what_follows() {
        let wire = b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 443\r\nGET /";
        let chunks: Vec<&[u8]> = wire.chunks(1).collect();
        // Byte by byte, nothing is read past the header but the CRLF.
        let got = read(&chunks, ProxyProtocolMode::V1).await.unwrap();
        assert_eq!(
            got.header.unwrap().addresses,
            addrs("192.0.2.1:56324", "198.51.100.7:443")
        );
        assert!(got.unread.is_empty());
        // In one piece, the bytes after it come back.
        let got = read(&[wire], ProxyProtocolMode::Required).await.unwrap();
        assert_eq!(got.unread, b"GET /");
    }

    #[tokio::test]
    async fn reads_a_v2_header_exactly() {
        let mut rest = v2_tcp4_block();
        // A NOOP TLV that makes the header longer than the stack buffer.
        rest.extend_from_slice(&[0x04, 0x00, 0xc8]);
        rest.extend_from_slice(&[0u8; 200]);
        for rest in [&v2_tcp4_block()[..], &rest[..]] {
            let mut wire = v2(0x21, V2_TCP4, rest);
            wire.extend_from_slice(b"\x16\x03\x01");
            // Sent in one piece, the header is read and the bytes after it
            // are left on the stream: nothing to put back.
            let mut reader = Chunked::new(&[&wire]);
            let got = read_header(&mut reader, ProxyProtocolMode::V2)
                .await
                .unwrap();
            assert_eq!(
                got.header.unwrap().addresses,
                addrs("192.0.2.1:56324", "198.51.100.7:443")
            );
            assert!(got.unread.is_empty());
            assert_eq!(reader.remaining(), b"\x16\x03\x01");
        }
    }

    #[tokio::test]
    async fn reads_a_v2_header_in_pieces() {
        let wire = v2(0x21, V2_TCP4, &v2_tcp4_block());
        let chunks: Vec<&[u8]> = wire.chunks(3).collect();
        let got = read(&chunks, ProxyProtocolMode::Required).await.unwrap();
        assert_eq!(got.header.unwrap().version, ProxyVersion::V2);
        assert!(got.unread.is_empty());
    }

    #[tokio::test]
    async fn required_modes_refuse_a_connection_without_a_header() {
        for mode in [
            ProxyProtocolMode::V1,
            ProxyProtocolMode::V2,
            ProxyProtocolMode::Required,
        ] {
            assert!(
                matches!(
                    read(&[b"GET / HTTP/1.1\r\n"], mode).await,
                    Err(ProxyHeaderError::Missing)
                ),
                "{mode:?}"
            );
            assert!(
                matches!(
                    read(&[b"\x16\x03\x01\x02\x00"], mode).await,
                    Err(ProxyHeaderError::Missing)
                ),
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_version_the_listener_does_not_take_is_refused() {
        let v2_header = v2(0x21, V2_TCP4, &v2_tcp4_block());
        assert!(matches!(
            read(&[&v2_header], ProxyProtocolMode::V1).await,
            Err(ProxyHeaderError::WrongVersion {
                expected: ProxyVersion::V1,
                got: ProxyVersion::V2
            })
        ));
        assert!(matches!(
            read(&[b"PROXY UNKNOWN\r\n"], ProxyProtocolMode::V2).await,
            Err(ProxyHeaderError::WrongVersion {
                expected: ProxyVersion::V2,
                got: ProxyVersion::V1
            })
        ));
        // `required` and `optional` take either.
        for mode in [ProxyProtocolMode::Required, ProxyProtocolMode::Optional] {
            assert!(read(&[&v2_header], mode).await.unwrap().header.is_some());
            assert!(read(&[b"PROXY UNKNOWN\r\n"], mode)
                .await
                .unwrap()
                .header
                .is_some());
        }
    }

    #[tokio::test]
    async fn optional_mode_passes_other_bytes_through() {
        let got = read(&[b"P", b"UT / HTTP/1.1\r\n"], ProxyProtocolMode::Optional)
            .await
            .unwrap();
        assert!(got.header.is_none());
        assert_eq!(got.unread, b"PUT / HTTP/1.1\r\n");
        let got = read(&[b"\x16\x03\x01\x02\x00"], ProxyProtocolMode::Optional)
            .await
            .unwrap();
        assert!(got.header.is_none());
        assert_eq!(got.unread, b"\x16\x03\x01\x02\x00");
    }

    #[tokio::test]
    async fn optional_mode_still_refuses_a_malformed_header() {
        assert!(matches!(
            read(&[b"PROXY TCP4 nonsense\r\n"], ProxyProtocolMode::Optional).await,
            Err(ProxyHeaderError::V1Malformed(_))
        ));
    }

    #[tokio::test]
    async fn a_connection_that_ends_inside_the_header_is_refused() {
        let v2_header = v2(0x21, V2_TCP4, &v2_tcp4_block());
        for (chunks, mode) in [
            (vec![&b""[..]], ProxyProtocolMode::Optional),
            (vec![&b"PROXY TCP4 192.0.2.1"[..]], ProxyProtocolMode::V1),
            (vec![&v2_header[..10]], ProxyProtocolMode::V2),
            (vec![&v2_header[..20]], ProxyProtocolMode::V2),
        ] {
            assert!(
                matches!(
                    read(&chunks, mode).await,
                    Err(ProxyHeaderError::Truncated(_))
                ),
                "{chunks:?}"
            );
        }
    }

    proptest::proptest! {
        /// Whatever the bytes, parsing returns rather than panics, and a
        /// complete header never claims more bytes than it was given.
        #[test]
        fn parse_never_panics(
            prefix in proptest::sample::select(vec![&b""[..], &V1_PREFIX[..], &V2_SIGNATURE[..]]),
            tail in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300),
        ) {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(&tail);
            if let Ok(Parsed::Complete { len, .. }) = parse(&buf) {
                proptest::prop_assert!(len <= buf.len());
            }
        }
    }

    #[tokio::test]
    async fn off_reads_nothing() {
        let got = read(&[], ProxyProtocolMode::Off).await.unwrap();
        assert!(got.header.is_none() && got.unread.is_empty());
    }
}
