//! Resolution of `host:port` upstream targets on the request path.
//!
//! A target that is a socket address (`10.0.0.1:8080`, `[::1]:80`) never comes
//! here: the pool parses it and connects to it as before. A hostname target
//! used to be resolved with the blocking `ToSocketAddrs` on every request,
//! inside the async request path, which stalled a worker thread for the
//! duration of each DNS lookup; and only the first address it resolved to was
//! ever dialled, so `localhost` (`::1` first) failed every request to a
//! backend that only listens on IPv4.
//!
//! [`TargetResolver`] fixes both:
//!
//! - **Resolution** goes through `tokio::net::lookup_host` (the system
//!   resolver on the blocking pool, never a worker thread) and is cached per
//!   target. An answer younger than `REFRESH_AFTER` is used as is; an older
//!   one is still used while a background task refreshes it, so a request
//!   only ever waits for DNS when a name has no usable answer at all (first
//!   use, or no successful lookup for `EXPIRE_AFTER`).
//! - **Address choice**: an address that refused or timed out a connection is
//!   held back for `CONNECT_FAILURE_HOLD`, and the next address of the name
//!   is used instead. [`TargetResolver::connect_failed`] tells the caller
//!   whether such an address exists, which `fail_to_connect` uses to retry
//!   the request on it, so the request that found the dead address does not
//!   fail either.
//!
//! With `system { resolvers }` set, the lookups go to those nameservers
//! instead of the system resolver (see [`use_nameservers`]); the caching and
//! address choice above are the same either way.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;
use tracing::{debug, info, warn};

/// How old an answer may get before it is refreshed in the background.
pub(crate) const REFRESH_AFTER: Duration = Duration::from_secs(5);

/// How long an answer is still used while refreshes keep failing. After this
/// a request waits for a fresh lookup and fails if that fails.
pub(crate) const EXPIRE_AFTER: Duration = Duration::from_secs(60);

/// How long an address that failed to connect is passed over in favour of
/// the other addresses of its name.
pub(crate) const CONNECT_FAILURE_HOLD: Duration = Duration::from_secs(30);

/// Upper bound on one lookup.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one query to a configured nameserver may take before it is
/// retried. Well under [`LOOKUP_TIMEOUT`], so a lost UDP packet is retried
/// within one lookup.
const NAMESERVER_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// The resolver for the nameservers of `system { resolvers }`, set once at
/// startup by [`use_nameservers`]. Unset, targets go to the system resolver.
static CONFIGURED_NAMESERVERS: OnceLock<Arc<TokioResolver>> = OnceLock::new();

/// Resolve `host:port` targets through `nameservers` (queried over UDP on
/// port 53) from now on, instead of the system resolver.
///
/// Called once at startup with `system { resolvers }`, before the pools are
/// built: a pool takes the resolver when it is created. An empty list leaves
/// the system resolver in place. `system` is not applied by a reload, so a
/// second call keeps the first resolver and warns.
pub fn use_nameservers(nameservers: &[IpAddr]) -> io::Result<()> {
    if nameservers.is_empty() {
        return Ok(());
    }
    let servers: Vec<SocketAddr> = nameservers
        .iter()
        .map(|ip| SocketAddr::new(*ip, 53))
        .collect();
    let resolver = Arc::new(nameserver_resolver(&servers)?);
    match CONFIGURED_NAMESERVERS.set(resolver) {
        Ok(()) => info!(
            nameservers = ?nameservers,
            "Resolving upstream targets through the configured nameservers"
        ),
        Err(_) => warn!(
            nameservers = ?nameservers,
            "Upstream resolvers were already set up; keeping the first ones"
        ),
    }
    Ok(())
}

/// A resolver that asks `nameservers`, over UDP, and nothing else.
///
/// It keeps no cache of its own: [`TargetResolver`] keeps the answers and
/// decides when to ask again, as it does with the system resolver. The hosts
/// file is still read first, as the system resolver does.
fn nameserver_resolver(nameservers: &[SocketAddr]) -> io::Result<TokioResolver> {
    let servers = nameservers
        .iter()
        .map(|server| {
            let mut udp = ConnectionConfig::udp();
            udp.port = server.port();
            NameServerConfig::new(server.ip(), true, vec![udp])
        })
        .collect();
    let mut opts = ResolverOpts::default();
    opts.timeout = NAMESERVER_QUERY_TIMEOUT;
    opts.attempts = 2;
    opts.cache_size = 0;
    TokioResolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], servers),
        TokioRuntimeProvider::default(),
    )
    .with_options(opts)
    .build()
    .map_err(|e| io::Error::other(format!("building the upstream resolver failed: {e}")))
}

/// Resolve `host:port` through a resolver `nameserver_resolver` built.
async fn lookup_with(dns: &TokioResolver, address: &str) -> io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let (host, port) = address
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket address"))?;
    let answer = dns.lookup_ip(host).await.map_err(io::Error::other)?;
    Ok(answer.iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

/// Resolve `host:port` without blocking the calling thread: through the
/// nameservers of `system { resolvers }` when they are set, else through the
/// system resolver. Duplicate addresses are dropped, order is kept, and an
/// empty answer is an error.
pub(crate) async fn lookup(address: &str, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    lookup_via(
        CONFIGURED_NAMESERVERS.get().map(Arc::as_ref),
        address,
        timeout,
    )
    .await
}

/// [`lookup`] through `dns`, or through the system resolver when `None`.
async fn lookup_via(
    dns: Option<&TokioResolver>,
    address: &str,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let answer = match dns {
        Some(dns) => tokio::time::timeout(timeout, lookup_with(dns, address)).await,
        None => {
            tokio::time::timeout(timeout, async {
                tokio::net::lookup_host(address)
                    .await
                    .map(|addrs| addrs.collect::<Vec<_>>())
            })
            .await
        }
    };
    match answer {
        Ok(Ok(addrs)) => {
            let mut unique: Vec<SocketAddr> = Vec::new();
            for addr in addrs {
                if !unique.contains(&addr) {
                    unique.push(addr);
                }
            }
            if unique.is_empty() {
                Err(io::Error::other("no addresses"))
            } else {
                Ok(unique)
            }
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "resolution timed out",
        )),
    }
}

struct Entry {
    addrs: Arc<[SocketAddr]>,
    resolved_at: Instant,
    refreshing: bool,
}

/// Per-pool cache of hostname resolutions and of addresses that recently
/// failed to connect. Shared by the pools a discovery refresh replaces.
pub struct TargetResolver {
    hosts: Mutex<HashMap<String, Entry>>,
    /// Address -> until when it is passed over.
    failed: Mutex<HashMap<SocketAddr, Instant>>,
    /// The nameservers of `system { resolvers }`; `None` for the system
    /// resolver.
    dns: Option<Arc<TokioResolver>>,
}

impl Default for TargetResolver {
    /// Resolves through the nameservers [`use_nameservers`] set, if it was
    /// called, else through the system resolver.
    fn default() -> Self {
        Self {
            hosts: Mutex::default(),
            failed: Mutex::default(),
            dns: CONFIGURED_NAMESERVERS.get().cloned(),
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl TargetResolver {
    /// The addresses `target` (`host:port`) resolves to, in resolver order.
    pub async fn resolve(self: &Arc<Self>, target: &str) -> io::Result<Arc<[SocketAddr]>> {
        {
            let mut hosts = locked(&self.hosts);
            if let Some(entry) = hosts.get_mut(target) {
                let age = entry.resolved_at.elapsed();
                if age < REFRESH_AFTER {
                    return Ok(entry.addrs.clone());
                }
                if age < EXPIRE_AFTER {
                    if !entry.refreshing {
                        entry.refreshing = true;
                        let resolver = Arc::clone(self);
                        let target = target.to_string();
                        tokio::spawn(async move { resolver.refresh(&target).await });
                    }
                    return Ok(entry.addrs.clone());
                }
            }
        }

        // Nothing usable: this request has to wait for the answer.
        let addrs: Arc<[SocketAddr]> = self.lookup(target).await?.into();
        self.store(target, addrs.clone());
        Ok(addrs)
    }

    async fn lookup(&self, target: &str) -> io::Result<Vec<SocketAddr>> {
        lookup_via(self.dns.as_deref(), target, LOOKUP_TIMEOUT).await
    }

    async fn refresh(&self, target: &str) {
        match self.lookup(target).await {
            Ok(addrs) => self.store(target, addrs.into()),
            Err(e) => {
                warn!(
                    target = %target,
                    error = %e,
                    "Re-resolving upstream target failed; using the previous answer"
                );
                if let Some(entry) = locked(&self.hosts).get_mut(target) {
                    entry.refreshing = false;
                }
            }
        }
    }

    pub(crate) fn store(&self, target: &str, addrs: Arc<[SocketAddr]>) {
        locked(&self.hosts).insert(
            target.to_string(),
            Entry {
                addrs,
                resolved_at: Instant::now(),
                refreshing: false,
            },
        );
    }

    /// Which of `addrs` to connect to.
    ///
    /// The first address that is neither held unhealthy by the active health
    /// check (`unhealthy`) nor recently failed to connect; failing that, the
    /// first one the health check does not hold unhealthy; failing that, the
    /// first. `None` only for an empty slice.
    pub fn choose(
        &self,
        addrs: &[SocketAddr],
        unhealthy: impl Fn(&SocketAddr) -> bool,
    ) -> Option<SocketAddr> {
        let now = Instant::now();
        let failed = locked(&self.failed);
        let held = |addr: &SocketAddr| failed.get(addr).is_some_and(|until| *until > now);
        addrs
            .iter()
            .find(|addr| !unhealthy(addr) && !held(addr))
            .or_else(|| addrs.iter().find(|addr| !unhealthy(addr)))
            .or_else(|| addrs.first())
            .copied()
    }

    /// Record that connecting to `addr` failed.
    ///
    /// Only addresses a hostname target resolved to are tracked: an IP
    /// literal target has no other address to fall back to. Returns whether
    /// a name `addr` belongs to has another address that is not held back,
    /// i.e. whether retrying the request would try somewhere new.
    pub fn connect_failed(&self, addr: SocketAddr) -> bool {
        let hosts = locked(&self.hosts);
        let mut names = hosts
            .values()
            .filter(|entry| entry.addrs.contains(&addr))
            .peekable();
        if names.peek().is_none() {
            return false;
        }

        let now = Instant::now();
        let mut failed = locked(&self.failed);
        failed.retain(|_, until| *until > now);
        failed.insert(addr, now + CONNECT_FAILURE_HOLD);
        let alternative =
            names.any(|entry| entry.addrs.iter().any(|other| !failed.contains_key(other)));
        debug!(
            address = %addr,
            hold_secs = CONNECT_FAILURE_HOLD.as_secs(),
            alternative,
            "Upstream address failed to connect; passing it over"
        );
        alternative
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn resolves_without_blocking_and_caches() {
        let resolver = Arc::new(TargetResolver::default());
        let first = resolver.resolve("localhost:19530").await.expect("resolves");
        assert!(first
            .iter()
            .all(|a| a.port() == 19530 && a.ip().is_loopback()));
        let second = resolver.resolve("localhost:19530").await.expect("cached");
        assert!(
            Arc::ptr_eq(&first, &second),
            "second call did not hit the cache"
        );
    }

    #[tokio::test]
    async fn an_unresolvable_name_is_an_error() {
        let resolver = Arc::new(TargetResolver::default());
        assert!(resolver.resolve("does-not-exist.invalid:80").await.is_err());
    }

    /// The current-thread runtime is the one `block_in_place` panics on; the
    /// resolver, including its background refresh, must work there.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_answer_is_used_while_refreshing() {
        let resolver = Arc::new(TargetResolver::default());
        let stale: Arc<[SocketAddr]> = vec![addr("192.0.2.1:19531")].into();
        resolver.hosts.lock().unwrap().insert(
            "localhost:19531".to_string(),
            Entry {
                addrs: stale.clone(),
                resolved_at: Instant::now() - REFRESH_AFTER - Duration::from_millis(1),
                refreshing: false,
            },
        );
        let got = resolver
            .resolve("localhost:19531")
            .await
            .expect("stale answer");
        assert!(
            Arc::ptr_eq(&got, &stale),
            "a stale answer must not wait for DNS"
        );

        // The refresh runs in the background and replaces it.
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let fresh = resolver.resolve("localhost:19531").await.unwrap();
            if fresh.iter().all(|a| a.ip().is_loopback()) {
                return;
            }
        }
        panic!("the background refresh never replaced the stale answer");
    }

    #[tokio::test]
    async fn an_expired_answer_is_resolved_again() {
        let resolver = Arc::new(TargetResolver::default());
        resolver.hosts.lock().unwrap().insert(
            "localhost:19532".to_string(),
            Entry {
                addrs: vec![addr("192.0.2.1:19532")].into(),
                resolved_at: Instant::now() - EXPIRE_AFTER,
                refreshing: false,
            },
        );
        let got = resolver.resolve("localhost:19532").await.unwrap();
        assert!(got.iter().all(|a| a.ip().is_loopback()));
    }

    #[test]
    fn choose_skips_failed_then_unhealthy_addresses() {
        let resolver = TargetResolver::default();
        let v6 = addr("[::1]:19533");
        let v4 = addr("127.0.0.1:19533");
        resolver.store("localhost:19533", vec![v6, v4].into());

        assert_eq!(resolver.choose(&[v6, v4], |_| false), Some(v6));

        // ::1 refuses: retrying makes sense, and it is passed over.
        assert!(resolver.connect_failed(v6));
        assert_eq!(resolver.choose(&[v6, v4], |_| false), Some(v4));

        // Both failed: nothing new to retry on, fall back to the first.
        assert!(!resolver.connect_failed(v4));
        assert_eq!(resolver.choose(&[v6, v4], |_| false), Some(v6));

        // The health check still has the last word over passive marks.
        assert_eq!(resolver.choose(&[v6, v4], |a| *a == v6), Some(v4));
        assert_eq!(resolver.choose(&[], |_| false), None);
    }

    #[test]
    fn a_failure_hold_expires() {
        let resolver = TargetResolver::default();
        let v6 = addr("[::1]:19534");
        let v4 = addr("127.0.0.1:19534");
        resolver.store("localhost:19534", vec![v6, v4].into());
        resolver
            .failed
            .lock()
            .unwrap()
            .insert(v6, Instant::now() - Duration::from_millis(1));
        assert_eq!(resolver.choose(&[v6, v4], |_| false), Some(v6));
    }

    #[test]
    fn ip_literal_targets_are_not_tracked() {
        let resolver = TargetResolver::default();
        assert!(!resolver.connect_failed(addr("127.0.0.1:19535")));
        assert!(resolver.failed.lock().unwrap().is_empty());
    }

    /// A nameserver on the loopback interface that answers every A query
    /// with `answer` (and every other query with no records), and records
    /// the names it is asked for.
    struct StubNameserver {
        addr: SocketAddr,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl StubNameserver {
        async fn start(answer: std::net::Ipv4Addr) -> Self {
            use hickory_resolver::proto::op::Message;
            use hickory_resolver::proto::rr::rdata::A;
            use hickory_resolver::proto::rr::{RData, Record, RecordType};

            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                    let Ok(query) = Message::from_vec(&buf[..len]) else {
                        continue;
                    };
                    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                    response.metadata.recursion_desired = query.metadata.recursion_desired;
                    response.metadata.recursion_available = true;
                    for question in &query.queries {
                        log.lock().unwrap().push(question.name().to_ascii());
                        response.add_query(question.clone());
                        if question.query_type() == RecordType::A {
                            response.add_answer(Record::from_rdata(
                                question.name().clone(),
                                60,
                                RData::A(A(answer)),
                            ));
                        }
                    }
                    let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
                }
            });
            Self { addr, asked }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }

        fn target_resolver(&self) -> Arc<TargetResolver> {
            Arc::new(TargetResolver {
                dns: Some(Arc::new(nameserver_resolver(&[self.addr]).unwrap())),
                ..TargetResolver::default()
            })
        }
    }

    /// With `system { resolvers }`, a target's name is asked of those
    /// nameservers: the answer is the stub's, for a name (under the reserved
    /// `.test`) that the system resolver cannot resolve. The answer is
    /// cached like the system resolver's.
    #[tokio::test]
    async fn configured_nameservers_resolve_targets_and_answers_are_cached() {
        let stub = StubNameserver::start("192.0.2.7".parse().unwrap()).await;
        let resolver = stub.target_resolver();

        let first = resolver
            .resolve("backend.zentinel.test:8080")
            .await
            .expect("resolved by the configured nameserver");
        assert_eq!(&first[..], [addr("192.0.2.7:8080")]);
        assert!(
            stub.asked().iter().any(|n| n == "backend.zentinel.test."),
            "the configured nameserver was not asked: {:?}",
            stub.asked()
        );

        let asked_before = stub.asked().len();
        let second = resolver
            .resolve("backend.zentinel.test:8080")
            .await
            .expect("cached");
        assert!(
            Arc::ptr_eq(&first, &second),
            "second call did not hit the cache"
        );
        assert_eq!(stub.asked().len(), asked_before, "the cache was bypassed");
    }

    /// The background refresh of a stale answer asks the configured
    /// nameservers too.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_answer_is_refreshed_through_the_configured_nameservers() {
        let stub = StubNameserver::start("192.0.2.8".parse().unwrap()).await;
        let resolver = stub.target_resolver();
        let stale: Arc<[SocketAddr]> = vec![addr("192.0.2.1:8081")].into();
        resolver.hosts.lock().unwrap().insert(
            "stale.zentinel.test:8081".to_string(),
            Entry {
                addrs: stale.clone(),
                resolved_at: Instant::now() - REFRESH_AFTER - Duration::from_millis(1),
                refreshing: false,
            },
        );
        let got = resolver
            .resolve("stale.zentinel.test:8081")
            .await
            .expect("stale answer");
        assert!(Arc::ptr_eq(&got, &stale), "a stale answer must not wait");

        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let fresh = resolver.resolve("stale.zentinel.test:8081").await.unwrap();
            if fresh[..] == [addr("192.0.2.8:8081")] {
                return;
            }
        }
        panic!("the background refresh never asked the configured nameserver");
    }

    /// A nameserver that does not answer is a failed lookup, bounded by the
    /// lookup timeout. There is no fallback to the system resolver.
    #[tokio::test]
    async fn an_unreachable_configured_nameserver_is_a_lookup_error() {
        let closed = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap()
        };
        let dns = nameserver_resolver(&[closed]).unwrap();
        let started = Instant::now();
        let result = lookup_via(Some(&dns), "backend.zentinel.test:80", LOOKUP_TIMEOUT).await;
        assert!(result.is_err(), "{result:?}");
        assert!(started.elapsed() <= LOOKUP_TIMEOUT + Duration::from_secs(1));
    }

    /// An IP literal is used as it is, without asking the nameservers.
    #[tokio::test]
    async fn a_socket_address_is_not_asked_of_the_configured_nameservers() {
        let stub = StubNameserver::start("192.0.2.9".parse().unwrap()).await;
        let dns = nameserver_resolver(&[stub.addr]).unwrap();
        for literal in ["10.0.0.1:8080", "[2001:db8::1]:443"] {
            let got = lookup_via(Some(&dns), literal, LOOKUP_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(got, [addr(literal)]);
        }
        assert!(stub.asked().is_empty(), "{:?}", stub.asked());
    }

    /// Without `system { resolvers }` nothing is configured, and targets go
    /// to the system resolver as before: `localhost` resolves to loopback.
    /// (No test in this crate sets nameservers process-wide.)
    #[tokio::test]
    async fn without_resolvers_targets_use_the_system_resolver() {
        use_nameservers(&[]).unwrap();
        assert!(CONFIGURED_NAMESERVERS.get().is_none());
        let resolver = Arc::new(TargetResolver::default());
        assert!(resolver.dns.is_none());
        let got = resolver.resolve("localhost:19549").await.expect("resolves");
        assert!(got
            .iter()
            .all(|a| a.port() == 19549 && a.ip().is_loopback()));
        let looked_up = lookup("localhost:19549", LOOKUP_TIMEOUT).await.unwrap();
        assert!(looked_up.iter().all(|a| a.ip().is_loopback()));
    }
}
