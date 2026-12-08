//! A reload that changes only a bound TLS listener's certificates hands them
//! to the listener, which serves them from the next handshake on.
//!
//! The Gateway API controller starts the proxy with a self-signed bootstrap
//! certificate and writes the Gateways' certificates in later reloads; before
//! this, the listener kept serving the bootstrap certificate (#968).

use std::fs::File;
use std::io::BufReader;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use zentinel_config::{SniCertificate, TlsConfig};
use zentinel_proxy::tls::{
    build_server_config_with_resolver, CertificateReloader, HotReloadableSniResolver,
};

fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .expect("installing the aws-lc-rs crypto provider");
    });
}

fn fixtures_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/fixtures/tls")
}

fn load_certs(name: &str) -> Vec<CertificateDer<'static>> {
    let path = fixtures_path().join(name);
    let file = File::open(&path).unwrap_or_else(|e| panic!("opening {}: {e}", path.display()));
    rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|e| panic!("parsing {}: {e}", path.display()))
}

fn verifying_client() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for cert in load_certs("ca.crt") {
        roots.add(cert).expect("adding test CA to root store");
    }
    ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// The fixture a handshake for `sni` against `server_config` is served.
fn served(server_config: &Arc<ServerConfig>, sni: &str) -> &'static str {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binding loopback listener");
    let addr = listener.local_addr().expect("reading listener address");
    let server_config = Arc::clone(server_config);
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accepting connection");
        let mut conn = ServerConnection::new(server_config).expect("creating server connection");
        while conn.is_handshaking() {
            conn.complete_io(&mut socket)
                .expect("server side of the handshake");
        }
    });

    let server_name = ServerName::try_from(sni.to_string()).expect("parsing server name");
    let mut conn = ClientConnection::new(Arc::new(verifying_client()), server_name)
        .expect("creating client connection");
    let mut socket = TcpStream::connect(addr).expect("connecting to the test listener");
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)
            .expect("client side of the handshake");
    }
    let der = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .expect("the server presented a certificate")
        .clone()
        .into_owned();
    server.join().expect("server thread");

    ["server-default", "server-api", "server-wildcard"]
        .into_iter()
        .find(|stem| load_certs(&format!("{stem}.crt"))[0] == der)
        .unwrap_or("an unrecognised certificate")
}

fn tls(default: &str, sni: &[(&str, &[&str])]) -> TlsConfig {
    let fixture = |stem: &str, ext: &str| Some(fixtures_path().join(format!("{stem}.{ext}")));
    TlsConfig {
        cert_folders: Vec::new(),
        allow_sni_overlaps: true,
        cert_file: fixture(default, "crt"),
        key_file: fixture(default, "key"),
        additional_certs: sni
            .iter()
            .map(|(stem, hostnames)| SniCertificate {
                hostnames: hostnames.iter().map(|h| h.to_string()).collect(),
                priority_hostnames: vec![],
                cert_file: fixture(stem, "crt"),
                key_file: fixture(stem, "key"),
                acme: None,
            })
            .collect(),
        ca_file: None,
        min_version: zentinel_common::types::TlsVersion::Tls12,
        max_version: None,
        cipher_suites: vec![],
        client_auth: false,
        ocsp_stapling: false,
        session_resumption: true,
        acme: None,
    }
}

#[test]
fn a_bound_listener_serves_the_certificates_a_reload_gives_it() {
    install_crypto_provider();
    let reloader = CertificateReloader::new();
    let bootstrap = tls("server-default", &[]);
    let resolver = Arc::new(
        HotReloadableSniResolver::from_config(bootstrap.clone(), "https")
            .expect("building the listener's resolver"),
    );
    reloader.register("https", Arc::clone(&resolver));
    let server_config = Arc::new(
        build_server_config_with_resolver(&bootstrap, resolver)
            .expect("building the server config"),
    );
    // Before: the default certificate, which is not valid for api.example.com.
    assert_eq!(served(&server_config, "example.com"), "server-default");

    let update = tls("server-default", &[("server-api", &["api.example.com"])]);
    reloader
        .update_listener("https", update)
        .expect("the listener is registered")
        .expect("the new certificates load");

    assert_eq!(served(&server_config, "api.example.com"), "server-api");
    assert_eq!(served(&server_config, "example.com"), "server-default");
}

#[test]
fn an_update_for_an_unknown_listener_or_with_unreadable_files_changes_nothing() {
    install_crypto_provider();
    let reloader = CertificateReloader::new();
    let bootstrap = tls("server-default", &[]);
    let resolver = Arc::new(
        HotReloadableSniResolver::from_config(bootstrap.clone(), "https")
            .expect("building the listener's resolver"),
    );
    reloader.register("https", Arc::clone(&resolver));
    let server_config = Arc::new(
        build_server_config_with_resolver(&bootstrap, resolver)
            .expect("building the server config"),
    );

    assert!(reloader
        .update_listener("other", tls("server-api", &[]))
        .is_none());

    let mut missing = tls("server-api", &[]);
    missing.cert_file = Some(fixtures_path().join("does-not-exist.crt"));
    assert!(reloader
        .update_listener("https", missing)
        .expect("the listener is registered")
        .is_err());

    assert_eq!(served(&server_config, "example.com"), "server-default");
}
