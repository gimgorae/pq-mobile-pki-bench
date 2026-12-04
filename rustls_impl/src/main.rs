// Second TLS implementation for the PKI migration bench: rustls + aws-lc-rs.
// Reads the PEM files that pqpki_bench.py writes and performs the same mutual TLS 1.3
// exchange (handshake, one-byte request, one-byte response).
//   mtls2 serve   <dir> <with|without> <port>
//   mtls2 connect <dir> <with|without> <port> <repeat> <rtt_ms> <profile>
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

const HOST_NAME: &str = "gateway.service.example.go.kr";

fn certs(path: &str) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut BufReader::new(File::open(path).expect(path)))
        .collect::<Result<Vec<_>, _>>()
        .expect("certificate file")
}
fn key(path: &str) -> PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut BufReader::new(File::open(path).expect(path)))
        .expect("key file")
        .expect("no key")
}
// rustls (webpki) builds paths only from trust anchors and the certificates the peer sends.
// A pre-distributed intermediate therefore has to be loaded as a trust anchor.
fn roots(path: &str) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for c in certs(path) {
        store.add(c).expect("trust anchor");
    }
    Arc::new(store)
}

struct Counted {
    s: TcpStream,
    rd: usize,
    wr: usize,
}
impl Read for Counted {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.s.read(b)?;
        self.rd += n;
        Ok(n)
    }
}
impl Write for Counted {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.s.write(b)?;
        self.wr += n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (dir, with, port) = (&a[2], a[3] == "with", &a[4]);
    let p = |n: &str| format!("{dir}/{n}");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let nagle = std::env::var("PQ_NAGLE").map(|v| v == "1").unwrap_or(false);
    if a[1] == "serve" {
        let trust = roots(&p(if with { "ctrust_root.pem" } else { "ctrust_root_ca.pem" }));
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(trust, provider.clone())
            .build()
            .expect("verifier");
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs(&p(if with { "server_with.pem" } else { "server_without.pem" })), key(&p("key.pem")))
            .expect("server certificate");
        cfg.send_tls13_tickets = 0;
        let cfg = Arc::new(cfg);
        let l = TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind");
        println!("serving");
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            s.set_nodelay(!nagle).ok();
            s.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let mut c = ServerConnection::new(cfg.clone()).expect("connection");
            let mut t = rustls::Stream::new(&mut c, &mut s);
            let mut b = [0u8; 1];
            if t.read_exact(&mut b).is_ok() {
                let _ = t.write_all(b"!");
                let _ = t.flush();
                let _ = t.read(&mut b);
            }
        }
    } else {
        let (repeat, rtt, profile): (usize, f64, &str) = (a[5].parse().unwrap(), a[6].parse().unwrap(), &a[7]);
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots(&p(if with { "trust_root.pem" } else { "trust_root_ca.pem" })))
            .with_client_auth_cert(certs(&p(if with { "client_with.pem" } else { "client_without.pem" })), key(&p("ckey.pem")))
            .expect("client certificate");
        let cfg = Arc::new(cfg);
        let (mut resp, mut rd, mut wr) = (Vec::new(), 0, 0);
        for _ in 0..repeat {
            let t0 = Instant::now();
            let s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
            s.set_nodelay(!nagle).ok();
            let mut s = Counted { s, rd: 0, wr: 0 };
            let mut c = ClientConnection::new(cfg.clone(), ServerName::try_from(HOST_NAME).unwrap()).expect("connection");
            let mut t = rustls::Stream::new(&mut c, &mut s);
            t.write_all(b"?").expect("handshake and request");
            t.flush().expect("flush");
            let mut b = [0u8; 1];
            t.read_exact(&mut b).expect("response");
            resp.push(t0.elapsed().as_secs_f64() * 1000.0);
            (rd, wr) = (s.rd, s.wr);
            drop(s);
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut v = resp.clone();
        v.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let q = |f: f64| v[((v.len() - 1) as f64 * f).round() as usize];
        let samples: Vec<String> = resp.iter().map(|x| format!("{x:.2}")).collect();
        println!(
            "{{\"impl\": \"rustls 0.23.48 + aws-lc-rs\", \"profile\": \"{profile}\", \"chain\": \"{}\", \"rtt_ms\": {rtt}, \"n\": {}, \"mutual\": true, \"nagle\": {nagle}, \"response_median_ms\": {:.2}, \"response_q1_ms\": {:.2}, \"response_q3_ms\": {:.2}, \"client_read_bytes\": {rd}, \"client_written_bytes\": {wr}, \"response_samples_ms\": [{}]}}",
            if with { "with" } else { "without" }, v.len(), q(0.5), q(0.25), q(0.75), samples.join(", ")
        );
    }
}
