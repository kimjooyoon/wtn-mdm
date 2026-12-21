use super::*;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

pub fn push(root: &Path, d: &Device) -> Result<()> {
    let cert = root.join("apns.pem");
    let key = root.join("apns.key");
    ensure!(
        fs::symlink_metadata(&key)?.permissions().mode() & 0o077 == 0,
        "unsafe APNs key"
    );
    let mut cmd = Command::new("/usr/bin/curl")
        .env_clear()
        .args(["-q", "--silent", "--http2", "--max-time", "10", "--cert"])
        .arg(cert)
        .arg("--key")
        .arg(key)
        .args([
            "-H",
            "apns-push-type: mdm",
            "-H",
            &format!("apns-topic: {}", d.topic),
            "--config",
            "-",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = cmd.stdin.take().unwrap();
    writeln!(
        input,
        "url = \"https://api.push.apple.com/3/device/{}\"",
        d.token
    )?;
    writeln!(
        input,
        "data-binary = {}",
        json!(json!({"mdm":d.magic}).to_string())
    )?;
    drop(input);
    let response = cmd.wait_with_output()?;
    ensure!(
        response.status.success() && response.stdout == b"200",
        "APNs refused notification"
    );
    Ok(())
}

fn request(root: &Path, stream: &mut StreamOwned<ServerConnection, TcpStream>) -> Result<String> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    let (start, len, check) = loop {
        let n = stream.read(&mut buf)?;
        ensure!(n > 0, "empty request");
        data.extend_from_slice(&buf[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut headers);
        if let httparse::Status::Complete(start) = req.parse(&data)? {
            ensure!(
                start <= 16384 && req.method == Some("PUT"),
                "invalid request"
            );
            let check = match req.path {
                Some("/checkin") => true,
                Some("/mdm") => false,
                _ => bail!("endpoint"),
            };
            let mut size = None;
            for h in req.headers {
                ensure!(
                    !h.name.eq_ignore_ascii_case("transfer-encoding"),
                    "transfer encoding"
                );
                if h.name.eq_ignore_ascii_case("content-length") {
                    ensure!(size.is_none(), "duplicate length");
                    size = Some(std::str::from_utf8(h.value)?.parse::<usize>()?);
                }
            }
            break (start, size.context("length required")?, check);
        }
        ensure!(data.len() <= 16384, "headers");
    };
    ensure!(len <= MAX && data.len() <= start + len, "body length");
    let have = data.len();
    data.resize(start + len, 0);
    stream.read_exact(&mut data[have..])?;
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|v| v.first())
        .context("client certificate required")?;
    device(root, &hash(cert.as_ref()), check, &data[start..])
}
pub fn serve(root: &Path, addr: &str) -> Result<Value> {
    ensure!(
        fs::symlink_metadata(root)?.permissions().mode() & 0o077 == 0,
        "private root required"
    );
    let mut trust = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(root.join("ca.pem"))? {
        trust.add(cert?)?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(trust),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()?;
    let certs =
        CertificateDer::pem_file_iter(root.join("server.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(root.join("server.key"))?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
    tls.send_tls13_tickets = 0;
    let config = Arc::new(tls);
    let listener = TcpListener::bind(addr)?;
    println!(
        "{}",
        json!({"state":"listening","address":listener.local_addr()?})
    );
    std::io::stdout().flush()?;
    let root = Arc::new(root.to_owned());
    for tcp in listener.incoming().flatten() {
        if Arc::strong_count(&root) > 32 {
            continue;
        }
        let root = root.clone();
        tcp.set_read_timeout(Some(Duration::from_secs(8)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(8)))?;
        let mut stream = StreamOwned::new(ServerConnection::new(config.clone())?, tcp);
        std::thread::spawn(move || {
            let (code, body) = match request(&root, &mut stream) {
                Ok(s) => ("200 OK", s),
                Err(_) => ("403 Forbidden", String::new()),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {code}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.flush();
        });
    }
    bail!("listener stopped")
}
