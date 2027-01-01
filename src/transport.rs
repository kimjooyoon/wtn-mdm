use super::*;
mod tls;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};
pub use tls::{KX, SUITE};

fn client(root: &Path, mode: auth::Mode) -> Result<Option<reqwest::blocking::Client>> {
    if ["apns-ca.pem", "apns.pem", "apns.key"].iter().all(|name| {
        fs::symlink_metadata(root.join(name))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }) {
        return Ok(None);
    }
    let builder = reqwest::blocking::Client::builder();
    let builder = match mode {
        auth::Mode::Existing => builder.identity(tls::existing_push(root)?),
        auth::Mode::Native => builder.tls_backend_preconfigured(tls::push(root)?),
    };
    Ok(Some(
        builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .http2_prior_knowledge()
            .timeout(Duration::from_secs(10))
            .build()?,
    ))
}
fn dispatch(store: &Store, mut send: impl FnMut(&Device) -> bool) -> Result<bool> {
    use rusqlite::{OptionalExtension, params};
    let t = now()?;
    let row=store.db.query_row("UPDATE pushes SET ready=?1+30,tries=tries+1 WHERE pin=(SELECT pin FROM pushes WHERE ready<=?1 ORDER BY ready LIMIT 1) RETURNING pin,tries,ready",[t as i64],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()?;
    let Some((pin, tries, lease)) = row else {
        return Ok(false);
    };
    let d = store.load(&pin)?.context("missing device")?;
    let live = d.phase == "active" && d.expires > t && !d.queue.is_empty() && tries <= 5;
    let sent = live && send(&d);
    let tx = store.db.unchecked_transaction()?;
    if sent || !live || tries >= 5 {
        tx.execute(
            "DELETE FROM pushes WHERE pin=? AND tries=? AND ready=?",
            params![pin, tries, lease],
        )?;
    }
    store.audit(
        &tx,
        &pin,
        d.revision,
        if sent {
            "accepted"
        } else if !live {
            "cancelled"
        } else {
            "failed"
        },
    )?;
    tx.commit()?;
    Ok(true)
}
fn notify(http: &reqwest::blocking::Client, endpoint: &str, d: &Device) -> bool {
    http.post(format!("{endpoint}/3/device/{}", d.token))
        .header("apns-push-type", "mdm")
        .header("apns-topic", &d.topic)
        .header("content-type", "application/json")
        .body(json!({"mdm":d.magic}).to_string())
        .send()
        .is_ok_and(|r| r.status() == 200 && r.version() == reqwest::Version::HTTP_2)
}
fn worker(root: &Path, mode: auth::Mode, http: &reqwest::blocking::Client) -> Result<()> {
    let mut store = auth::ready_store(root, mode)?;
    store.actor = "apns".into();
    store.operation = "push".into();
    loop {
        let work = dispatch(&store, |d| {
            auth::ready_store(root, mode).is_ok() && notify(http, "https://api.push.apple.com", d)
        })?;
        if !work {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn request(
    root: &Path,
    mode: auth::Mode,
    stream: &mut StreamOwned<ServerConnection, &io_budget::Budget<Arc<TcpStream>>>,
) -> Result<String> {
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
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    let mut names = parsed.subject().iter_common_name();
    let cn = names
        .next()
        .and_then(|n| n.as_str().ok())
        .filter(|_| names.next().is_none());
    device(
        root,
        mode,
        &hash(cert.as_ref()),
        cn,
        parsed.validity().not_after.timestamp().try_into()?,
        check,
        &data[start..],
    )
}
pub fn serve(root: &Path, addr: &str, socket: Option<&Path>) -> Result<Value> {
    ensure!(
        fs::symlink_metadata(root)?.permissions().mode() & 0o077 == 0,
        "{}: mode&077=0 required",
        root.display()
    );
    let mode = auth::ready_mode(root)?;
    let (config, until) = tls::server(root, mode)?;
    let http = client(root, mode)?;
    let push_configured = http.is_some();
    auth::ready_store(root, mode)?;
    let listener = TcpListener::bind(addr).map_err(|e| anyhow::anyhow!("BIND {addr}: {e}"))?;
    if let Some(path) = socket {
        auth::listen(root, path)?;
    }
    if let Some(http) = http {
        let base = root.to_path_buf();
        std::thread::spawn(move || {
            loop {
                if worker(&base, mode, &http).is_err() {
                    eprintln!(r#"{{"error":"push_worker_unavailable"}}"#);
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
    println!(
        "{}",
        json!({"state":"listening","address":listener.local_addr()?,
            "transport":mode.transport(),"agent_policy":"validated","expires":until,
            "apns_configured":push_configured})
    );
    std::io::stdout().flush()?;
    let root = Arc::new(root.to_owned());
    let door = door::Door::default();
    for tcp in listener.incoming().flatten() {
        let Ok(peer) = tcp.peer_addr() else { continue };
        let root = root.clone();
        let mut connection = ServerConnection::new(config.clone())?;
        let tcp = Arc::new(tcp);
        let mut guest = door.enter(&tcp, peer.ip());
        std::thread::spawn(move || {
            let tcp = io_budget::Budget::new(tcp, 8);
            if connection.complete_io(&mut &tcp).is_err()
                || !now().is_ok_and(|t| t < until)
                || !guest.admit()
            {
                return;
            }
            let mut stream = StreamOwned::new(connection, &tcp);
            let (code, body) = match request(&root, mode, &mut stream) {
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

#[test]
fn push_does_not_lock_devices_or_resurrect_revoked_jobs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    fs::write(
        root.join("access.json"),
        br#"{"organization":"mdm.example","department":"eng"}"#,
    )?;
    let mut store = Store::open(root)?;
    let peer = Store::open(root)?;
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    for pin in [&a, &b] {
        agent(
            &store,
            &json!({"op":"enroll","pin":pin,"udid":pin,"topic":"com.apple.mgmt.test","origin":"https://pkg.test","expires":now()?+900}),
        )?;
        state(
            &store,
            pin,
            |d| {
                d.phase = "active".into();
                Ok(json!({"changed":true}))
            },
            None,
        )?;
        agent(
            &store,
            &json!({"op":"queue","pin":pin,"request":"SecurityInfo"}),
        )?;
    }
    store.operation = "push".into();
    agent(&store, &json!({"op":"push","pin":a}))?;
    let mut calls = 0;
    assert!(dispatch(&store, |_| {
        calls += 1;
        agent(&peer, &json!({"op":"revoke","pin":b})).unwrap();
        agent(&peer, &json!({"op":"revoke","pin":a})).unwrap();
        false
    })?);
    assert!(!dispatch(&store, |_| panic!())?);
    assert_eq!(calls, 1);
    for pin in [&a, &b] {
        assert_eq!(store.load(pin)?.unwrap().phase, "revoked");
    }
    Ok(())
}

/// CA, server and APNs client certificates in a 0700 directory.
#[cfg(test)]
fn fixture() -> Result<tempfile::TempDir> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let openssl = |args: &str| -> Result<()> {
        let out = std::process::Command::new("openssl")
            .args(args.split(' '))
            .current_dir(dir.path())
            .output()?;
        ensure!(out.status.success(), "openssl {args}");
        Ok(())
    };
    for name in ["ca", "server", "apns"] {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path().join(format!("{name}.key")))?;
    }
    openssl(
        "req -x509 -newkey rsa:2048 -nodes -subj /CN=root -keyout ca.key -out ca.pem -days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign",
    )?;
    for (name, usage) in [("server", "serverAuth"), ("apns", "clientAuth")] {
        openssl(&format!(
            "req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={name}"
        ))?;
        fs::write(
            dir.path().join("ext"),
            format!(
                "basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage={usage}\n"
            ),
        )?;
        openssl(&format!(
            "x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 1 -extfile ext"
        ))?;
    }
    Ok(dir)
}

/// Loopback APNs: one TLS connection, client certificate required, two pushes.
#[cfg(test)]
async fn apns(listener: tokio::net::TcpListener, config: Arc<ServerConfig>) -> Result<usize> {
    let tls = tokio_rustls::TlsAcceptor::from(config)
        .accept(listener.accept().await?.0)
        .await?;
    drop(listener);
    ensure!(tls.get_ref().1.alpn_protocol() == Some(b"h2"), "alpn");
    ensure!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name())
            == Some(rustls::NamedGroup::secp384r1MLKEM1024),
        "expected_hybrid_exchange"
    );
    ensure!(tls.get_ref().1.peer_certificates().is_some(), "client cert");
    let mut connection = h2::server::handshake(tls).await?;
    let mut streams = Vec::new();
    while let Some(next) = connection.accept().await {
        let (request, mut respond) = next?;
        let n = streams.len() + 1;
        streams.push(tokio::spawn(async move {
            let (head, mut body) = request.into_parts();
            assert_eq!(head.headers["apns-push-type"], "mdm");
            assert_eq!(head.headers["apns-topic"], "com.apple.mgmt.test");
            assert_eq!(head.uri.path(), format!("/3/device/{n:064x}"));
            let mut data = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                data.extend_from_slice(&chunk);
            }
            assert_eq!(
                serde_json::from_slice::<Value>(&data).unwrap(),
                json!({"mdm":format!("fixture{n}")})
            );
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();
        }));
    }
    let count = streams.len();
    for stream in streams {
        stream.await?;
    }
    Ok(count)
}

#[test]
fn pooled_h2() -> Result<()> {
    let dir = fixture()?;
    let root = dir.path();
    let pem =
        |name: &str| CertificateDer::pem_file_iter(root.join(name))?.collect::<Result<Vec<_>, _>>();
    let mut trust = RootCertStore::empty();
    for cert in pem("ca.pem")? {
        trust.add(cert)?;
    }
    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    crypto.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    let provider = Arc::new(crypto);
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(trust), provider.clone()).build()?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            pem("server.pem")?,
            PrivateKeyDer::from_pem_file(root.join("server.key"))?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let socket = TcpListener::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let addr = socket.local_addr()?;
    let server = std::thread::spawn(move || -> Result<usize> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(socket)?;
                tokio::time::timeout(Duration::from_secs(20), apns(listener, Arc::new(tls))).await?
            })
    });
    assert!(tls::existing_push(root).is_ok());
    assert!(client(root, auth::Mode::Native).is_err());
    fs::copy(root.join("ca.pem"), root.join("apns-ca.pem"))?;
    assert!(tls::existing_push(root).is_err());
    let http = client(root, auth::Mode::Native)?.context("expected_test_client")?;
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":now()?+900}),
    )?;
    for i in 1..=2 {
        d.token = format!("{i:064x}");
        d.magic = format!("fixture{i}");
        ensure!(
            notify(&http, &format!("https://{addr}"), &d),
            "HTTP/2 notification rejected"
        );
    }
    drop(http);
    assert_eq!(server.join().unwrap()?, 2);
    Ok(())
}
