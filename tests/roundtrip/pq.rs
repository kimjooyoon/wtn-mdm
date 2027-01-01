use super::*;

pub(super) fn boundaries(fx: &Fx, cfg: &Value, request: &Value) {
    let original = fs::read(fx.access()).unwrap();
    let mut old = cfg.clone();
    old["agents"]["test"]
        .as_object_mut()
        .unwrap()
        .remove("algorithm");
    old["agents"]["test"]["public_key"] = json!("00".repeat(32));
    fs::write(fx.access(), old.to_string()).unwrap();
    let denied = fx.execute(request, false);
    assert!(
        denied["error"]
            .as_str()
            .unwrap()
            .contains("pqc_activation_required")
    );
    for suite in ["Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-65+Ed25519"] {
        let mut wrong = cfg.clone();
        wrong["agents"]["test"]["algorithm"] = json!(suite);
        fs::write(fx.access(), wrong.to_string()).unwrap();
        fx.execute(request, false);
    }
    let mut short = cfg.clone();
    short["agents"]["test"]["public_key"] = json!("00".repeat(32));
    fs::write(fx.access(), short.to_string()).unwrap();
    fx.execute(request, false);
    fs::write(fx.access(), original).unwrap();
    for altered in [
        json!({"domain":"wtn-mdm/v1"}),
        json!({"algorithm":"Ed25519"}),
        json!({"domain":"wtn.native.ml-dsa-65.1"}),
    ] {
        let payload: Value = serde_json::from_str(request["payload"].as_str().unwrap()).unwrap();
        fx.execute(&fx.sign_raw(merge(payload, altered).to_string()), false);
    }
    for change in [
        json!({"algorithm":"Ed25519"}),
        json!({"signature":"00".repeat(64)}),
        json!({"signature":"00".repeat(3309)}),
        json!({"signature":request["signature"].as_str().unwrap().to_ascii_uppercase()}),
    ] {
        fx.execute(&merge(request.clone(), change), false);
    }
}

pub(super) fn policy(fx: &Fx) -> Value {
    json!({"version":"wtn-mdm/v3","organization":"mdm.org","department":"eng","agents":{"test":{
        "domain":"wtn-mdm/v3","algorithm":"ML-DSA-87","public_key":hex(fx.key.public_key().as_ref()),
        "operations":["audit"],"commands":[],"expires":now()+600
    }}})
}

pub(super) fn client(
    fx: &Fx,
    name: &str,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) -> rustls::ClientConfig {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let cert = CertificateDer::from_pem_slice(&fx.read(&format!("{name}.pem"))).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&fx.read(&format!("{name}.key"))).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    let mut trust = rustls::RootCertStore::empty();
    trust.add(fx.ca.der().clone()).unwrap();
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(trust)
        .with_client_auth_cert(vec![cert], key)
        .unwrap()
}

fn denied_start(fx: &Fx) {
    let old = fs::read(fx.dir.join("mdm.db")).ok();
    let mut server = Server(
        Command::new(EXE)
            .args([".", "serve", "127.0.0.1:0", "agent.sock"])
            .current_dir(&fx.dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while server.0.try_wait().unwrap().is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "unexpected listener"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(server.0.wait().unwrap().code(), Some(1));
    assert!(line(&mut BufReader::new(server.0.stdout.take().unwrap())).is_none());
    assert!(!fx.dir.join("agent.sock").exists());
    assert_eq!(fs::read(fx.dir.join("mdm.db")).ok(), old);
    assert!(!fx.dir.join("mdm-v3.db").exists());
}

#[test]
fn activation_precedes_listeners() {
    let fx = Fx::new(&["server"]);
    let mut implicit = policy(&fx);
    implicit.as_object_mut().unwrap().remove("version");
    fs::write(fx.access(), implicit.to_string()).unwrap();
    denied_start(&fx);
    for version in ["wtn-mdm/v2", "wtn-mdm/v4", ""] {
        fs::write(
            fx.access(),
            merge(policy(&fx), json!({"version":version})).to_string(),
        )
        .unwrap();
        denied_start(&fx);
    }
    for change in [
        json!({"domain":"wtn-mdm/v2"}),
        json!({"algorithm":"Ed25519"}),
        json!({"public_key":"00".repeat(2592)}),
        json!({"expires":now()}),
        json!({"operations":[]}),
        json!({"operations":["queue"]}),
    ] {
        let mut cfg = policy(&fx);
        cfg["agents"]["test"] = merge(cfg["agents"]["test"].clone(), change);
        fs::write(fx.access(), cfg.to_string()).unwrap();
        denied_start(&fx);
    }
    fs::write(
        fx.access(),
        merge(policy(&fx), json!({"agents":{}})).to_string(),
    )
    .unwrap();
    denied_start(&fx);
    fs::write(fx.access(), policy(&fx).to_string()).unwrap();
    chmod(&fx.access(), 0o666);
    denied_start(&fx);
    chmod(&fx.access(), 0o600);
    let key = fx.dir.join("server.key");
    chmod(&key, 0o644);
    denied_start(&fx);
    chmod(&key, 0o600);
    let other = Fx::new(&["server"]);
    fs::write(&key, other.read("server.key")).unwrap();
    denied_start(&fx);
    fx.leaf("server", "server");
    fs::write(fx.dir.join("ca.pem"), other.read("ca.pem")).unwrap();
    denied_start(&fx);
    let old = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    fx.pem(
        "ca.pem",
        "CERTIFICATE",
        params.self_signed(&old).unwrap().der(),
    );
    denied_start(&fx);
}

#[test]
fn explicit_v2_and_agent_rotation() {
    use aws_lc_rs::signature::ML_DSA_65_SIGNING;
    let mut fx = Fx::new(&["server", "device"]);
    let before = policy(&fx);
    fs::write(fx.access(), before.to_string()).unwrap();
    let _server = fx.serve();
    let mut connection = rustls::ClientConnection::new(
        std::sync::Arc::new(client(
            &fx,
            "device",
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024,
        )),
        "localhost".try_into().unwrap(),
    )
    .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", fx.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    connection.complete_io(&mut stream).unwrap();
    assert_eq!(
        connection.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::secp384r1MLKEM1024
    );
    drop(stream);
    let queued = fx.sign(json!({"op":"audit"}));
    assert!(fx.rpc(&fx.sign(json!({"op":"audit"})))["rows"].is_array());
    let mut v2 = before.clone();
    let old = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let agent = &mut v2["agents"]["test"];
    agent["algorithm"] = json!("ML-DSA-65");
    agent.as_object_mut().unwrap().remove("domain");
    agent["public_key"] = json!(hex(old.public_key().as_ref()));
    let payload = json!({"domain":"wtn-mdm/v2","algorithm":"ML-DSA-65","agent":"test","nonce":"v2",
        "until":now()+60,"op":"audit","organization":"mdm.org","department":"eng"})
    .to_string();
    let mut sig = vec![0; 3309];
    assert_eq!(old.sign(payload.as_bytes(), &mut sig).unwrap(), sig.len());
    let envelope = json!({"payload":payload,"signature":hex(&sig)});
    assert_eq!(fx.rpc(&envelope)["error"], "request_denied");
    fs::write(fx.access(), v2.to_string()).unwrap();
    assert_eq!(fx.rpc(&envelope)["error"], "request_denied");
    v2.as_object_mut().unwrap().remove("version");
    fs::write(fx.access(), v2.to_string()).unwrap();
    assert_eq!(fx.rpc(&envelope)["error"], "request_denied");
    assert!(!fx.dir.join("mdm.db").exists());
    assert_eq!(fx.rpc(&queued)["error"], "request_denied");
    fx.key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    fs::write(fx.access(), policy(&fx).to_string()).unwrap();
    assert_eq!(fx.rpc(&queued)["error"], "request_denied");
    assert!(fx.rpc(&fx.sign(json!({"op":"audit"})))["rows"].is_array());
    for group in [
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ] {
        let mut tls = rustls::ClientConnection::new(
            std::sync::Arc::new(client(&fx, "device", group)),
            "localhost".try_into().unwrap(),
        )
        .unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", fx.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(tls.complete_io(&mut stream).is_err());
    }
}

#[test]
fn staged_installations_keep_existing_scope() {
    let mut binaries = vec![PathBuf::from(EXE)];
    if let Some(old) = std::env::var_os("WTN_MDM_V2") {
        binaries.push(fs::canonicalize(old).unwrap());
    }
    for binary in binaries {
        let current = binary == Path::new(EXE);
        let mut fx = Fx::with_binary(binary, true, &["server", "unknown"]);
        let config = json!({"organization":"mdm.org","department":"eng","agents":{"test":{
            "algorithm":"ML-DSA-65","public_key":hex(fx.key.public_key().as_ref()),
            "operations":["invite","profile","enroll","observe","queue","audit"],
            "commands":["SecurityInfo"],"expires":now()+600
        }}});
        fs::write(fx.access(), config.to_string()).unwrap();
        if current {
            for cfg in [
                config.clone(),
                merge(config.clone(), json!({"version":"wtn-mdm/v2"})),
                merge(config, json!({"version":"wtn-mdm/v3"})),
            ] {
                let before = cfg.to_string();
                fs::write(fx.access(), &before).unwrap();
                denied_start(&fx);
                fx.execute(&fx.sign(json!({"op":"audit"})), false);
                fx.execute(&json!({"op":"discover"}), false);
                assert_eq!(fs::read(fx.access()).unwrap(), before.as_bytes());
                assert!(!fx.dir.join("mdm.db").exists());
                assert!(!fx.dir.join("mdm-v3.db").exists());
            }
            continue;
        }
        let server = fx.serve();
        let discovery = fx.rpc(&json!({"op":"discover"}));
        assert_eq!(discovery["auth"]["domain"], "wtn-mdm/v2");
        assert_eq!(discovery["auth"]["algorithm"], "ML-DSA-65");
        assert_eq!(discovery["auth"]["signature_bytes"], 3309);
        assert_eq!(discovery["_links"]["invite"]["required"][2], "scep");
        let hello = || plist!({"MessageType":"Authenticate","Topic":TOPIC});
        fx.send(true, false, "unknown", hello());
        let request = json!({"op":"profile","topic":TOPIC,"origin":"https://pkg.example.org",
            "scep":"https://ca.example.org","challenge":"fixture","udid":"mac","expires":now()+600});
        let profile = fx.rpc(&fx.sign(request.clone()));
        assert_eq!(profile["_links"]["next"]["op"], "enroll");
        let invite = fx.rpc(&fx.sign(merge(request, json!({"op":"invite"}))));
        assert!(invite["mobileconfig"].is_string());
        assert!(invite.get("certificate").is_none());
        fx.leaf("device", invite["subject"].as_str().unwrap());
        let pin = fx.pin("device");
        fx.send(true, true, "device", hello());
        fx.send(true, true, "device", update("fixture", "test"));
        fx.agent(&pin, json!({"op":"queue","request":"SecurityInfo"}), true);
        let cmd = fx
            .send(false, true, "device", plist!({"Status":"Idle"}))
            .unwrap();
        let uuid = string(&cmd, "CommandUUID");
        fx.send(
            false,
            true,
            "device",
            plist!({"Status":"Acknowledged","CommandUUID":uuid,"SecurityInfo":(security())}),
        );
        let record = |fx: &Fx| {
            fx.db()
                .query_row("SELECT body FROM devices WHERE pin=?", [&pin], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .unwrap()
        };
        let before = record(&fx);
        let state: Value = serde_json::from_slice(&before).unwrap();
        assert!(state["posture_until"].as_u64().unwrap() > now());
        assert!(state.get("posture_transport").is_none());
        vpn::Controller::existing(&fx, &pin);
        assert_eq!(record(&fx), before);
        drop(server);
        fs::remove_file(fx.dir.join("agent.sock")).unwrap();
        fx.binary = EXE.into();
        denied_start(&fx);
        fx.execute(&fx.sign(json!({"op":"observe","pin":pin})), false);
        assert_eq!(record(&fx), before);
        let native = Fx::new(&[]);
        fs::write(fx.access(), policy(&native).to_string()).unwrap();
        let denied = fx.execute(&native.sign(json!({"op":"audit"})), false);
        assert_eq!(denied["error"], "separate_state_required");
        denied_start(&fx);
        assert_eq!(record(&fx), before);
        assert!(!fx.dir.join("mdm-v3.db").exists());
    }
}
