//! The built binary over its CLI, agent socket and device mTLS, with temporary keys on loopback.
use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
#[path = "roundtrip/pq.rs"]
mod pq;
use plist::{Value as Plist, plist};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, FileTimes, Permissions},
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const EXE: &str = env!("CARGO_BIN_EXE_wtn-mdm");
const TOPIC: &str = "com.apple.mgmt.External.test";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
fn merge(mut base: Value, over: Value) -> Value {
    let Value::Object(over) = over else { panic!() };
    base.as_object_mut().unwrap().extend(over);
    base
}
fn keys(v: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    keys
}
/// `s.replace` that fails when there is nothing to replace.
fn swap(s: &str, from: &str, to: &str) -> String {
    assert!(s.contains(from), "no {from} in {s}");
    s.replace(from, to)
}
fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}
fn frame(request: &Value) -> Vec<u8> {
    let data = request.to_string().into_bytes();
    [(data.len() as u32).to_be_bytes().as_slice(), &data].concat()
}
fn line(stream: &mut impl BufRead) -> Option<Value> {
    let mut text = String::new();
    (stream.read_line(&mut text).unwrap() > 0).then(|| serde_json::from_str(&text).unwrap())
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fx {
    root: tempfile::TempDir,
    dir: PathBuf,
    key: PqdsaKeyPair,
    port: u16,
}

impl Fx {
    fn new(leaves: &[&str]) -> Fx {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("mdm");
        fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o700);
        let seed = [
            uuid::Uuid::new_v4().into_bytes(),
            uuid::Uuid::new_v4().into_bytes(),
        ]
        .concat();
        let fx = Fx {
            root,
            dir,
            key: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap(),
            port: 0,
        };
        fx.openssl("req -x509 -newkey rsa:2048 -nodes -subj /CN=root -keyout ca.key -out ca.pem -days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash");
        for name in leaves {
            fx.leaf(name, name);
        }
        fx.openssl("verify -x509_strict -CAfile ca.pem server.pem");
        fx
    }
    fn serve(&mut self) -> Server {
        let mut server = Server(
            Command::new(EXE)
                .args([".", "serve", "127.0.0.1:0", "agent.sock"])
                .current_dir(&self.dir)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let ready = line(&mut BufReader::new(server.0.stdout.take().unwrap())).unwrap();
        self.port = ready["address"]
            .as_str()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        server
    }
    fn openssl(&self, args: &str) {
        let out = Command::new("openssl")
            .args(args.split(' '))
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "openssl {args}");
    }
    /// A CA-signed leaf; `name.key`, `name.pem`.
    fn leaf(&self, name: &str, cn: &str) {
        let usage = if name == "server" {
            "serverAuth"
        } else {
            "clientAuth"
        };
        fs::write(
            self.dir.join("ext"),
            format!(
                "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage={usage}\n"
            ),
        )
        .unwrap();
        self.openssl(&format!(
            "req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={cn}"
        ));
        self.openssl(&format!(
            "x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 1 -extfile ext"
        ));
    }
    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.dir.join(name)).unwrap()
    }
    /// SHA-256 of the certificate DER, the device identity.
    fn pin(&self, name: &str) -> String {
        let pem = self.read(&format!("{name}.pem"));
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        hex(&Sha256::digest(
            CertificateDer::from_pem_slice(&pem).unwrap().as_ref(),
        ))
    }
    fn access(&self) -> PathBuf {
        self.dir.join("access.json")
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("mdm.db")).unwrap()
    }
    fn sign_raw(&self, payload: String) -> Value {
        let mut bytes = [0; 3309];
        assert_eq!(
            self.key.sign(payload.as_bytes(), &mut bytes).unwrap(),
            bytes.len()
        );
        let signature = hex(&bytes);
        json!({"payload":payload,"signature":signature})
    }
    fn sign(&self, request: Value) -> Value {
        let base = json!({"agent":"test","domain":"wtn-mdm/v2","algorithm":"ML-DSA-65","organization":"mdm.org","department":"eng",
            "nonce":uuid::Uuid::new_v4().simple().to_string(),"until":now()+60});
        self.sign_raw(merge(base, request).to_string())
    }
    fn spawn(&self, data: &Value) -> Child {
        let mut child = Command::new(EXE)
            .arg(&self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(data.to_string().as_bytes()).unwrap();
        child
    }
    fn execute(&self, data: &Value, ok: bool) -> Value {
        let Output {
            status,
            stdout,
            stderr,
        } = self.spawn(data).wait_with_output().unwrap();
        assert_eq!(
            status.code(),
            Some(i32::from(!ok)),
            "{data:.200} {}",
            String::from_utf8_lossy(&stderr)
        );
        serde_json::from_slice(if ok { &stdout } else { &stderr }).unwrap()
    }
    /// Signs `params` (with `pin` unless given) and runs it through the CLI.
    fn agent(&self, pin: &str, params: Value, ok: bool) -> Value {
        self.execute(&self.sign(merge(json!({"pin":pin}), params)), ok)
    }
    fn connect(&self) -> UnixStream {
        let c = UnixStream::connect(self.dir.join("agent.sock")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        c
    }
    fn exchange(&self, data: &[u8], legacy: bool) -> Value {
        let mut c = self.connect();
        c.write_all(data).unwrap();
        if legacy {
            c.shutdown(Shutdown::Write).unwrap();
        }
        let mut out = Vec::new();
        c.read_to_end(&mut out).unwrap();
        serde_json::from_slice(&out).unwrap()
    }
    fn rpc(&self, request: &Value) -> Value {
        self.exchange(&frame(request), false)
    }
    /// One mTLS request as device `client`.
    fn send(&self, check: bool, ok: bool, client: &str, fields: Plist) -> Option<Plist> {
        let mut body = plist!({"UDID":"mac"}).into_dictionary().unwrap();
        body.extend(fields.into_dictionary().unwrap());
        let mut pem = self.read(&format!("{client}.pem"));
        pem.extend(self.read(&format!("{client}.key")));
        let http = reqwest::blocking::Client::builder()
            .identity(reqwest::Identity::from_pem(&pem).unwrap())
            .tls_certs_only([reqwest::Certificate::from_pem(&self.read("ca.pem")).unwrap()])
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let mut data = Vec::new();
        Plist::Dictionary(body.clone())
            .to_writer_xml(&mut data)
            .unwrap();
        let path = if check { "checkin" } else { "mdm" };
        let response = http
            .put(format!("https://127.0.0.1:{}/{path}", self.port))
            .body(data)
            .send()
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            if ok { 200 } else { 403 },
            "{body:?}"
        );
        let body = response.bytes().unwrap();
        (!body.is_empty()).then(|| Plist::from_reader_xml(&body[..]).unwrap())
    }
}

fn entry<'a>(p: &'a Plist, key: &str) -> &'a Plist {
    &p.as_dictionary().unwrap()[key]
}
fn string<'a>(p: &'a Plist, key: &str) -> &'a str {
    entry(p, key).as_string().unwrap()
}
fn security() -> Plist {
    plist!({"FDE_Enabled":true,"SystemIntegrityProtectionEnabled":true,"FirewallSettings":{"FirewallEnabled":true}})
}
fn update(token: &str, magic: &str) -> Plist {
    plist!({"MessageType":"TokenUpdate","Topic":TOPIC,"Token":(Plist::Data(token.as_bytes().to_vec())),"PushMagic":magic})
}

/// Connections that say nothing, or only begin a TLS record, neither keep devices out nor cost them their place.
#[test]
fn strangers_do_not_keep_devices_out() {
    let mut fx = Fx::new(&["server", "device"]);
    fs::write(
        fx.access(),
        r#"{"organization":"mdm.org","department":"eng","agents":{}}"#,
    )
    .unwrap();
    let _server = fx.serve();
    let address = ("127.0.0.1", fx.port);
    let come = |says: &[u8]| {
        let mut stranger = TcpStream::connect(address).unwrap();
        stranger.write_all(says).unwrap();
        stranger
    };
    let mut strangers: Vec<_> = (0..200)
        .map(|n| come(if n % 2 == 0 { b"" } else { b"\x16\x03\x01" }))
        .collect();
    let is_over = AtomicBool::new(false);
    let slowest = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Relaxed) {
                strangers.push(come(b""));
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let asked = (0..5).map(|_| {
            let start = Instant::now();
            let hello = plist!({"MessageType":"Authenticate","Topic":TOPIC});
            // The answer to a certificate that isn't enrolled: the device was heard.
            let heard = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fx.send(true, false, "device", hello)
            }));
            heard.map(|_| start.elapsed())
        });
        let asked: Vec<_> = asked.collect();
        is_over.store(true, Relaxed);
        asked
            .into_iter()
            .map(|heard| heard.expect("the device is heard"))
            .max()
    });
    println!("the slowest answer to the device took {slowest:?}");
    assert!(slowest < Some(Duration::from_secs(2)), "{slowest:?}");
}

#[test]
fn roundtrip() {
    let mut fx = Fx::new(&["server", "device", "unknown", "renewed"]);
    let mut pin = fx.pin("device");
    let public = {
        use aws_lc_rs::signature::KeyPair;
        hex(fx.key.public_key().as_ref())
    };
    let ops = [
        "observe",
        "enroll",
        "queue",
        "rotate",
        "push",
        "revoke",
        "audit",
        "fleet",
        "refresh_posture",
        "invite",
        "profile",
    ];
    let perms = json!({"public_key":public,"algorithm":"ML-DSA-65","operations":ops,
        "commands":["DeviceInformation","SecurityInfo","InstallProfile","RemoveProfile","InstallApplication"],"expires":now()+600});
    let config = json!({"organization":"mdm.org","department":"eng","agents":{"test":perms}});
    fs::write(fx.access(), config.to_string()).unwrap();
    let original = fs::read_to_string(fx.access()).unwrap();

    // Signature, uniqueness, replay and scope.
    fx.execute(&json!({"op":"observe","pin":pin}), false);
    let challenge = fx.sign(json!({"op":"audit"}));
    pq::boundaries(&fx, &config, &challenge);
    let payload = challenge["payload"].as_str().unwrap();
    let ambiguous = fx.sign_raw(format!("{{\"op\":\"observe\",{}", &payload[1..]));
    let duplicate = |v: Value| {
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("duplicate JSON field"),
            "{v}"
        )
    };
    duplicate(fx.execute(&ambiguous, false));
    let twice = swap(&original, "\"agents\":{", "\"agents\":{\"test\":{},");
    fs::write(fx.access(), twice).unwrap();
    duplicate(fx.execute(&challenge, false));
    fs::write(fx.access(), &original).unwrap();
    fx.execute(&challenge, true);
    fx.execute(&challenge, false);
    let mut tampered = challenge.clone();
    tampered["payload"] = json!(format!("{payload} "));
    fx.execute(&tampered, false);
    for invalid in [
        json!({"organization":"other"}),
        json!({"department":"other"}),
        json!({"until":0}),
        json!({"until":now()+120}),
        json!({"agent":"other"}),
    ] {
        fx.agent(&pin, merge(json!({"op":"audit"}), invalid), false);
    }

    // The deadline is checked again after waiting for the database lock.
    {
        let db = fx.db();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let deadline = now() + 2;
        let pending = fx.sign(json!({"op":"audit","until":deadline}));
        let mut child = Server(fx.spawn(&pending));
        let until = UNIX_EPOCH + Duration::from_secs(deadline) + Duration::from_millis(50);
        std::thread::sleep(until.duration_since(SystemTime::now()).unwrap_or_default());
        assert!(child.0.try_wait().unwrap().is_none());
        db.execute_batch("COMMIT").unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(1));
        let payload: Value = serde_json::from_str(pending["payload"].as_str().unwrap()).unwrap();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM nonces WHERE nonce=?",
                [payload["nonce"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    let enroll = |fx: &Fx, pin: &str, ok| {
        fx.agent(pin, json!({"op":"enroll","topic":TOPIC,"udid":"mac","origin":"https://pkg.example.org","expires":now()+300}), ok)
    };
    enroll(&fx, &pin, true);
    enroll(&fx, &pin, false);
    let observe = |fx: &Fx, pin: &str| fx.agent(pin, json!({"op":"observe"}), true);
    assert_eq!(keys(&observe(&fx, &pin)["_links"]), ["observe", "revoke"]);

    let _server = fx.serve();

    // Agent socket: discovery, one request per connection, concurrency, batches.
    let discover = json!({"op":"discover"});
    let auth = fx.exchange(discover.to_string().as_bytes(), true)["auth"].clone();
    assert_eq!(auth["algorithm"], "ML-DSA-65");
    assert_eq!(auth["domain"], "wtn-mdm/v2");
    assert_eq!(auth["fallback"], false);
    assert_eq!(auth["preferred_socket"]["connection_io_seconds"], 5);
    assert_eq!(auth["preferred_socket"]["max_bytes"], 1048576);
    assert_eq!(fx.rpc(&discover)["auth"], auth);
    let watch = |pin: &str| fx.sign(json!({"op":"observe","pin":pin}));
    let request = watch(&pin);
    let ignored = fx.sign_raw(format!(
        "{{\"pin\":\"ignored\",{}",
        &request["payload"].as_str().unwrap()[1..]
    ));
    assert_eq!(fx.rpc(&ignored)["error"], "request_denied");
    let replies: Vec<Value> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8).map(|_| scope.spawn(|| fx.rpc(&request))).collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    assert_eq!(
        replies.iter().filter(|r| r["phase"] == "enrolled").count(),
        1
    );
    assert!(fx.rpc(&request).get("error").is_some());
    assert!(
        fx.rpc(&json!({"op":"observe","pin":pin}))
            .get("error")
            .is_some()
    );
    let batch = &auth["preferred_socket"]["batch"];
    let prefix = |mode: &str, count: u8| {
        let hex = batch["prefix_hex"][mode].as_str().unwrap();
        vec![u8::from_str_radix(hex, 16).unwrap(), count]
    };
    let enrolled =
        |s: &mut BufReader<&UnixStream>| assert_eq!(line(s).unwrap()["phase"], "enrolled");
    let denied =
        |s: &mut BufReader<&UnixStream>| assert_eq!(line(s).unwrap()["error"], "request_denied");
    let fresh = watch(&pin);
    {
        let c = fx.connect();
        let mut stream = BufReader::new(&c);
        let put = |data: Vec<u8>| (&c).write_all(&data).unwrap();
        put(prefix("send_one_read_one", 8));
        put([frame(&fresh), frame(&fresh)].concat());
        enrolled(&mut stream);
        denied(&mut stream);
        let pending = watch(&pin);
        fs::write(
            fx.access(),
            json!({"organization":"mdm.org","department":"eng","agents":{}}).to_string(),
        )
        .unwrap();
        put(frame(&pending));
        denied(&mut stream);
        fs::write(fx.access(), &original).unwrap();
        put(frame(&pending));
        enrolled(&mut stream);
        let pending = watch(&pin);
        chmod(&fx.dir, 0o755);
        put(frame(&pending));
        let reply = line(&mut stream).unwrap();
        chmod(&fx.dir, 0o700);
        assert_eq!(reply["error"], "request_denied");
        let expired = fx.sign(json!({"op":"observe","pin":pin,"until":now()-1}));
        put([frame(&pending), frame(&expired), frame(&discover)].concat());
        enrolled(&mut stream);
        denied(&mut stream);
        assert_eq!(line(&mut stream).unwrap()["auth"], auth);
        assert!(line(&mut stream).is_none());
    }
    // A policy of the same size and time is still read again.
    let pending = {
        let c = fx.connect();
        let mut stream = BufReader::new(&c);
        (&c).write_all(&[prefix("send_one_read_one", 2), frame(&watch(&pin))].concat())
            .unwrap();
        enrolled(&mut stream);
        assert_eq!(fx.rpc(&watch(&pin))["phase"], "enrolled");
        let pending = watch(&pin);
        let stamp = fs::metadata(fx.access()).unwrap();
        let restricted = swap(&original, "\"observe\"", "\"blocked\"");
        assert!(restricted.len() == original.len() && restricted != original);
        fs::write(fx.access(), restricted).unwrap();
        let times = FileTimes::new()
            .set_accessed(stamp.accessed().unwrap())
            .set_modified(stamp.modified().unwrap());
        File::options()
            .write(true)
            .open(fx.access())
            .unwrap()
            .set_times(times)
            .unwrap();
        (&c).write_all(&frame(&pending)).unwrap();
        denied(&mut stream);
        assert!(line(&mut stream).is_none());
        pending
    };
    assert_eq!(fx.rpc(&pending)["error"], "request_denied");
    fs::write(fx.access(), &original).unwrap();
    assert_eq!(fx.rpc(&pending)["phase"], "enrolled");
    assert_eq!(fx.rpc(&pending)["error"], "request_denied");
    let twice = swap(&original, "\"agents\":{", "\"agents\":{},\"agents\":{");
    fs::write(fx.access(), twice).unwrap();
    let pending = watch(&pin);
    assert_eq!(fx.rpc(&pending)["error"], "request_denied");
    fs::write(fx.access(), &original).unwrap();
    assert_eq!(fx.rpc(&pending)["phase"], "enrolled");
    assert_eq!(fx.rpc(&fresh)["error"], "request_denied");
    {
        let c = fx.connect();
        let n = batch["max_requests"].as_u64().unwrap() as u8;
        let query = frame(&json!({"op":"discover","pad":"x".repeat(32000)}));
        (&c).write_all(&[prefix("send_all_then_read", n), query.repeat(n.into())].concat())
            .unwrap();
        let mut stream = BufReader::new(&c);
        for _ in 0..n {
            assert_eq!(line(&mut stream).unwrap()["auth"], auth);
        }
        assert!(line(&mut stream).is_none());
    }

    // Device mTLS: check-in, then least privilege and command delivery.
    let hello = || plist!({"MessageType":"Authenticate","Topic":TOPIC});
    fx.send(true, false, "unknown", hello());
    let mut wrong = hello().into_dictionary().unwrap();
    wrong.insert("UDID".into(), "wrong".into());
    fx.send(true, false, "device", Plist::Dictionary(wrong));
    fx.send(true, true, "device", hello());
    fx.send(true, true, "device", update("12345", "secret"));
    assert_eq!(observe(&fx, &pin)["phase"], "active");
    let mut limited = config.clone();
    limited["agents"]["test"]["operations"] = json!(["observe", "queue"]);
    limited["agents"]["test"]["commands"] = json!(["DeviceInformation"]);
    fs::write(fx.access(), limited.to_string()).unwrap();
    assert_eq!(
        keys(&observe(&fx, &pin)["_links"]),
        ["DeviceInformation", "observe"]
    );
    fx.agent(&pin, json!({"op":"queue","request":"SecurityInfo"}), false);
    fx.agent(&pin, json!({"op":"revoke"}), false);
    fs::write(fx.access(), config.to_string()).unwrap();
    for command in ["DeviceLock", "EraseDevice", "Unrecognized"] {
        fx.agent(&pin, json!({"op":"queue","request":command}), false);
    }
    fx.agent(&pin, json!({"op":"queue","request":"InstallApplication","manifest":"https://other.example.org/a"}), false);
    let idle = || plist!({"Status":"Idle"});
    let ack = |uuid: &str| plist!({"Status":"Acknowledged","CommandUUID":uuid});
    assert!(fx.send(false, true, "device", idle()).is_none());
    let actions = observe(&fx, &pin)["_links"].clone();
    assert!(actions.get("push").is_none());
    assert_eq!(
        actions["InstallApplication"]["required"],
        json!(["manifest"])
    );
    let job = fx.agent(&pin, actions["DeviceInformation"].clone(), true);
    let uuid = job["uuid"].as_str().unwrap();
    assert_eq!(job["_links"]["push"]["pin"], json!(pin));
    let again = json!({"op":"queue","request":"DeviceInformation"});
    assert_eq!(fx.agent(&pin, again, true)["changed"], false);
    assert!(!observe(&fx, &pin).to_string().contains("secret"));
    assert_eq!(
        fx.agent(&pin, json!({"op":"push"}), true)["status"],
        "scheduled"
    );
    fx.agent(&pin, json!({"op":"push"}), false);
    let first = fx.send(false, true, "device", idle()).unwrap();
    assert_eq!(string(&first, "CommandUUID"), uuid);
    fx.send(false, false, "device", ack("other"));
    let not_now = plist!({"Status":"NotNow","CommandUUID":uuid});
    assert!(fx.send(false, true, "device", not_now).is_none());
    assert_eq!(fx.send(false, true, "device", idle()).unwrap(), first);
    let mut profile = Vec::new();
    plist!({"PayloadType":"Configuration","PayloadVersion":1,"PayloadIdentifier":"io.wtn.test","PayloadContent":[{"PayloadType":"com.apple.vpn.managed"}]})
        .to_writer_xml(&mut profile)
        .unwrap();
    for params in [
        json!({"request":"InstallProfile","profile":String::from_utf8(profile).unwrap()}),
        json!({"request":"RemoveProfile","identifier":"io.wtn.test"}),
        json!({"request":"InstallApplication","manifest":"https://pkg.example.org/a"}),
        json!({"request":"SecurityInfo"}),
    ] {
        fx.agent(&pin, merge(json!({"op":"queue"}), params), true);
    }
    let receipt = || {
        let mut r = ack(uuid).into_dictionary().unwrap();
        r.insert("QueryResponses".into(), plist!({"OSVersion":"15"}));
        Plist::Dictionary(r)
    };
    let mut current = fx.send(false, true, "device", receipt());
    assert!(fx.send(false, true, "device", receipt()).is_none());
    for expected in [
        "InstallProfile",
        "RemoveProfile",
        "InstallApplication",
        "SecurityInfo",
    ] {
        let command = current.unwrap();
        assert_eq!(string(entry(&command, "Command"), "RequestType"), expected);
        let mut r = ack(string(&command, "CommandUUID"))
            .into_dictionary()
            .unwrap();
        r.insert("SecurityInfo".into(), security());
        current = fx.send(false, true, "device", Plist::Dictionary(r));
    }
    assert!(current.is_none());
    assert_eq!(observe(&fx, &pin)["results"].as_array().unwrap().len(), 5);
    assert!(observe(&fx, &pin)["posture_until"].as_u64().unwrap() > now());

    // Optional: an external admission checker reads this state (WTN_INTEGRATION=path).
    let checker = std::env::var_os("WTN_INTEGRATION").map(|p| fs::canonicalize(p).unwrap());
    let parent = fx.root.path().to_owned();
    let who = "a".repeat(64);
    if checker.is_some() {
        let binding = parent.join("bindings.json");
        fs::write(&binding, json!({"organization":"mdm.org","devices":{who.clone():{"device_id":pin,"user_id":"agent","department":"eng"}}}).to_string()).unwrap();
        chmod(&binding, 0o600);
    }
    let probe = |allow: bool| {
        let Some(checker) = &checker else { return };
        let t = now();
        let desired = json!({"organization":"mdm.org","revision":1,"issued_at":t,"expires_at":t+60,"reason":"test","attempt_limit":2,
            "grants":[{"device":who,"department":"eng","local":"10.0.0.2","remote":"10.0.0.1","endpoint":"192.0.2.1:443","peer_sha256":"b".repeat(64),"tcp":[443],"udp":[]}]});
        let mut child = Command::new(checker)
            .arg("control")
            .arg(&parent)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = json!({"op":"plan","desired":desired}).to_string();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(i32::from(!allow)),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    probe(true);
    fx.send(
        true,
        true,
        "device",
        plist!({"MessageType":"CheckOut","Topic":TOPIC}),
    );
    probe(false);
    fx.send(false, false, "device", idle());
    enroll(&fx, &pin, false);
    let gone = observe(&fx, &pin);
    assert_eq!(gone["phase"], "revoked");
    assert_eq!(keys(&gone["_links"]), ["observe"]);

    // Rotation is atomic and the old certificate stops working.
    let revoked = pin.clone();
    pin = fx.pin("unknown");
    enroll(&fx, &pin, true);
    fx.send(true, true, "unknown", hello());
    fx.send(true, true, "unknown", update("678", "secret"));
    fx.agent(
        &pin,
        json!({"op":"queue","request":"DeviceInformation"}),
        true,
    );
    let expiry = now() + 300;
    let rotate = |fx: &Fx, pin: &str, next: &str, expires: u64, ok| {
        fx.agent(
            pin,
            json!({"op":"rotate","next_pin":next,"expires":expires}),
            ok,
        );
    };
    for invalid in [pin.as_str(), revoked.as_str(), "../other"] {
        rotate(&fx, &pin, invalid, expiry, false);
    }
    let next = fx.pin("renewed");
    rotate(&fx, &pin, &next, 0, false);
    assert_eq!(observe(&fx, &pin)["phase"], "active");
    fx.db()
        .execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON devices BEGIN SELECT RAISE(ABORT,'injected'); END")
        .unwrap();
    rotate(&fx, &pin, &next, expiry, false);
    assert_eq!(observe(&fx, &pin)["phase"], "active");
    {
        let db = fx.db();
        let count: i64 = db
            .query_row("SELECT count(*) FROM devices WHERE pin=?", [&next], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        db.execute_batch("DROP TRIGGER fail_insert").unwrap();
    }
    rotate(&fx, &pin, &next, expiry, true);
    fx.send(false, false, "unknown", idle());
    let old = observe(&fx, &pin);
    assert_eq!(old["phase"], "revoked");
    assert_eq!(keys(&old["_links"]), ["observe"]);
    pin = next;
    assert_eq!(observe(&fx, &pin)["phase"], "enrolled");
    fx.send(false, false, "renewed", idle());
    fx.send(true, true, "renewed", hello());
    fx.send(true, true, "renewed", update("987", "fresh"));
    assert!(fx.send(false, true, "renewed", idle()).is_none());
    assert_eq!(observe(&fx, &pin)["posture_until"], 0);

    // Fleet view and posture refresh.
    let snapshot = fx.agent(&pin, json!({"op":"fleet","pins":[revoked,pin]}), true);
    let refresh = snapshot["_links"]["refresh"].clone();
    assert_eq!(refresh, json!({"op":"refresh_posture","pins":[pin]}));
    assert_eq!(fx.agent(&pin, refresh.clone(), true)["changed"], 1);
    assert_eq!(fx.agent(&pin, refresh, true)["changed"], 0);
    let command = fx.send(false, true, "renewed", idle()).unwrap();
    assert_eq!(
        string(entry(&command, "Command"), "RequestType"),
        "SecurityInfo"
    );
    let mut report = ack(string(&command, "CommandUUID"))
        .into_dictionary()
        .unwrap();
    report.insert("SecurityInfo".into(), security());
    assert!(
        fx.send(false, true, "renewed", Plist::Dictionary(report))
            .is_none()
    );
    let current = fx.agent(&pin, json!({"op":"fleet","pins":[pin]}), true);
    assert_eq!(current["rows"][0][0], "current");
    assert!(current["_links"].get("refresh").is_none());

    // Invitation: only the invited UDID, once, with the invited subject.
    let invite = fx.agent(&pin, json!({"op":"invite","topic":TOPIC,"origin":"https://pkg.example.org","scep":"https://ca.example.org/scep","challenge":"fixture","udid":"mac2","expires":now()+600}), true);
    let cn = invite["subject"].as_str().unwrap();
    let config =
        Plist::from_reader_xml(invite["mobileconfig"].as_str().unwrap().as_bytes()).unwrap();
    let identity = &entry(&config, "PayloadContent").as_array().unwrap()[0];
    assert_eq!(
        entry(entry(identity, "PayloadContent"), "Subject"),
        &plist!([[["CN", cn]]])
    );
    for name in ["auto", "duplicate"] {
        fx.leaf(name, cn);
        let join = |udid: &str| {
            let mut m = hello().into_dictionary().unwrap();
            m.insert("UDID".into(), udid.into());
            Plist::Dictionary(m)
        };
        fx.send(true, false, name, join("bad"));
        fx.send(true, name == "auto", name, join("mac2"));
    }
    pin = fx.pin("auto");
    assert_eq!(observe(&fx, &pin)["phase"], "authenticated");
    fx.agent(&pin, json!({"op":"revoke"}), true);
    let events = fx.agent(&pin, json!({"op":"audit"}), true)["rows"].clone();
    let events = events.as_array().unwrap();
    assert!(events.len() > 64);
    assert!(events.iter().all(|row| !row.to_string().contains("secret")));
}
