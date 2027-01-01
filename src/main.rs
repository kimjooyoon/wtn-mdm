use anyhow::{Context, Result, bail, ensure};
use plist::{Dictionary, Value as Plist, plist};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use store::{Store, state};
mod auth;
mod door;
mod input;
mod io_budget;
mod store;
use uuid::Uuid;
mod fleet;
mod profile;
mod transport;
const MAX: usize = 1024 * 1024;
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .with_context(|| format!("{k}: string 1..512 bytes required"))
}
fn text<'a>(v: &'a Dictionary, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Plist::as_string)
        .with_context(|| format!("plist.{k}: string required"))
}
fn xml(p: &Plist) -> Result<String> {
    let mut data = vec![];
    p.to_writer_xml(&mut data)?;
    Ok(String::from_utf8(data)?)
}
fn valid_pin(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn https(name: &str, s: &str) -> Result<url::Url> {
    let u = url::Url::parse(s).map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
    ensure!(
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.host().is_some()
            && u.fragment().is_none(),
        "{name}: https URL without userinfo or fragment required"
    );
    Ok(u)
}
#[derive(Deserialize, Serialize)]
struct Job {
    uuid: String,
    request: String,
    key: String,
    body: String,
    attempts: u8,
    sent: bool,
}
#[derive(Deserialize, Serialize)]
struct Device {
    udid: String,
    topic: String,
    origin: String,
    expires: u64,
    phase: String,
    token: String,
    magic: String,
    queue: Vec<Job>,
    results: Vec<Value>,
    revision: u64,
    last_push: u64,
    posture_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    posture_transport: Option<String>,
}
fn enrollment(r: &Value) -> Result<Device> {
    let topic = field(r, "topic")?;
    ensure!(
        topic.starts_with("com.apple.mgmt.")
            && topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
        "topic: com.apple.mgmt.[A-Za-z0-9.-]* required"
    );
    let expires = r["expires"]
        .as_u64()
        .context("expires: unix seconds required")?;
    let t = now()?;
    ensure!(expires > t, "expires: must exceed {t}");
    Ok(Device {
        udid: field(r, "udid")?.into(),
        topic: topic.into(),
        origin: https("origin", field(r, "origin")?)?
            .origin()
            .ascii_serialization(),
        expires,
        phase: "enrolled".into(),
        token: String::new(),
        magic: String::new(),
        queue: vec![],
        results: vec![],
        revision: 1,
        last_push: 0,
        posture_until: 0,
        posture_transport: None,
    })
}
fn command(d: &Device, r: &Value) -> Result<Job> {
    let request = field(r, "request")?;
    let mut body = plist!({"RequestType":request});
    let fields = body.as_dictionary_mut().unwrap();
    match request {
        "DeviceInformation" => {
            fields.insert(
                "Queries".into(),
                plist!([
                    "UDID",
                    "OSVersion",
                    "ModelName",
                    "SerialNumber",
                    "BuildVersion"
                ]),
            );
        }
        "SecurityInfo" => {}
        "InstallProfile" => {
            let raw = field_profile(r)?;
            let profile = Plist::from_reader_xml(raw.as_bytes())?;
            let p = profile
                .as_dictionary()
                .context("profile: plist dictionary required")?;
            ensure!(
                text(p, "PayloadType")? == "Configuration"
                    && text(p, "PayloadIdentifier")?.starts_with("io.wtn."),
                "profile: PayloadType=Configuration, PayloadIdentifier=io.wtn.* required"
            );
            let list = p
                .get("PayloadContent")
                .and_then(Plist::as_array)
                .context("profile.PayloadContent: array required")?;
            ensure!(
                !list.is_empty()
                    && list.iter().all(|v| v
                        .as_dictionary()
                        .and_then(|x| text(x, "PayloadType").ok())
                        .is_some_and(|s| matches!(
                            s,
                            "com.apple.vpn.managed"
                                | "com.apple.ManagedClient.preferences"
                                | "com.apple.security.scep"
                                | "com.apple.security.pkcs1"
                        ))),
                "profile.PayloadContent: 1+ of com.apple.{{vpn.managed,ManagedClient.preferences,security.scep,security.pkcs1}}"
            );
            fields.insert("Payload".into(), Plist::Data(raw.as_bytes().to_vec()));
        }
        "RemoveProfile" => {
            let name = field(r, "identifier")?;
            ensure!(name.starts_with("io.wtn."), "identifier: io.wtn.* required");
            fields.insert("Identifier".into(), name.into());
        }
        "InstallApplication" => {
            let url = field(r, "manifest")?;
            ensure!(
                https("manifest", url)?.origin().ascii_serialization() == d.origin,
                "manifest: origin must be {}",
                d.origin
            );
            fields.insert("ManifestURL".into(), url.into());
        }
        _ => bail!(
            "request: DeviceInformation|SecurityInfo|InstallProfile|RemoveProfile|InstallApplication"
        ),
    }
    let key = hash(xml(&body)?.as_bytes());
    let uuid = id();
    let body = xml(&plist!({"CommandUUID":uuid.clone(),"Command":body}))?;
    Ok(Job {
        uuid,
        request: request.into(),
        key,
        body,
        attempts: 0,
        sent: false,
    })
}
fn field_profile(r: &Value) -> Result<&str> {
    r["profile"]
        .as_str()
        .filter(|s| s.len() <= 131072)
        .context("profile: XML string <=131072 bytes required")
}
impl Device {
    fn close(&mut self) {
        self.phase = "revoked".into();
        self.posture_until = 0;
        self.posture_transport = None;
        self.token.clear();
        self.magic.clear();
        self.queue.clear();
    }
    fn checkin(&mut self, p: &Dictionary) -> Result<()> {
        ensure!(text(p, "Topic")? == self.topic, "wrong topic");
        match text(p, "MessageType")? {
            "Authenticate" if self.phase == "enrolled" || self.phase == "authenticated" => {
                self.phase = "authenticated".into()
            }
            "TokenUpdate" if self.phase == "authenticated" || self.phase == "active" => {
                let token = p
                    .get("Token")
                    .and_then(Plist::as_data)
                    .filter(|b| (1..=256).contains(&b.len()))
                    .context("token")?;
                let magic = text(p, "PushMagic")?;
                ensure!(!magic.is_empty() && magic.len() <= 512, "invalid magic");
                self.token = token.iter().map(|b| format!("{b:02x}")).collect();
                self.magic = magic.into();
                self.phase = "active".into();
            }
            "CheckOut" => self.close(),
            _ => bail!("invalid transition"),
        }
        Ok(())
    }
    fn next(&mut self, p: &Dictionary, mode: auth::Mode) -> Result<String> {
        ensure!(self.phase == "active", "not active");
        let status = text(p, "Status")?;
        if status != "Idle" {
            let uuid = text(p, "CommandUUID")?;
            if self.results.iter().any(|r| r["uuid"] == uuid) {
                return Ok(String::new());
            }
            ensure!(
                self.queue.first().is_some_and(|j| j.uuid == uuid && j.sent),
                "unexpected receipt"
            );
            if status == "NotNow" {
                self.queue[0].sent = false;
                return Ok(String::new());
            }
            ensure!(
                matches!(status, "Acknowledged" | "Error" | "CommandFormatError"),
                "invalid status"
            );
            let j = self.queue.remove(0);
            if j.request == "SecurityInfo" {
                self.posture_until = if status == "Acknowledged"
                    && p.get("SecurityInfo")
                        .and_then(Plist::as_dictionary)
                        .is_some_and(|v| {
                            let yes = |k: &str| v.get(k).and_then(Plist::as_boolean) == Some(true);
                            yes("FDE_Enabled")
                                && yes("SystemIntegrityProtectionEnabled")
                                && v.get("FirewallSettings")
                                    .and_then(Plist::as_dictionary)
                                    .and_then(|fw| fw.get("FirewallEnabled"))
                                    .and_then(Plist::as_boolean)
                                    == Some(true)
                        }) {
                    (now()? + 900).min(self.expires)
                } else {
                    0
                };
                self.posture_transport = (self.posture_until > 0 && mode == auth::Mode::Native)
                    .then(|| mode.transport().into());
            }
            let mut result =
                json!({"uuid":uuid,"request":j.request,"status":status,"key":j.key,"at":now()?});
            if status == "Acknowledged" {
                let k = match j.request.as_str() {
                    "DeviceInformation" => Some("QueryResponses"),
                    "SecurityInfo" => Some("SecurityInfo"),
                    _ => None,
                };
                if let Some(k) = k {
                    let data = xml(p.get(k).context("missing result")?)?;
                    ensure!(data.len() <= 65536, "oversized result");
                    result["plist"] = json!(data);
                }
            }
            self.results.push(result);
            if self.results.len() > 64 {
                self.results.remove(0);
            }
        }
        let Some(job) = self.queue.first_mut() else {
            return Ok(String::new());
        };
        if job.attempts >= 5 {
            let job = self.queue.remove(0);
            if job.request == "SecurityInfo" {
                self.posture_until = 0;
                self.posture_transport = None;
            }
            self.results.push(json!({"uuid":job.uuid,"request":job.request,"key":job.key,"status":"RetryExhausted","at":now()?}));
            if self.results.len() > 64 {
                self.results.remove(0);
            }
            return Ok(String::new());
        }
        job.attempts += 1;
        job.sent = true;
        Ok(job.body.clone())
    }
}
fn device(
    root: &Path,
    mode: auth::Mode,
    pin: &str,
    cn: Option<&str>,
    cert_expires: u64,
    check: bool,
    bytes: &[u8],
) -> Result<String> {
    ensure!(bytes.len() <= MAX, "oversized");
    let body = Plist::from_reader(std::io::Cursor::new(bytes))?;
    let p = body.as_dictionary().context("plist expected")?;
    let mut store = auth::ready_store(root, mode)?;
    store.operation = if check { "checkin" } else { "receipt" }.into();
    if check
        && let Some(cn) = cn
        && cn.starts_with("wtn-")
        && store.load(pin)?.is_none()
    {
        store.accept(pin, cn, p, cert_expires)?;
        return Ok(String::new());
    }
    let r = state(
        &store,
        pin,
        |d| {
            ensure!(
                d.udid == text(p, "UDID")? && d.phase != "revoked" && d.expires > now()?,
                "device denied"
            );
            let old_expiry = d.expires;
            d.expires = d.expires.min(cert_expires);
            let before = (
                d.phase.clone(),
                d.token.clone(),
                d.magic.clone(),
                d.queue
                    .first()
                    .map(|j| (j.uuid.clone(), j.sent, j.attempts)),
            );
            let xml = if check {
                d.checkin(p)?;
                String::new()
            } else {
                d.next(p, mode)?
            };
            let after = (
                d.phase.clone(),
                d.token.clone(),
                d.magic.clone(),
                d.queue
                    .first()
                    .map(|j| (j.uuid.clone(), j.sent, j.attempts)),
            );
            let detail=json!({"status":p.get(if check{"MessageType"}else{"Status"}).and_then(Plist::as_string),"uuid":p.get("CommandUUID").and_then(Plist::as_string),"next":d.queue.first().map(|j|&j.uuid),"posture_until":d.posture_until}).to_string();
            Ok(json!({"changed":before!=after || old_expiry!=d.expires,"xml":xml,"detail":detail}))
        },
        None,
    )?;
    Ok(r["xml"].as_str().unwrap().to_owned())
}
fn links(d: &Device, pin: &str, t: u64) -> Value {
    let mut actions = json!({"observe":{"op":"observe","pin":pin}});
    if d.phase == "revoked" {
        return actions;
    }
    actions["revoke"] = json!({"op":"revoke","pin":pin});
    if d.phase != "active" || d.expires <= t {
        return actions;
    }
    actions["rotate"] = json!({"op":"rotate","pin":pin,"required":["next_pin","expires"]});
    if d.queue.len() < 32 {
        for (name, required) in [
            ("DeviceInformation", None),
            ("SecurityInfo", None),
            ("InstallProfile", Some("profile")),
            ("RemoveProfile", Some("identifier")),
            ("InstallApplication", Some("manifest")),
        ] {
            actions[name] = json!({"op":"queue","request":name,"pin":pin});
            if let Some(key) = required {
                actions[name]["required"] = json!([key]);
            }
        }
    }
    if !d.queue.is_empty() && t.saturating_sub(d.last_push) >= 30 {
        actions["push"] = json!({"op":"push","pin":pin});
    }
    actions
}
fn agent(root: &Store, r: &Value) -> Result<Value> {
    let op = field(r, "op")?;
    if matches!(op, "fleet" | "refresh_posture") {
        return fleet::run(root, r, op == "refresh_posture");
    }
    if op == "profile" {
        return profile::generate(r, root.mode);
    }
    if op == "audit" {
        return root.history(r);
    }
    if op == "invite" {
        return root.invite(r);
    }
    let pin = field(r, "pin")?;
    if op == "rotate" {
        return root.rotate(pin, r);
    }
    state(
        root,
        pin,
        |d| {
            let mut result = json!({"changed":false});
            match op {
                "observe" => {
                    result["phase"] = json!(d.phase);
                    result["posture_until"] = json!(d.posture_until);
                    result["expires"] = json!(d.expires);
                    result["results"] = json!(d.results);
                    result["queue"] = json!(
                        d.queue
                            .iter()
                            .map(
                                |j| json!({"request":j.request,"uuid":j.uuid,"attempts":j.attempts})
                            )
                            .collect::<Vec<_>>()
                    );
                }
                "revoke" => {
                    if d.phase != "revoked" {
                        d.close();
                        result["changed"] = json!(true);
                    }
                }
                "queue" | "push" => {
                    ensure!(
                        d.phase == "active" && d.expires > now()?,
                        "pin: device not active or expired"
                    );
                    if op == "queue" {
                        let job = command(d, r)?;
                        if let Some(old) = d.queue.iter().find(|j| j.key == job.key) {
                            result["uuid"] = json!(old.uuid);
                        } else {
                            ensure!(d.queue.len() < 32, "queue: max 32");
                            result["uuid"] = json!(job.uuid);
                            result["detail"] = json!(format!("{} {}", job.request, job.uuid));
                            d.queue.push(job);
                            result["changed"] = json!(true);
                        }
                    } else {
                        ensure!(
                            !d.queue.is_empty() && now()?.saturating_sub(d.last_push) >= 30,
                            "push: queue empty or <30s since last"
                        );
                        result["status"] = json!("scheduled");
                        d.last_push = now()?;
                        result["changed"] = json!(true);
                    }
                }
                _ => bail!("op: unknown"),
            }
            result["_links"] = links(d, pin, now()?);
            Ok(result)
        },
        (op == "enroll").then_some(r),
    )
}
fn discover() -> Value {
    let socket = json!({
        "connection_io_seconds":auth::IO_SECONDS,"request":"u32be-length+json","max_bytes":MAX,
        "response":"json-line","requests_per_connection":1,
        "batch":{"prefix_hex":{"send_all_then_read":"fe","send_one_read_one":"ff"},
            "count":"u8","max_requests":auth::BATCH,"max_payload_bytes":auth::BUDGET,
            "frames":"u32be-length+json","replies":"ordered-json-lines","authorization":"per-frame",
            "atomic":false,"invalid_length":"deny-and-close"}
    });
    json!({
        "auth":{"domain":auth::DOMAIN,"algorithm":auth::ALGORITHM,"public_key_bytes":auth::KEY,
            "signature_bytes":auth::SIGNATURE,"hex_case":"lower","fallback":false,
            "existing":{"domain":"wtn-mdm/v2","algorithm":"ML-DSA-65","public_key_bytes":1952,"signature_bytes":3309},
            "sign":"payload UTF-8","envelope":["payload","signature"],"hex":true,
            "fields":["domain","algorithm","agent","organization","department","nonce","until","op"],
            "ttl":60,"socket":"unix-stream-json-eof","preferred_socket":socket,
            "policy":{"file":"access.json","version":auth::DOMAIN,"keys":["version","organization","department","agents"],
                "agents":{"<agent>":["domain","algorithm","public_key","expires","operations","commands"]}}},
        "device":{"transport":transport::SUITE,"kx":transport::KX,"roots":"ca.pem",
            "enrollment":"external","fallback":false,"apple_rsa_scep":false,
            "database":auth::Mode::Native.database(),"separate_state":true,
            "existing":{"version":"wtn-mdm/v2","transport":auth::Mode::Existing.transport(),
                "database":auth::Mode::Existing.database(),"apple_rsa_scep":true}},
        "_links":{"audit":{"op":"audit","after":0},
            "invite":{"op":"invite","required":["topic","origin","udid","expires"]},
            "fleet":{"op":"fleet","required":["pins"],"max_items":fleet::LIMIT,"row_order":"pins","atomic":"device"},
            "profile":{"op":"profile","required":["topic","origin","scep","challenge"],"offline_only":true},
            "enroll":{"op":"enroll","required":["pin","udid","topic","origin","expires"]},
            "observe":{"op":"observe","required":["pin"]},
            "queue":{"op":"queue","request":["DeviceInformation","SecurityInfo","InstallProfile","RemoveProfile","InstallApplication"]},
            "push":{"op":"push"},"rotate":{"op":"rotate","required":["pin","next_pin","expires"]},"revoke":{"op":"revoke"}},
        "max_attempts":5,"max_queue":32
    })
}
fn discover_existing() -> Value {
    let mut value = discover();
    let auth = value["auth"].as_object_mut().unwrap();
    let existing = auth.remove("existing").unwrap();
    auth.extend(existing.as_object().unwrap().clone());
    auth.insert(
        "policy".into(),
        json!({"file":"access.json","keys":["organization","department","agents"],
        "agents":{"<agent>":["algorithm","public_key","expires","operations","commands"]}}),
    );
    value["device"] = value["device"]["existing"].take();
    value["_links"]["invite"]["required"] =
        json!(["topic", "origin", "scep", "challenge", "udid", "expires"]);
    value["_links"]["profile"]
        .as_object_mut()
        .unwrap()
        .remove("offline_only");
    value
}
fn run() -> Result<Value> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(discover()),
        [dir] => {
            let mut b = Vec::new();
            std::io::stdin().take(MAX as u64 + 1).read_to_end(&mut b)?;
            ensure!(b.len() <= MAX, "request: max {MAX} bytes");
            auth::dispatch(Path::new(dir), &input::parse(&b)?)
        }
        [dir, verb, addr] if verb == "serve" => transport::serve(Path::new(dir), addr, None),
        [dir, verb, addr, socket] if verb == "serve" => {
            transport::serve(Path::new(dir), addr, Some(Path::new(socket)))
        }
        _ => bail!("wtn-mdm [STATE [serve BIND [SOCKET]]]"),
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(v) => {
            println!("{v}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "{}",
                json!({"error":e.to_string(),"_links":{"home":{"argv":["wtn-mdm"]}}})
            );
            std::process::ExitCode::FAILURE
        }
    }
}

#[test]
fn retries_stop_and_do_not_stall() -> Result<()> {
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"test","origin":"https://example.org","expires":now()?+60}),
    )?;
    d.phase = "active".into();
    for request in ["DeviceInformation", "SecurityInfo"] {
        d.queue.push(command(&d, &json!({"request":request}))?);
    }
    let idle = plist!({"Status":"Idle"});
    let idle = idle.as_dictionary().unwrap();
    for _ in 0..5 {
        assert!(!d.next(idle, auth::Mode::Native)?.is_empty());
    }
    assert!(d.next(idle, auth::Mode::Native)?.is_empty());
    assert_eq!(d.results[0]["status"], "RetryExhausted");
    assert!(d.next(idle, auth::Mode::Native)?.contains("SecurityInfo"));
    Ok(())
}

#[test]
fn security_requires_all_signals() -> Result<()> {
    for mask in 0..8 {
        let mut d = enrollment(
            &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":now()?+3600}),
        )?;
        d.phase = "active".into();
        d.posture_until = now()? + 60;
        let mut job = command(&d, &json!({"request":"SecurityInfo"}))?;
        job.sent = true;
        let report = plist!({"Status":"Acknowledged","CommandUUID":job.uuid.clone(),"SecurityInfo":{"FDE_Enabled":mask&1!=0,"SystemIntegrityProtectionEnabled":mask&2!=0,"FirewallSettings":{"FirewallEnabled":mask&4!=0}}});
        d.queue.push(job);
        d.next(report.as_dictionary().unwrap(), auth::Mode::Native)?;
        assert_eq!(d.posture_until > now()?, mask == 7);
    }
    Ok(())
}
