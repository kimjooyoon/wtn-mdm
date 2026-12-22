use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, mpsc};
use std::time::Duration;
fn bytes<const N: usize>(name: &str, s: &str) -> Result<[u8; N]> {
    let bad = || anyhow::anyhow!("{name}: {} hex chars required", N * 2);
    ensure!(s.len() == N * 2 && s.is_ascii(), bad());
    let mut b = [0; N];
    for (i, out) in b.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(b)
}
fn recheck(
    root: &Path,
    snapshot: &[u8],
    until: u64,
    clock: impl FnOnce() -> Result<u64>,
) -> Result<u64> {
    ensure!(
        fs::read(root.join("access.json"))? == snapshot,
        "access.json: changed"
    );
    let t = clock()?;
    ensure!(
        until > t && until - t <= 60,
        "until: must be in ({t}, {t}+60]"
    );
    Ok(t)
}

fn reserve_nonce(
    tx: &rusqlite::Transaction<'_>,
    actor: &str,
    nonce: &str,
    t: u64,
    until: u64,
) -> Result<()> {
    let (t, until) = (i64::try_from(t)?, i64::try_from(until)?);
    ensure!(
        tx.prepare_cached(
            "INSERT INTO admission_clock(id,at) VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET at=excluded.at WHERE excluded.at>=admission_clock.at"
        )?
        .execute([t])?
            == 1,
        "admission clock moved backwards"
    );
    tx.prepare_cached("DELETE FROM nonces WHERE until<=?")?
        .execute([t])?;
    tx.prepare_cached("INSERT INTO nonces VALUES(?,?,?)")?
        .execute(rusqlite::params![actor, nonce, until])
        .context("nonce: replay")?;
    Ok(())
}

#[derive(Default)]
struct Session {
    store: Option<Store>,
    policy: Option<(Vec<u8>, Value)>,
}

pub fn dispatch(root: &Path, envelope: &Value) -> Result<Value> {
    dispatch_one(root, envelope, &mut Session::default())
}

fn dispatch_one(root: &Path, envelope: &Value, session: &mut Session) -> Result<Value> {
    if envelope["op"] == "discover" {
        return Ok(discover());
    }
    let raw = envelope["payload"]
        .as_str()
        .context("payload: string required")?;
    let r: Value = input::parse(raw.as_bytes())?;
    let actor = field(&r, "agent")?;
    let snapshot = read_file(root, "access.json")?;
    let temporary;
    let (snapshot, cfg) = match &session.policy {
        Some(pair) if pair.0 == snapshot => pair,
        _ => {
            let parsed = input::parse(&snapshot)?;
            if snapshot.len() <= MAX {
                session.policy.insert((snapshot, parsed))
            } else {
                session.policy = None;
                temporary = (snapshot, parsed);
                &temporary
            }
        }
    };
    let policy = &cfg["agents"][actor];
    ensure!(policy.is_object(), "agent: not in access.json agents");
    let key = bytes("public_key", field(policy, "public_key")?)?;
    let signature = bytes("signature", field(envelope, "signature")?)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow::anyhow!("public_key: invalid Ed25519 key"))?
        .verify_strict(raw.as_bytes(), &Signature::from_bytes(&signature))
        .map_err(|_| anyhow::anyhow!("signature: verification failed"))?;
    let op = field(&r, "op")?;
    let nonce = field(&r, "nonce")?;
    let t = now()?;
    let until = r["until"]
        .as_u64()
        .context("until: unix seconds required")?;
    let store = match &mut session.store {
        Some(store) => store,
        None => session
            .store
            .insert(Store::open_agent(root, snapshot, cfg)?),
    };
    ensure!(r["domain"] == "wtn-mdm/v1", "domain: must be wtn-mdm/v1");
    ensure!(
        r["organization"] == store.org && r["organization"] == cfg["organization"],
        "organization: mismatch"
    );
    ensure!(
        r["department"] == store.department && r["department"] == cfg["department"],
        "department: mismatch"
    );
    ensure!(
        until > t && until <= t + 60,
        "until: must be in ({t}, {t}+60]"
    );
    ensure!(
        policy["expires"].as_u64().is_some_and(|n| n >= until),
        "agents.{actor}.expires: below until"
    );
    ensure!(
        policy["operations"]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v == op)),
        "agents.{actor}.operations: op not listed"
    );
    if op == "queue" {
        ensure!(
            policy["commands"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == &r["request"])),
            "agents.{actor}.commands: request not listed"
        );
    }
    if op == "refresh_posture" {
        ensure!(
            policy["commands"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == "SecurityInfo")),
            "agents.{actor}.commands: SecurityInfo not listed"
        );
    }
    store.actor = format!("agent:{actor}");
    store.operation = op.into();
    let tx =
        rusqlite::Transaction::new_unchecked(&store.db, rusqlite::TransactionBehavior::Immediate)?;
    if let Err(e) = store.revalidate(root) {
        drop(tx);
        session.store = None;
        return Err(e);
    }
    let t = recheck(root, snapshot, until, now)?;
    reserve_nonce(&tx, actor, nonce, t, until)?;
    if op != "audit" {
        store.audit(&tx, "", 0, &hash(raw.as_bytes()))?;
    }
    tx.commit()?;
    let mut reply = agent(store, &r)?;
    if let Some(links) = reply.get_mut("_links").and_then(Value::as_object_mut) {
        links.retain(|_, v| {
            let command = if v["op"] == "refresh_posture" {
                Some("SecurityInfo")
            } else {
                v["request"].as_str()
            };
            policy["operations"]
                .as_array()
                .is_some_and(|ops| ops.contains(&v["op"]))
                && command.is_none_or(|name| {
                    policy["commands"]
                        .as_array()
                        .is_some_and(|cmds| cmds.iter().any(|item| item == name))
                })
        });
    }
    Ok(reply)
}

fn read_file(root: &Path, name: &str) -> Result<Vec<u8>> {
    let path = root.join(name);
    fs::read(&path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

pub const BATCH: u8 = 64;
pub const BUDGET: usize = 4 * MAX;

fn read_frame(input: &mut impl Read, remaining: &mut usize, data: &mut Vec<u8>) -> Result<()> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    ensure!(
        (1..=MAX.min(*remaining)).contains(&size),
        "invalid request size"
    );
    *remaining -= size;
    data.resize(size, 0);
    input.read_exact(data)?;
    Ok(())
}

fn read_request(mut input: impl Read) -> Result<Value> {
    let mut first = [0];
    input.read_exact(&mut first)?;
    let mut data = Vec::new();
    if first[0] == 0 {
        let mut remaining = MAX;
        read_frame(
            &mut first.as_slice().chain(input),
            &mut remaining,
            &mut data,
        )?;
    } else {
        data.push(first[0]);
        input.take(MAX as u64).read_to_end(&mut data)?;
        ensure!(data.len() <= MAX, "oversized request");
    }
    Ok(input::parse(&data)?)
}

fn denied() -> Value {
    json!({"error":"request_denied","_links":{"home":{"op":"discover"}}})
}

fn serve_requests(
    root: &Path,
    session: &mut Session,
    mut input: impl Read,
    output: impl Write,
) -> Result<()> {
    let mut output = std::io::BufWriter::new(output);
    let mut first = [0];
    input.read_exact(&mut first)?;
    if !matches!(first[0], 254 | 255) {
        let request = read_request(first.as_slice().chain(input))?;
        writeln!(
            output,
            "{}",
            dispatch_one(root, &request, session).unwrap_or_else(|_| denied())
        )?;
        output.flush()?;
        return Ok(());
    }
    let mut count = [0];
    input.read_exact(&mut count)?;
    ensure!((1..=BATCH).contains(&count[0]), "invalid batch size");
    let mut remaining = BUDGET;
    let mut data = Vec::new();
    let mut queued = Vec::new();
    let mut respond = |body: &[u8]| -> Result<()> {
        let response = match input::parse(body) {
            Ok(request) => dispatch_one(root, &request, session).unwrap_or_else(|_| denied()),
            Err(_) => denied(),
        };
        writeln!(output, "{response}")?;
        output.flush()?;
        Ok(())
    };
    for _ in 0..count[0] {
        read_frame(&mut input, &mut remaining, &mut data)?;
        if first[0] == 254 {
            queued.push(std::mem::take(&mut data));
        } else {
            respond(&data)?;
        }
    }
    for body in queued {
        respond(&body)?;
    }
    Ok(())
}

pub const IO_SECONDS: u64 = 5;

fn handle(root: &Path, session: &mut Session, conn: UnixStream) {
    let conn = io_budget::Budget::new(conn, IO_SECONDS);
    if serve_requests(root, session, &conn, &conn).is_err() {
        let _ = writeln!(&conn, "{}", denied());
    }
    if let Some(store) = &mut session.store {
        store.actor.clear();
        store.operation.clear();
    }
}

pub fn listen(root: &Path, path: &Path) -> Result<()> {
    let server = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    let (idle, receiver) = mpsc::sync_channel(0);
    let primary = root.to_owned();
    std::thread::spawn(move || {
        while let Ok(conn) = receiver.recv() {
            let mut session = Session::default();
            handle(&primary, &mut session, conn);
            while let Ok(conn) = receiver.recv_timeout(Duration::from_secs(5)) {
                handle(&primary, &mut session, conn);
            }
        }
    });
    let base = Arc::new(root.to_owned());
    std::thread::spawn(move || {
        for conn in server.incoming().flatten() {
            let conn = match idle.try_send(conn) {
                Ok(()) => continue,
                Err(mpsc::TrySendError::Full(conn) | mpsc::TrySendError::Disconnected(conn)) => {
                    conn
                }
            };
            if Arc::strong_count(&base) <= 15 {
                let root = base.clone();
                std::thread::spawn(move || handle(&root, &mut Session::default(), conn));
            }
        }
    });
    Ok(())
}

#[test]
fn admission_rechecks_policy_and_deadline_after_waiting() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("access.json");
    let original = br#"{"agents":{"a":{"operations":["audit"]}}}"#;
    fs::write(&path, original)?;
    assert_eq!(recheck(root, original, 160, || Ok(100))?, 100);
    for t in [99, 160, 161] {
        assert!(recheck(root, original, 160, || Ok(t)).is_err());
    }
    fs::write(&path, br#"{"agents":{}}"#)?;
    assert!(recheck(root, original, 160, || Ok(101)).is_err());
    fs::remove_file(path)?;
    assert!(recheck(root, original, 160, || Ok(101)).is_err());
    Ok(())
}

#[test]
fn nonce_expiry_survives_restart_and_clock_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    fs::write(
        root.join("access.json"),
        br#"{"organization":"org","department":"eng"}"#,
    )?;
    let admit = |actor, nonce, t, until| -> Result<()> {
        let mut store = Store::open(root)?;
        let tx = store
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        reserve_nonce(&tx, actor, nonce, t, until)?;
        tx.commit()?;
        Ok(())
    };
    admit("a", "first", 100, 120)?;
    admit("a", "second", 100, 150)?;
    assert!(admit("a", "second", 130, 160).is_err());
    assert!(admit("a", "first", 110, 120).is_err());
    admit("b", "third", 120, 170)?;
    assert_eq!(
        Store::open(root)?.db.query_row(
            "SELECT COUNT(*) FROM nonces WHERE nonce='first'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    let err = admit("a", "first", 119, 120).unwrap_err();
    assert_eq!(err.to_string(), "admission clock moved backwards");
    admit("a", "fourth", 120, 180)?;
    Ok(())
}

#[test]
fn bounded_agent_frames_preserve_strict_json_and_legacy_requests() {
    let frame = |bytes: &[u8]| [(bytes.len() as u32).to_be_bytes().as_slice(), bytes].concat();
    let mut body = br#"{"op":"discover"}"#.to_vec();
    body.resize(MAX, b' ');
    for data in [frame(&body), body.clone()] {
        assert_eq!(
            read_request(data.as_slice()).unwrap(),
            json!({"op":"discover"})
        );
    }
    body.push(b' ');
    for bad in [
        frame(&body),
        body,
        frame(br#"{"op":"x","op":"y"}"#),
        frame(b""),
        vec![0, 0],
        vec![0, 0, 0, 5, b'{', b'}'],
    ] {
        assert!(read_request(bad.as_slice()).is_err());
    }
}

#[test]
fn batch_budget_and_frame_boundaries_are_independent() {
    let root = Path::new(".");
    for bad in [
        vec![255],
        vec![255, 0],
        vec![255, BATCH + 1],
        vec![255, 1, 0, 0, 0, 0],
        vec![255, 1, 0, 0, 0, 4, b'{'],
    ] {
        let mut out = Vec::new();
        assert!(serve_requests(root, &mut Session::default(), bad.as_slice(), &mut out).is_err());
        assert!(out.is_empty());
    }
    let mut data = vec![255, BATCH];
    for i in 0..BATCH {
        let row: &[u8] = match i {
            0 => br#"{"op":"discover","op":"discover"}"#,
            1 => b"\xff",
            _ => br#"{"op":"discover"}"#,
        };
        data.extend_from_slice(&(row.len() as u32).to_be_bytes());
        data.extend_from_slice(row);
    }
    let mut out = Vec::new();
    serve_requests(root, &mut Session::default(), data.as_slice(), &mut out).unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    assert_eq!(text.lines().count(), usize::from(BATCH));
    for (i, row) in text.lines().enumerate() {
        assert_eq!(
            input::parse(row.as_bytes()).unwrap(),
            if i < 2 { denied() } else { discover() }
        );
    }
    data[0] = 254;
    let mut buffered = Vec::new();
    serve_requests(
        root,
        &mut Session::default(),
        data.as_slice(),
        &mut buffered,
    )
    .unwrap();
    assert_eq!(out, buffered);
    data.pop();
    buffered.clear();
    assert!(
        serve_requests(
            root,
            &mut Session::default(),
            data.as_slice(),
            &mut buffered
        )
        .is_err()
    );
    assert!(buffered.is_empty());
    let mut budget = BUDGET;
    let mut body = Vec::new();
    let mut request = (MAX as u32).to_be_bytes().to_vec();
    request.resize(MAX + 4, 0);
    for _ in 0..4 {
        read_frame(&mut request.as_slice(), &mut budget, &mut body).unwrap();
    }
    assert_eq!(budget, 0);
    assert!(read_frame(&mut request.as_slice(), &mut budget, &mut body).is_err());
}

#[test]
fn session_reuses_only_identical_bounded_policy_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("access.json");
    let mut session = Session::default();
    let request = json!({"payload":r#"{"agent":"absent"}"#});
    for size in [MAX, MAX, MAX + 1, 8] {
        let mut bytes = b"{}".to_vec();
        bytes.resize(size, b' ');
        fs::write(&path, &bytes)?;
        assert!(dispatch_one(root, &request, &mut session).is_err());
        assert_eq!(
            session.policy.as_ref().map(|p| &p.0),
            (size <= MAX).then_some(&bytes)
        );
        assert!(session.store.is_none());
    }
    fs::write(&path, b"invalid!")?;
    assert!(
        dispatch_one(root, &request, &mut session)
            .unwrap_err()
            .downcast_ref::<serde_json::Error>()
            .is_some()
    );
    Ok(())
}
