use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(s.len() == N * 2 && s.is_ascii(), "invalid hex");
    let mut b = [0; N];
    for (i, out) in b.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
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
        "policy changed"
    );
    let t = clock()?;
    ensure!(until > t && until - t <= 60, "denied");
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
        tx.execute(
            "INSERT INTO admission_clock(id,at) VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET at=excluded.at WHERE excluded.at>=admission_clock.at",
            [t],
        )? == 1,
        "admission clock moved backwards"
    );
    tx.execute("DELETE FROM nonces WHERE until<=?", [t])?;
    tx.execute(
        "INSERT INTO nonces VALUES(?,?,?)",
        rusqlite::params![actor, nonce, until],
    )
    .context("replay")?;
    Ok(())
}

pub fn dispatch(root: &Path, envelope: &Value) -> Result<Value> {
    if envelope["op"] == "discover" {
        return Ok(discover());
    }
    let raw = envelope["payload"]
        .as_str()
        .context("signed payload required")?;
    let r: Value = input::parse(raw.as_bytes())?;
    let actor = field(&r, "agent")?;
    let snapshot = fs::read(root.join("access.json"))?;
    let cfg: Value = input::parse(&snapshot)?;
    let policy = &cfg["agents"][actor];
    let key = VerifyingKey::from_bytes(&bytes(field(policy, "public_key")?)?)?;
    key.verify_strict(
        raw.as_bytes(),
        &Signature::from_bytes(&bytes(field(envelope, "signature")?)?),
    )?;
    let op = field(&r, "op")?;
    let nonce = field(&r, "nonce")?;
    let t = now()?;
    let until = r["until"].as_u64().context("expiration required")?;
    let mut store = Store::open(root)?;
    ensure!(
        r["domain"] == "wtn-mdm/v1"
            && r["organization"] == store.org
            && r["department"] == store.department
            && r["organization"] == cfg["organization"]
            && r["department"] == cfg["department"]
            && until > t
            && until <= t + 60
            && policy["expires"].as_u64().is_some_and(|n| n >= until)
            && policy["operations"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == op)),
        "denied"
    );
    if op == "queue" {
        ensure!(
            policy["commands"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == &r["request"])),
            "command denied"
        );
    }
    if op == "refresh_posture" {
        ensure!(
            policy["commands"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == "SecurityInfo")),
            "command denied"
        );
    }
    store.actor = format!("agent:{actor}");
    store.operation = op.into();
    let tx =
        rusqlite::Transaction::new_unchecked(&store.db, rusqlite::TransactionBehavior::Immediate)?;
    let t = recheck(root, &snapshot, until, now)?;
    reserve_nonce(&tx, actor, nonce, t, until)?;
    if op != "audit" {
        store.audit(&tx, "", 0, &hash(raw.as_bytes()))?;
    }
    tx.commit()?;
    let mut reply = agent(&store, &r)?;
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

fn read_request(mut input: impl Read) -> Result<Value> {
    let mut header = [0; 4];
    input.read_exact(&mut header[..1])?;
    let mut data;
    if header[0] == 0 {
        input.read_exact(&mut header[1..])?;
        let size = u32::from_be_bytes(header) as usize;
        ensure!((1..=MAX).contains(&size), "invalid request size");
        data = vec![0; size];
        input.read_exact(&mut data)?;
    } else {
        data = vec![header[0]];
        input.take(MAX as u64).read_to_end(&mut data)?;
        ensure!(data.len() <= MAX, "oversized request");
    }
    Ok(input::parse(&data)?)
}

pub fn listen(root: &Path, path: &Path) -> Result<()> {
    use std::os::unix::net::UnixListener;
    let server = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    let base = std::sync::Arc::new(root.to_owned());
    std::thread::spawn(move || {
        for mut conn in server.incoming().flatten() {
            if std::sync::Arc::strong_count(&base) > 16 {
                continue;
            }
            let root = base.clone();
            std::thread::spawn(move || {
                let handle = || -> Result<Value> {
                    let timeout = Some(std::time::Duration::from_secs(5));
                    conn.set_read_timeout(timeout)?;
                    conn.set_write_timeout(timeout)?;
                    dispatch(&root, &read_request(&conn)?)
                };
                let response = handle().unwrap_or_else(
                    |_| json!({"error":"request_denied","_links":{"home":{"op":"discover"}}}),
                );
                let _ = writeln!(conn, "{response}");
            });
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
