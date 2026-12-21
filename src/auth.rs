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
pub fn dispatch(root: &Path, envelope: &Value) -> Result<Value> {
    if envelope["op"] == "discover" {
        return Ok(discover());
    }
    let raw = envelope["payload"]
        .as_str()
        .context("signed payload required")?;
    let r: Value = serde_json::from_str(raw)?;
    let actor = field(&r, "agent")?;
    let cfg: Value = serde_json::from_slice(&fs::read(root.join("access.json"))?)?;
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
    let tx = store.db.unchecked_transaction()?;
    tx.execute("DELETE FROM nonces WHERE until<=?", [t as i64])?;
    tx.execute(
        "INSERT INTO nonces VALUES(?,?,?)",
        rusqlite::params![actor, nonce, until as i64],
    )
    .context("replay")?;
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
                    let mut data = vec![];
                    (&conn).take(MAX as u64 + 1).read_to_end(&mut data)?;
                    ensure!(data.len() <= MAX, "oversized request");
                    dispatch(&root, &serde_json::from_slice(&data)?)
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
