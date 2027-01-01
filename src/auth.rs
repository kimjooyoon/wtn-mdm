use super::*;
mod pq;
#[cfg(test)]
mod tests;
pub use pq::{ALGORITHM, DOMAIN, KEY, Mode, SIGNATURE};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, mpsc};
use std::time::Duration;
fn recheck(
    root: &Path,
    snapshot: &[u8],
    until: u64,
    clock: impl FnOnce() -> Result<u64>,
) -> Result<u64> {
    ensure!(read_policy(root)? == snapshot, "access.json: changed");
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
        if root.join("access.json").try_exists()? && ready_mode(root)? == Mode::Existing {
            ensure!(
                !root.join(Mode::Native.database()).try_exists()?,
                "separate_state_required"
            );
            return Ok(discover_existing());
        }
        return Ok(discover());
    }
    let raw = envelope["payload"]
        .as_str()
        .context("payload: string required")?;
    let r: Value = input::parse(raw.as_bytes())?;
    let actor = field(&r, "agent")?;
    let snapshot = read_policy(root)?;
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
    let mode = pq::ready(cfg, now()?)?;
    pq::verify(policy, envelope, &r, raw)?;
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
    ensure!(store.mode == mode, "policy_version_changed");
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

pub fn read_policy(root: &Path) -> Result<Vec<u8>> {
    let path = root.join("access.json");
    let meta = fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o022 == 0,
        "unsafe_access_policy"
    );
    fs::read(&path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

pub fn ready_mode(root: &Path) -> Result<Mode> {
    pq::ready(&input::parse(&read_policy(root)?)?, now()?)
}

pub fn ready_store(root: &Path, expected: Mode) -> Result<Store> {
    let snapshot = read_policy(root)?;
    let policy = input::parse(&snapshot)?;
    ensure!(
        pq::ready(&policy, now()?)? == expected,
        "policy_version_changed"
    );
    Store::open_agent(root, &snapshot, &policy)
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
