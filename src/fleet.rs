use super::*;
use std::collections::HashSet;

pub const LIMIT: usize = 256;
pub const MIN_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    phase: String,
    revision: u64,
    expires: u64,
    posture_until: u64,
    queued: usize,
    pending: bool,
    last_report: Option<u64>,
}
impl From<&Device> for Snapshot {
    fn from(d: &Device) -> Self {
        Self {
            phase: d.phase.clone(),
            revision: d.revision,
            expires: d.expires,
            posture_until: d.posture_until,
            queued: d.queue.len(),
            pending: d.queue.iter().any(|j| j.request == "SecurityInfo"),
            last_report: d
                .results
                .iter()
                .rev()
                .find(|r| r["request"] == "SecurityInfo")
                .and_then(|r| r["at"].as_u64()),
        }
    }
}
impl Snapshot {
    pub fn save(&self, c: &rusqlite::Connection, pin: &str) -> Result<()> {
        c.prepare_cached(
            "INSERT OR REPLACE INTO fleet_v1 SELECT pin,rev,? FROM devices WHERE pin=? AND rev=?",
        )?
        .execute(rusqlite::params![
            serde_json::to_vec(self)?,
            pin,
            self.revision as i64
        ])?;
        Ok(())
    }
    fn status(&self, t: u64) -> &'static str {
        if self.phase != "active" {
            "inactive"
        } else if self.expires <= t {
            "expired"
        } else if self.posture_until > t {
            "current"
        } else if self.pending {
            "pending"
        } else if self.queued >= 32 {
            "full"
        } else if self
            .last_report
            .is_some_and(|at| t.saturating_sub(at) < 900)
        {
            "cooldown"
        } else {
            "stale"
        }
    }
}

struct View {
    snapshot: Snapshot,
    changed: bool,
}

fn refresh_if_stale(d: &mut Device, t: u64) -> Result<View> {
    let mut snapshot = Snapshot::from(&*d);
    let changed = snapshot.status(t) == "stale";
    if changed {
        d.queue
            .push(command(d, &json!({"request":"SecurityInfo"}))?);
        snapshot.pending = true;
        snapshot.queued += 1;
    }
    Ok(View { snapshot, changed })
}
fn read(store: &Store, pin: &str) -> Result<(Snapshot, usize, bool)> {
    let mut query=store.db.prepare_cached("SELECT coalesce(f.body,d.body),f.rev IS NULL,length(d.body) FROM devices d LEFT JOIN fleet_v1 f ON f.pin=d.pin AND f.rev=d.rev WHERE d.pin=?")?;
    let mut rows = query.query([pin])?;
    let row = rows.next()?.context("pin: unknown")?;
    let bytes = row.get_ref(0)?.as_blob()?;
    let original = row.get::<_, bool>(1)?;
    let snap = if original {
        Snapshot::from(&serde_json::from_slice::<Device>(bytes)?)
    } else {
        serde_json::from_slice::<Snapshot>(bytes)?
    };
    Ok((
        snap,
        usize::try_from(row.get::<_, i64>(2)?)?,
        original && bytes.len() >= MIN_BYTES,
    ))
}

fn refresh_batch(
    root: &Store,
    pending: &[(usize, &str, usize)],
    rows: &mut [Option<View>],
) -> Result<()> {
    use rusqlite::{Transaction, TransactionBehavior};
    let mut tx = Transaction::new_unchecked(&root.db, TransactionBehavior::Immediate)?;
    for &(index, pin, _) in pending {
        let change = tx.savepoint()?;
        let refresh = || -> Result<View> {
            let mut device = root.load(pin)?.context("pin: unknown")?;
            let mut result = refresh_if_stale(&mut device, now()?)?;
            if result.changed {
                device.revision += 1;
                root.write(&change, pin, &device, &device.phase)?;
                result.snapshot.revision = device.revision;
            }
            Ok(result)
        };
        rows[index] = match refresh() {
            Ok(row) => {
                change.commit()?;
                Some(row)
            }
            Err(_) => {
                change.finish()?;
                None
            }
        };
    }
    tx.commit()?;
    Ok(())
}

pub fn run(root: &Store, r: &Value, refresh: bool) -> Result<Value> {
    let pins = r["pins"].as_array().context("pins: array required")?;
    ensure!((1..=LIMIT).contains(&pins.len()), "pins: 1..{LIMIT} items");
    let mut seen = HashSet::with_capacity(pins.len());
    for (i, p) in pins.iter().enumerate() {
        ensure!(
            p.as_str().is_some_and(|s| valid_pin(s) && seen.insert(s)),
            "pins[{i}]: unique 64 lowercase hex required"
        );
    }
    let mut views = Vec::with_capacity(pins.len());
    let mut missing = Vec::new();
    let mut pending = Vec::new();
    let tx = root.db.unchecked_transaction()?;
    let t = now()?;
    for (i, p) in pins.iter().enumerate() {
        let pin = p.as_str().unwrap();
        views.push(read(root, pin).ok().map(|(snapshot, size, backfill)| {
            if refresh && snapshot.status(t) == "stale" {
                pending.push((i, pin, size));
            } else if backfill {
                missing.push((i, pin));
            }
            View {
                snapshot,
                changed: false,
            }
        }));
    }
    tx.commit()?;
    if !missing.is_empty() {
        let tx = root.db.unchecked_transaction()?;
        for (index, pin) in missing {
            if let Some(view) = &views[index] {
                view.snapshot.save(&tx, pin)?;
            }
        }
        tx.commit()?;
    }
    let mut batch = pending.as_slice();
    while !batch.is_empty() {
        let mut bytes = 0;
        let count = batch
            .iter()
            .take(16)
            .take_while(|(_, _, size)| {
                bytes += size;
                bytes <= 512 * 1024
            })
            .count()
            .max(1);
        refresh_batch(root, &batch[..count], &mut views)?;
        batch = &batch[count..];
    }
    let t = now()?;
    let mut rows = Vec::with_capacity(pins.len());
    let mut stale = Vec::new();
    let mut changed = 0;
    let mut errors = 0;
    for (p, view) in pins.iter().zip(views) {
        match view {
            Some(view) => {
                let snap = view.snapshot;
                let status = snap.status(t);
                if status == "stale" {
                    stale.push(p);
                }
                changed += usize::from(view.changed);
                rows.push(json!([
                    status,
                    snap.phase,
                    snap.revision,
                    snap.expires,
                    snap.posture_until,
                    snap.queued,
                    view.changed
                ]));
            }
            None => {
                errors += 1;
                rows.push(json!(["unavailable", null, null, null, null, null, null]));
            }
        }
    }
    let mut links = json!({"observe":{"op":"fleet","pins":pins}});
    if !stale.is_empty() {
        links["refresh"] = json!({"op":"refresh_posture","pins":stale});
    }
    let mut result = json!({"columns":["status","phase","revision","expires","posture_until","queued","changed"],"changed":changed,"errors":errors});
    result["rows"] = Value::Array(rows);
    result["_links"] = links;
    Ok(result)
}

#[test]
fn scoped_refresh_rechecks_each_device_and_validates_all_pins_first() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let pins: Vec<_> = (0..=LIMIT).map(|i| format!("{i:064x}")).collect();
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":now()?+3600}),
    )?;
    d.phase = "active".into();
    fs::write(
        root.join("access.json"),
        br#"{"version":"wtn-mdm/v3","organization":"mdm.org","department":"eng"}"#,
    )?;
    let root = &Store::open(root)?;
    for pin in &pins[..2] {
        root.db.execute(
            "INSERT INTO devices VALUES(?,1,?)",
            rusqlite::params![pin, serde_json::to_vec(&d)?],
        )?;
    }
    for invalid in [
        json!([]),
        json!([pins[0], pins[0]]),
        json!([pins[0], "../"]),
        json!(pins),
    ] {
        assert!(agent(root, &json!({"op":"refresh_posture","pins":invalid})).is_err());
    }
    let view = agent(root, &json!({"op":"fleet","pins":pins[..LIMIT]}))?;
    assert_eq!(view["errors"], LIMIT - 2);
    assert_eq!(view["rows"][0][5], 0);
    assert_eq!(view["_links"]["refresh"]["pins"], json!(pins[..2]));
    agent(root, &json!({"op":"revoke","pin":pins[1]}))?;
    let next = agent(root, &view["_links"]["refresh"])?;
    assert_eq!(next["changed"], 1);
    assert_eq!(next["rows"][1][0], "inactive");
    let replay = agent(root, &view["_links"]["refresh"])?;
    assert_eq!(replay["changed"], 0);
    assert_eq!(replay["rows"][0][2], next["rows"][0][2]);
    assert_eq!(replay["rows"][0][5], 1);
    Ok(())
}

#[test]
fn refresh_bounds() -> Result<()> {
    let t = now()?;
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":t+3600}),
    )?;
    d.phase = "active".into();
    d.posture_until = t + 1;
    assert_eq!(refresh_if_stale(&mut d, t)?.snapshot.status(t), "current");
    d.results
        .push(json!({"request":"SecurityInfo","status":"Error","at":t}));
    assert_eq!(
        refresh_if_stale(&mut d, t + 899)?.snapshot.status(t + 899),
        "cooldown"
    );
    assert!(refresh_if_stale(&mut d, t + 900)?.changed);
    d.queue.clear();
    for _ in 0..32 {
        d.queue
            .push(command(&d, &json!({"request":"DeviceInformation"}))?);
    }
    assert_eq!(
        refresh_if_stale(&mut d, t + 901)?.snapshot.status(t + 901),
        "full"
    );
    assert_eq!(
        refresh_if_stale(&mut d, t + 3600)?
            .snapshot
            .status(t + 3600),
        "expired"
    );
    assert_eq!(d.queue.len(), 32);
    Ok(())
}

#[test]
fn migration_respects_concurrent_writes_and_transaction_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    fs::write(
        path.join("access.json"),
        br#"{"version":"wtn-mdm/v3","organization":"mdm.org","department":"eng"}"#,
    )?;
    let a = Store::open(path)?;
    let b = Store::open(path)?;
    let pin = "a".repeat(64);
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":now()?+3600}),
    )?;
    d.phase = "active".into();
    d.results
        .push(json!({"request":"SecurityInfo","at":now()?,"plist":"private".repeat(700)}));
    a.db.execute(
        "INSERT INTO devices VALUES(?,1,?)",
        rusqlite::params![pin, serde_json::to_vec(&d)?],
    )?;
    let (missing, _, backfill) = read(&a, &pin)?;
    assert_eq!(missing.status(now()?), "cooldown");
    assert!(backfill);
    b.db.execute_batch(
        "CREATE TRIGGER abort_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fault'); END",
    )?;
    let revoke = json!({"op":"revoke","pin":pin});
    assert!(agent(&b, &revoke).is_err());
    assert_eq!(a.load(&pin)?.unwrap().phase, "active");
    b.db.execute_batch("DROP TRIGGER abort_audit")?;
    agent(&b, &revoke)?;
    missing.save(&a.db, &pin)?;
    let fleet = json!({"op":"fleet","pins":[pin]});
    let view = agent(&a, &fleet)?;
    assert_eq!(view["rows"][0][0], "inactive");
    assert_eq!(view["rows"][0][2], 2);
    let stored: Vec<u8> =
        a.db.query_row("SELECT body FROM fleet_v1", [], |r| r.get(0))?;
    assert!(!String::from_utf8(stored)?.contains("private"));
    d.revision = 3;
    d.results.clear();
    b.db.execute(
        "UPDATE devices SET rev=3,body=? WHERE pin=?",
        rusqlite::params![serde_json::to_vec(&d)?, pin],
    )?;
    let view = agent(&a, &fleet)?;
    assert_eq!(view["rows"][0][0], "stale");
    assert_eq!(view["rows"][0][2], 3);
    assert_eq!(
        a.db.query_row("SELECT count(*) FROM fleet_v1", [], |r| r.get::<_, i64>(0))?,
        0
    );
    b.db.execute("DELETE FROM devices WHERE pin=?", [pin])?;
    assert_eq!(agent(&a, &fleet)?["errors"], 1);
    assert_eq!(
        a.db.query_row("SELECT count(*) FROM fleet_v1", [], |r| r.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn refresh_isolates_failed_audit_and_rechecks_revocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    fs::write(
        dir.path().join("access.json"),
        br#"{"version":"wtn-mdm/v3","organization":"mdm.org","department":"eng"}"#,
    )?;
    let a = Store::open(dir.path())?;
    let b = Store::open(dir.path())?;
    let pins: Vec<_> = (0..34).map(|i| format!("{i:064x}")).collect();
    let mut d = enrollment(
        &json!({"topic":"com.apple.mgmt.test","udid":"mac","origin":"https://pkg.test","expires":now()?+3600}),
    )?;
    d.phase = "active".into();
    for pin in &pins {
        a.db.execute(
            "INSERT INTO devices VALUES(?,1,?)",
            rusqlite::params![pin, serde_json::to_vec(&d)?],
        )?;
    }
    a.db.execute_batch(&format!("CREATE TRIGGER fail_one BEFORE INSERT ON audit WHEN NEW.pin='{}' BEGIN SELECT RAISE(ABORT,'fault'); END",pins[17]))?;
    let req = json!({"op":"refresh_posture","pins":pins});
    let result = agent(&a, &req)?;
    assert_eq!(result["changed"], 33);
    assert_eq!(result["errors"], 1);
    assert_eq!(result["rows"][17][0], "unavailable");
    assert_eq!(
        a.db.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))?,
        33
    );
    for (i, pin) in pins.iter().enumerate() {
        let device = a.load(pin)?.unwrap();
        assert_eq!(device.revision, if i == 17 { 1 } else { 2 });
        assert_eq!(device.queue.len(), usize::from(i != 17));
    }
    a.db.execute_batch("DROP TRIGGER fail_one")?;
    assert_eq!(agent(&a, &req)?["changed"], 1);
    assert_eq!(agent(&a, &req)?["changed"], 0);
    assert_eq!(
        a.db.query_row(
            "SELECT count(DISTINCT pin) FROM audit WHERE rev=2",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        34
    );
    let pin = &"f".repeat(64);
    a.db.execute(
        "INSERT INTO devices VALUES(?,1,?)",
        rusqlite::params![pin, serde_json::to_vec(&d)?],
    )?;
    let (stale, size, _) = read(&a, pin)?;
    assert_eq!(stale.status(now()?), "stale");
    agent(&b, &json!({"op":"revoke","pin":pin}))?;
    let mut views = [None];
    refresh_batch(&a, &[(0, pin, size)], &mut views)?;
    let view = views[0].as_ref().unwrap();
    assert!(!view.changed);
    assert_eq!(view.snapshot.status(now()?), "inactive");
    assert!(a.load(pin)?.unwrap().queue.is_empty());
    Ok(())
}
