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
    fn response(&self, t: u64, changed: bool) -> Value {
        json!({"changed":changed,"revision":self.revision,"status":self.status(t),"phase":self.phase,"expires":self.expires,"posture_until":self.posture_until,"queued":self.queued})
    }
}
fn refresh_if_stale(d: &mut Device, t: u64) -> Result<Value> {
    let mut snapshot = Snapshot::from(&*d);
    let changed = snapshot.status(t) == "stale";
    if changed {
        d.queue
            .push(command(d, &json!({"request":"SecurityInfo"}))?);
        snapshot.pending = true;
        snapshot.queued += 1;
    }
    Ok(snapshot.response(t, changed))
}
fn read<'a>(
    store: &Store,
    pin: &'a str,
    refresh: bool,
    missing: &mut Vec<(&'a str, Snapshot)>,
) -> Result<Value> {
    let (snap, original, backfill) = {
        let mut query=store.db.prepare_cached("SELECT coalesce(f.body,d.body),f.rev IS NULL FROM devices d LEFT JOIN fleet_v1 f ON f.pin=d.pin AND f.rev=d.rev WHERE d.pin=?")?;
        let mut rows = query.query([pin])?;
        let row = rows.next()?.context("unknown identity")?;
        let bytes = row.get_ref(0)?.as_blob()?;
        if row.get::<_, bool>(1)? {
            let d = serde_json::from_slice::<Device>(bytes)?;
            (Snapshot::from(&d), Some(d), bytes.len() >= MIN_BYTES)
        } else {
            (serde_json::from_slice::<Snapshot>(bytes)?, None, false)
        }
    };
    let t = now()?;
    if refresh && snap.status(t) == "stale" {
        let d = match original {
            Some(d) => d,
            None => store.load(pin)?.context("unknown identity")?,
        };
        return store::apply(store, pin, d, |d| refresh_if_stale(d, now()?));
    }
    let result = snap.response(t, false);
    if backfill {
        missing.push((pin, snap));
    }
    Ok(result)
}

pub fn run(root: &Store, r: &Value, refresh: bool) -> Result<Value> {
    let pins = r["pins"].as_array().context("pins required")?;
    ensure!((1..=LIMIT).contains(&pins.len()), "invalid fleet size");
    let mut seen = HashSet::with_capacity(pins.len());
    for p in pins {
        ensure!(
            p.as_str().is_some_and(|s| valid_pin(s) && seen.insert(s)),
            "invalid or duplicate pin"
        );
    }
    let mut rows = Vec::with_capacity(pins.len());
    let mut stale = Vec::new();
    let mut changed = 0;
    let mut errors = 0;
    let mut missing = vec![];
    for p in pins {
        let pin = p.as_str().unwrap();
        match read(root, pin, refresh, &mut missing) {
            Ok(v) => {
                if v["status"] == "stale" {
                    stale.push(p);
                }
                if v["changed"] == true {
                    changed += 1;
                }
                rows.push(json!([
                    v["status"],
                    v["phase"],
                    v["revision"],
                    v["expires"],
                    v["posture_until"],
                    v["queued"],
                    v["changed"]
                ]));
            }
            Err(_) => {
                errors += 1;
                rows.push(json!(["unavailable", null, null, null, null, null, null]));
            }
        }
    }
    if !missing.is_empty() {
        let tx = root.db.unchecked_transaction()?;
        for (pin, snapshot) in missing {
            snapshot.save(&tx, pin)?;
        }
        tx.commit()?;
    }
    let mut links = json!({"observe":{"op":"fleet","pins":pins}});
    if !stale.is_empty() {
        links["refresh"] = json!({"op":"refresh_posture","pins":stale});
    }
    Ok(
        json!({"columns":["status","phase","revision","expires","posture_until","queued","changed"],"rows":rows,"changed":changed,"errors":errors,"_links":links}),
    )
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
        br#"{"organization":"mdm.org","department":"eng"}"#,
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
    assert_eq!(refresh_if_stale(&mut d, t)?["status"], "current");
    d.results
        .push(json!({"request":"SecurityInfo","status":"Error","at":t}));
    assert_eq!(refresh_if_stale(&mut d, t + 899)?["status"], "cooldown");
    assert_eq!(refresh_if_stale(&mut d, t + 900)?["changed"], true);
    d.queue.clear();
    for _ in 0..32 {
        d.queue
            .push(command(&d, &json!({"request":"DeviceInformation"}))?);
    }
    assert_eq!(refresh_if_stale(&mut d, t + 901)?["status"], "full");
    assert_eq!(refresh_if_stale(&mut d, t + 3600)?["status"], "expired");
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
        br#"{"organization":"mdm.org","department":"eng"}"#,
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
    let mut missing = vec![];
    assert_eq!(read(&a, &pin, false, &mut missing)?["status"], "cooldown");
    assert_eq!(missing.len(), 1);
    b.db.execute_batch(
        "CREATE TRIGGER abort_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fault'); END",
    )?;
    let revoke = json!({"op":"revoke","pin":pin});
    assert!(agent(&b, &revoke).is_err());
    assert_eq!(a.load(&pin)?.unwrap().phase, "active");
    b.db.execute_batch("DROP TRIGGER abort_audit")?;
    agent(&b, &revoke)?;
    missing[0].1.save(&a.db, &pin)?;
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
