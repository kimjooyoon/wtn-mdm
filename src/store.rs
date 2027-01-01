use super::*;
use rusqlite::{Connection, params};
use std::os::unix::fs::MetadataExt;
pub struct Store {
    pub db: Connection,
    pub mode: auth::Mode,
    identity: (u64, u64),
    pub actor: String,
    pub operation: String,
    pub org: String,
    pub department: String,
}
impl Store {
    fn private(root: &Path) -> Result<()> {
        let m =
            fs::symlink_metadata(root).map_err(|e| anyhow::anyhow!("{}: {e}", root.display()))?;
        ensure!(
            m.is_dir() && m.permissions().mode() & 0o077 == 0,
            "{}: directory with mode&077=0 required",
            root.display()
        );
        Ok(())
    }
    pub fn revalidate(&self, root: &Path) -> Result<()> {
        Self::private(root)?;
        let file = fs::symlink_metadata(root.join(self.mode.database()))?;
        ensure!(
            file.is_file()
                && file.mode() & 0o777 == 0o600
                && (file.dev(), file.ino()) == self.identity,
            "mdm.db: not the opened 0600 regular file"
        );
        Self::check_version(&self.db, self.mode)?;
        Self::check_scope(&self.db, &self.org, &self.department)
    }
    #[cfg(test)]
    pub fn open(root: &Path) -> Result<Self> {
        Self::private(root)?;
        let cfg: Value = input::parse(&fs::read(root.join("access.json"))?)?;
        Self::open_database(root, &cfg)
    }
    pub fn open_agent(root: &Path, snapshot: &[u8], cfg: &Value) -> Result<Self> {
        Self::private(root)?;
        ensure!(auth::read_policy(root)? == snapshot, "access.json: changed");
        Self::open_database(root, cfg)
    }
    fn open_database(root: &Path, cfg: &Value) -> Result<Self> {
        let org = field(cfg, "organization")?.to_owned();
        let department = field(cfg, "department")?.to_owned();
        let mode = auth::Mode::configured(cfg)?;
        let other = match mode {
            auth::Mode::Existing => auth::Mode::Native,
            auth::Mode::Native => auth::Mode::Existing,
        };
        // Never reinterpret an existing enrollment, invitation or queued job as a new suite.
        ensure!(
            fs::symlink_metadata(root.join(other.database()))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "separate_state_required"
        );
        let path = root.canonicalize()?.join(mode.database());
        let fresh = !path.try_exists()?;
        let db = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::default() | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let file = fs::symlink_metadata(&path)?;
        if file.permissions().mode() & 0o777 != 0o600 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        if fresh && mode == auth::Mode::Native {
            ensure!(
                db.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
                    r.get::<_, bool>(0)
                })?,
                "fresh_native_state_required"
            );
            db.pragma_update(None, "user_version", 3)?;
        }
        Self::check_version(&db, mode)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS scope(id INTEGER PRIMARY KEY CHECK(id=1),org TEXT,dept TEXT);
 CREATE TABLE IF NOT EXISTS devices(pin TEXT PRIMARY KEY,rev INTEGER,body BLOB);
 CREATE TABLE IF NOT EXISTS fleet_v1(pin TEXT PRIMARY KEY,rev INTEGER,body BLOB) WITHOUT ROWID;
 CREATE TRIGGER IF NOT EXISTS fleet_invalidate AFTER UPDATE ON devices BEGIN DELETE FROM fleet_v1 WHERE pin=OLD.pin; END;
 CREATE TRIGGER IF NOT EXISTS fleet_remove AFTER DELETE ON devices BEGIN DELETE FROM fleet_v1 WHERE pin=OLD.pin; END;
 CREATE TABLE IF NOT EXISTS invites(cn TEXT PRIMARY KEY,until INTEGER,body BLOB);
 CREATE TABLE IF NOT EXISTS nonces(actor TEXT,nonce TEXT,until INTEGER,PRIMARY KEY(actor,nonce));
 CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(until);
 CREATE TABLE IF NOT EXISTS admission_clock(id INTEGER PRIMARY KEY CHECK(id=1),at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,op TEXT,pin TEXT,rev INTEGER,detail TEXT);
 CREATE TABLE IF NOT EXISTS pushes(pin TEXT PRIMARY KEY,ready INTEGER,tries INTEGER);")?;
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM scope)", [], |r| {
            r.get::<_, bool>(0)
        })? {
            db.execute(
                "INSERT INTO scope SELECT 1,?1,?2 WHERE NOT EXISTS(SELECT 1 FROM scope)",
                params![org, department],
            )?;
        }
        Self::check_scope(&db, &org, &department)?;
        Ok(Self {
            db,
            mode,
            identity: (file.dev(), file.ino()),
            actor: "device".into(),
            operation: "checkin".into(),
            org,
            department,
        })
    }
    fn check_version(db: &Connection, mode: auth::Mode) -> Result<()> {
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            matches!(
                (mode, version),
                (auth::Mode::Existing, 0) | (auth::Mode::Native, 3)
            ),
            "state_version_mismatch"
        );
        Ok(())
    }
    fn check_scope(db: &Connection, org: &str, department: &str) -> Result<()> {
        ensure!(
            db.prepare_cached("SELECT org=?1 AND dept=?2 FROM scope")?
                .query_row(params![org, department], |r| r.get::<_, bool>(0))?,
            "access.json: organization/department differ from mdm.db"
        );
        Ok(())
    }
    pub fn audit(&self, c: &Connection, pin: &str, rev: u64, detail: &str) -> Result<()> {
        c.prepare_cached("INSERT INTO audit(at,actor,op,pin,rev,detail) VALUES(?,?,?,?,?,?)")?
            .execute(params![
                now()? as i64,
                self.actor,
                self.operation,
                pin,
                rev as i64,
                detail
            ])?;
        Ok(())
    }
    pub fn history(&self, r: &Value) -> Result<Value> {
        let after = r.get("after").map_or(Ok(0), |v| {
            v.as_i64()
                .filter(|n| *n >= 0)
                .context("after: integer >=0 required")
        })?;
        let mut q = self.db.prepare(
            "SELECT seq,at,actor,op,pin,rev,detail FROM audit WHERE seq>? ORDER BY seq LIMIT 256",
        )?;
        let rows = q
            .query_map([after], |r| {
                Ok(json!([
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?
                ]))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let cursor = rows.last().and_then(|v| v[0].as_i64()).unwrap_or(after);
        Ok(
            json!({"columns":["seq","at","actor","op","pin","revision","detail"],"rows":rows,"_links":{"next":{"op":"audit","after":cursor}}}),
        )
    }
    pub fn load(&self, pin: &str) -> Result<Option<Device>> {
        ensure!(valid_pin(pin), "pin: 64 lowercase hex required");
        let mut q = self
            .db
            .prepare_cached("SELECT body FROM devices WHERE pin=?")?;
        let mut rows = q.query([pin])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(row.get_ref(0)?.as_blob()?)?))
    }
    pub(crate) fn write(&self, c: &Connection, pin: &str, d: &Device, detail: &str) -> Result<()> {
        ensure!(valid_pin(pin), "pin: 64 lowercase hex required");
        let raw = serde_json::to_vec(d)?;
        if d.revision == 1 {
            c.execute("INSERT INTO devices VALUES(?,1,?)", params![pin, raw])
                .context("pin: existing or revoked")?;
        } else {
            ensure!(
                c.prepare_cached("UPDATE devices SET rev=?,body=? WHERE pin=? AND rev=?")?
                    .execute(params![d.revision as i64, raw, pin, d.revision as i64 - 1])?
                    == 1,
                "revision: conflict"
            );
        }
        if raw.len() >= fleet::MIN_BYTES {
            fleet::Snapshot::from(d).save(c, pin)?;
        }
        if d.queue.is_empty() {
            c.execute("DELETE FROM pushes WHERE pin=?", [pin])?;
        }
        self.audit(c, pin, d.revision, detail)
    }
    pub fn rotate(&self, pin: &str, r: &Value) -> Result<Value> {
        let next = field(r, "next_pin")?;
        let mut old = self.load(pin)?.context("pin: unknown")?;
        ensure!(
            old.phase == "active" && old.expires > now()?,
            "pin: device not active or expired"
        );
        let new = enrollment(
            &json!({"udid":old.udid,"topic":old.topic,"origin":old.origin,"expires":r["expires"]}),
        )?;
        old.close();
        old.revision += 1;
        let tx = self.db.unchecked_transaction()?;
        self.write(&tx, pin, &old, "revoked")?;
        self.write(&tx, next, &new, "replacement")?;
        tx.commit()?;
        Ok(
            json!({"changed":true,"phase":new.phase,"_links":{"observe":{"op":"observe","pin":next}}}),
        )
    }
    pub fn invite(&self, r: &Value) -> Result<Value> {
        let d = enrollment(r)?;
        let cn = format!("wtn-{}", id());
        let mut profile = if self.mode == auth::Mode::Existing {
            let mut input = r.clone();
            input["subject"] = json!(cn);
            profile::generate(&input, self.mode)?
        } else {
            ensure!(
                r.get("scep").is_none() && r.get("challenge").is_none(),
                "external_identity_required"
            );
            json!({"certificate":{"algorithm":auth::ALGORITHM,"issuer":"external",
                "common_name":cn,"usage":"clientAuth","transport":transport::SUITE}})
        };
        let until = d.expires.min(now()? + 600);
        let tx = self.db.unchecked_transaction()?;
        tx.execute("DELETE FROM invites WHERE until<=?", [now()? as i64])?;
        tx.execute(
            "INSERT INTO invites VALUES(?,?,?)",
            params![cn, until as i64, serde_json::to_vec(&d)?],
        )?;
        self.audit(&tx, "", 0, &cn)?;
        tx.commit()?;
        profile["_links"] = json!({"next":{"op":"audit"}});
        profile["subject"] = json!(cn);
        profile["until"] = json!(until);
        Ok(profile)
    }
    pub fn accept(&self, pin: &str, cn: &str, p: &Dictionary, cert_expires: u64) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        let raw: Vec<u8> = tx.query_row(
            "DELETE FROM invites WHERE cn=? AND until>? RETURNING body",
            params![cn, now()? as i64],
            |r| r.get(0),
        )?;
        let mut d: Device = serde_json::from_slice(&raw)?;
        ensure!(
            text(p, "MessageType")? == "Authenticate" && text(p, "UDID")? == d.udid,
            "invalid enrollment"
        );
        d.expires = d.expires.min(cert_expires);
        d.checkin(p)?;
        self.write(&tx, pin, &d, cn)?;
        tx.commit()?;
        Ok(())
    }
}
pub fn state(
    store: &Store,
    pin: &str,
    action: impl FnOnce(&mut Device) -> Result<Value>,
    create: Option<&Value>,
) -> Result<Value> {
    if let Some(r) = create {
        let d = enrollment(r)?;
        let tx = store.db.unchecked_transaction()?;
        store.write(&tx, pin, &d, "enrolled")?;
        tx.commit()?;
        return Ok(json!({"phase":"enrolled","_links":{"observe":{"op":"observe","pin":pin}}}));
    }
    let mut d = store.load(pin)?.context("pin: unknown")?;
    let mut result = action(&mut d)?;
    if result["changed"] == true {
        d.revision += 1;
        let tx = store.db.unchecked_transaction()?;
        store.write(&tx, pin, &d, result["detail"].as_str().unwrap_or(&d.phase))?;
        if store.operation == "push" {
            tx.execute(
                "INSERT OR IGNORE INTO pushes VALUES(?,?,0)",
                params![pin, now()? as i64],
            )?;
        }
        tx.commit()?;
    }
    result["revision"] = json!(d.revision);
    Ok(result)
}

#[test]
fn state_cannot_change_version_by_renaming() -> Result<()> {
    for (from, to) in [
        (auth::Mode::Existing, auth::Mode::Native),
        (auth::Mode::Native, auth::Mode::Existing),
    ] {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let open = |mode| {
            let mut config = json!({"organization":"org","department":"eng"});
            if mode == auth::Mode::Native {
                config["version"] = json!(auth::DOMAIN);
            }
            Store::open_database(dir.path(), &config)
        };
        drop(open(from)?);
        assert!(open(to).is_err());
        let old = dir.path().join(from.database());
        let new = dir.path().join(to.database());
        fs::rename(&old, &new)?;
        assert!(open(to).is_err());
        fs::rename(new, old)?;
        drop(open(from)?);
    }
    Ok(())
}

#[test]
fn database_permissions_and_symlink_rejection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    fs::write(
        root.join("access.json"),
        br#"{"organization":"org","department":"eng"}"#,
    )?;
    let path = root.join("mdm.db");
    let other = root.join("other");
    fs::write(&other, b"unrelated")?;
    fs::set_permissions(&other, fs::Permissions::from_mode(0o640))?;
    std::os::unix::fs::symlink(&other, &path)?;
    assert!(Store::open(root).is_err());
    assert_eq!(fs::metadata(&other)?.permissions().mode() & 0o777, 0o640);
    assert_eq!(fs::read(&other)?, b"unrelated");
    fs::remove_file(&path)?;
    drop(Store::open(root)?);
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    drop(Store::open(root)?);
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn reused_store_rechecks_scope_and_file_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    fs::write(
        root.join("access.json"),
        br#"{"organization":"org","department":"eng"}"#,
    )?;
    let store = Store::open(root)?;
    store.revalidate(root)?;
    store.db.execute("UPDATE scope SET dept='other'", [])?;
    assert!(store.revalidate(root).is_err());
    store.db.execute("UPDATE scope SET dept='eng'", [])?;
    store.revalidate(root)?;
    let other = tempfile::tempdir()?;
    fs::set_permissions(other.path(), fs::Permissions::from_mode(0o700))?;
    fs::write(
        other.path().join("access.json"),
        fs::read(root.join("access.json"))?,
    )?;
    drop(Store::open(other.path())?);
    assert!(store.revalidate(other.path()).is_err());
    Ok(())
}
