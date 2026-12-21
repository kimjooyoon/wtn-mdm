use super::*;
use std::collections::HashSet;

pub const LIMIT: usize = 256;

fn inspect(d: &mut Device, refresh: bool, t: u64) -> Result<Value> {
    let mut changed = false;
    let mut status = if d.phase != "active" {
        "inactive"
    } else if d.expires <= t {
        "expired"
    } else if d.posture_until > t {
        "current"
    } else if d.queue.iter().any(|j| j.request == "SecurityInfo") {
        "pending"
    } else if d.queue.len() >= 32 {
        "full"
    } else if d
        .results
        .iter()
        .rev()
        .find(|r| r["request"] == "SecurityInfo")
        .and_then(|r| r["at"].as_u64())
        .is_some_and(|at| t.saturating_sub(at) < 900)
    {
        "cooldown"
    } else {
        "stale"
    };
    if refresh && status == "stale" {
        let job = command(d, &json!({"request":"SecurityInfo"}))?;
        d.queue.push(job);
        changed = true;
        status = "pending";
    }
    Ok(
        json!({"changed":changed,"status":status,"phase":d.phase,"expires":d.expires,"posture_until":d.posture_until,"queued":d.queue.len()}),
    )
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
    for p in pins {
        let pin = p.as_str().unwrap();
        match state(root, pin, |d| inspect(d, refresh, now()?), None) {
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
    assert_eq!(inspect(&mut d, true, t)?["status"], "current");
    d.results
        .push(json!({"request":"SecurityInfo","status":"Error","at":t}));
    assert_eq!(inspect(&mut d, true, t + 899)?["status"], "cooldown");
    assert_eq!(inspect(&mut d, true, t + 900)?["changed"], true);
    d.queue.clear();
    for _ in 0..32 {
        d.queue
            .push(command(&d, &json!({"request":"DeviceInformation"}))?);
    }
    assert_eq!(inspect(&mut d, true, t + 901)?["status"], "full");
    assert_eq!(inspect(&mut d, true, t + 3600)?["status"], "expired");
    assert_eq!(d.queue.len(), 32);
    Ok(())
}
