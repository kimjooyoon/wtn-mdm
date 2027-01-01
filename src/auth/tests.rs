use super::*;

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
        br#"{"version":"wtn-mdm/v3","organization":"org","department":"eng"}"#,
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
