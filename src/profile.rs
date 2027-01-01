use super::*;

pub fn generate(r: &Value, mode: auth::Mode) -> Result<Value> {
    let origin = https("origin", field(r, "origin")?)?
        .origin()
        .ascii_serialization();
    let topic = field(r, "topic")?;
    ensure!(
        topic.starts_with("com.apple.mgmt.")
            && topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
        "topic: com.apple.mgmt.[A-Za-z0-9.-]* required"
    );
    let scep = https("scep", field(r, "scep")?)?;
    let challenge = field(r, "challenge")?;
    let key = id();
    let mut identity = plist!({
    "PayloadType":"com.apple.security.scep","PayloadIdentifier":"io.wtn.enrollment.identity","PayloadUUID":key.clone(),"PayloadVersion":1,
    "PayloadContent":{"URL":scep.as_str(),"Challenge":challenge,"Key Type":"RSA","Keysize":2048,"Key Usage":5,"KeyIsExtractable":false}
    });
    if let Some(subject) = r["subject"].as_str() {
        identity
            .as_dictionary_mut()
            .unwrap()
            .get_mut("PayloadContent")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("Subject".into(), plist!([[["CN", subject]]]));
    }
    let mdm = plist!({
    "PayloadType":"com.apple.mdm","PayloadIdentifier":"io.wtn.enrollment.service","PayloadUUID":id(),"PayloadVersion":1,
    "IdentityCertificateUUID":key,"ServerURL":format!("{origin}/mdm"),"CheckInURL":format!("{origin}/checkin"),
    "CheckOutWhenRemoved":true,"Topic":topic,"AccessRights":(1|2|16|1024|4096)
    });
    let profile = plist!({"PayloadType":"Configuration","PayloadScope":"System","PayloadIdentifier":"io.wtn.enrollment","PayloadVersion":1,"PayloadUUID":id(),"PayloadDisplayName":"WTN MDM","PayloadContent":[identity,mdm]});
    let mut output = json!({"mobileconfig":xml(&profile)?,"signed":false,"sensitive":true});
    if mode == auth::Mode::Existing {
        output["_links"] = json!({"next":{"op":"enroll","topic":topic,"origin":origin,"required":["pin","udid","expires"]}});
    } else {
        output["offline_only"] = json!(true);
        output["compatible_with_serve"] = json!(false);
        output["identity"] = json!("RSA-2048");
    }
    Ok(output)
}
#[test]
fn minimal_rights() -> Result<()> {
    let p = generate(
        &json!({"origin":"https://mdm.example.org","scep":"https://ca.example.org","challenge":"fixture","topic":"com.apple.mgmt.External.test"}),
        auth::Mode::Existing,
    )?;
    let data = Plist::from_reader_xml(p["mobileconfig"].as_str().unwrap().as_bytes())?;
    let items = data.as_dictionary().unwrap()["PayloadContent"]
        .as_array()
        .unwrap();
    let mdm = items[1].as_dictionary().unwrap();
    assert_eq!(
        mdm["IdentityCertificateUUID"],
        items[0].as_dictionary().unwrap()["PayloadUUID"]
    );
    assert_eq!(mdm["AccessRights"].as_unsigned_integer().unwrap() & 12, 0);
    Ok(())
}
