use super::*;

pub(super) fn boundaries(fx: &Fx, cfg: &Value, request: &Value) {
    let original = fs::read(fx.access()).unwrap();
    let mut old = cfg.clone();
    old["agents"]["test"]
        .as_object_mut()
        .unwrap()
        .remove("algorithm");
    old["agents"]["test"]["public_key"] = json!("00".repeat(32));
    fs::write(fx.access(), old.to_string()).unwrap();
    let denied = fx.execute(request, false);
    assert!(
        denied["error"]
            .as_str()
            .unwrap()
            .contains("pqc_activation_required")
    );
    for suite in ["Ed25519", "ML-DSA-44", "ML-DSA-65+Ed25519"] {
        let mut wrong = cfg.clone();
        wrong["agents"]["test"]["algorithm"] = json!(suite);
        fs::write(fx.access(), wrong.to_string()).unwrap();
        fx.execute(request, false);
    }
    let mut short = cfg.clone();
    short["agents"]["test"]["public_key"] = json!("00".repeat(32));
    fs::write(fx.access(), short.to_string()).unwrap();
    fx.execute(request, false);
    fs::write(fx.access(), original).unwrap();
    for altered in [
        json!({"domain":"wtn-mdm/v1"}),
        json!({"algorithm":"Ed25519"}),
        json!({"domain":"wtn.native.ml-dsa-65.1"}),
    ] {
        let payload: Value = serde_json::from_str(request["payload"].as_str().unwrap()).unwrap();
        fx.execute(&fx.sign_raw(merge(payload, altered).to_string()), false);
    }
    for change in [
        json!({"algorithm":"Ed25519"}),
        json!({"signature":"00".repeat(64)}),
        json!({"signature":"00".repeat(3309)}),
        json!({"signature":request["signature"].as_str().unwrap().to_ascii_uppercase()}),
    ] {
        fx.execute(&merge(request.clone(), change), false);
    }
}
