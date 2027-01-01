use super::*;
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

// Opt in with WTN_INTEGRATION pointing at a locally built wtn-vpn.
pub(super) struct Controller {
    binary: PathBuf,
    home: PathBuf,
    signer: tempfile::TempDir,
    desired: Value,
    pending: Value,
}

impl Controller {
    fn call(&self, request: &Value, success: bool) -> Value {
        let mut child = Command::new(&self.binary)
            .arg("control")
            .arg(&self.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), request).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(i32::from(!success)),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(if success { &out.stdout } else { &out.stderr }).unwrap()
    }

    fn openssl(&self, args: &str) -> Vec<u8> {
        let out = Command::new("openssl")
            .args(args.split_whitespace())
            .current_dir(self.signer.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "openssl {args}");
        out.stdout
    }

    fn new_key(&self, name: &str) -> Vec<u8> {
        self.openssl(&format!("genpkey -algorithm ML-DSA-87 -out {name}.pem"));
        let der = self.openssl(&format!("pkey -in {name}.pem -pubout -outform DER"));
        let (rest, info) = SubjectPublicKeyInfo::from_der(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(info.subject_public_key.data.len(), 2592);
        info.subject_public_key.data.to_vec()
    }

    fn signature(&self, plan: &Value, name: &str) -> String {
        assert_eq!(plan["version"], "wtn-vpn/v3");
        assert_eq!(plan["algorithm"], "ML-DSA-87");
        assert_eq!(plan["kx"], "secp384r1MLKEM1024");
        let message = plan["message"].as_str().unwrap().as_bytes();
        assert_eq!(plan["plan"], hex(&Sha256::digest(message)));
        fs::write(self.signer.path().join("message"), message).unwrap();
        let sig = self.openssl(&format!(
            "pkeyutl -sign -rawin -inkey {name}.pem -in message"
        ));
        assert_eq!(sig.len(), 4627);
        hex(&sig)
    }

    fn signed(&self) -> Value {
        let plan = self.call(&json!({"op":"plan","desired":self.desired}), true);
        merge(
            plan["_links"]["next"].clone(),
            json!({"signature":self.signature(&plan, "fixture")}),
        )
    }

    fn fixture(fx: &Fx, pin: &str, binary: PathBuf) -> Self {
        let home = fx.root.path().to_owned();
        chmod(&home, 0o700);
        let identity = |name| {
            let out = Command::new(&binary)
                .current_dir(&home)
                .args(["identity", name])
                .output()
                .unwrap();
            assert!(out.status.success());
            let identity = serde_json::from_slice::<Value>(&out.stdout).unwrap();
            if !fx.existing {
                assert_eq!(identity["authentication"], "ML-DSA-87");
            }
            identity["peer"].clone()
        };
        let device = identity("client");
        let peer = identity("server");
        let binding = home.join("bindings.json");
        let data = json!({"organization":"mdm.org","devices":{(device.as_str().unwrap()):{
            "device_id":pin,"user_id":"agent","department":"eng"}}});
        fs::write(&binding, data.to_string()).unwrap();
        chmod(&binding, 0o600);
        let t = now();
        let desired = json!({"organization":"mdm.org","revision":1,"issued_at":t,"expires_at":t+120,
            "reason":"test","attempt_limit":2,"grants":[{"device":device,"department":"eng",
            "local":"10.0.0.2","remote":"10.0.0.1","endpoint":"192.0.2.1:443",
            "peer_sha256":peer,"tcp":[443],"udp":[]}]});
        let c = Self {
            binary,
            home,
            desired,
            signer: tempfile::tempdir().unwrap(),
            pending: Value::Null,
        };
        chmod(c.signer.path(), 0o700);
        assert_eq!(
            c.call(&json!({"op":"observe"}), false)["error"],
            "pqc_enrollment_required"
        );
        c
    }

    pub(super) fn existing(fx: &Fx, pin: &str) {
        use aws_lc_rs::signature::ML_DSA_65_SIGNING;
        let Some(old) = std::env::var_os("WTN_VPN_V2") else {
            return;
        };
        let old = fs::canonicalize(old).unwrap();
        let current = fs::canonicalize(std::env::var_os("WTN_INTEGRATION").unwrap()).unwrap();
        let mut c = Self::fixture(fx, pin, old.clone());
        c.binary = current.clone();
        let native = c.home.join("controller.ml87.pub");
        fs::write(&native, c.new_key("native")).unwrap();
        let plan = json!({"op":"plan","desired":c.desired});
        assert_eq!(c.call(&plan, false)["error"], "mdm_suite_mismatch");
        let log = c.home.join("policy.lines");
        assert!(!log.exists());
        fs::remove_file(native).unwrap();

        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        fs::write(
            c.home.join("controller.ml65.pub"),
            key.public_key().as_ref(),
        )
        .unwrap();
        let mut previous = Vec::new();
        c.binary = old;
        for revision in 1..=2 {
            c.desired["revision"] = json!(revision);
            let plan = c.call(&json!({"op":"plan","desired":c.desired}), true);
            assert_eq!(plan["algorithm"], "ML-DSA-65");
            let message = plan["message"].as_str().unwrap();
            let fields: Value = serde_json::from_str(message).unwrap();
            assert_eq!(fields[0], "wtn-vpn/v2");
            assert_eq!(fields.as_array().unwrap().len(), 4);
            let mut sig = vec![0; 3309];
            assert_eq!(key.sign(message.as_bytes(), &mut sig).unwrap(), sig.len());
            let apply = merge(
                plan["_links"]["next"].clone(),
                json!({"signature":hex(&sig)}),
            );
            assert_eq!(c.call(&apply, true)["revision"], revision);
            let bytes = fs::read(&log).unwrap();
            assert!(bytes.starts_with(&previous) && bytes.len() > previous.len());
            previous = bytes;
        }
        let head = c.call(&json!({"op":"observe"}), true);
        assert_eq!(head["desired"]["revision"], 2);
        assert_eq!(head["live"], true);
        c.binary = current;
        let frozen = c.call(&json!({"op":"observe"}), true);
        assert_eq!(frozen["desired"], head["desired"]);
        assert_eq!(frozen["historical"], true);
        assert_eq!(frozen["live"], false);
        c.desired["revision"] = json!(3);
        for op in ["apply", "plan", "recover", "rotate"] {
            assert_eq!(
                c.call(&json!({"op":op,"desired":c.desired}), false)["error"],
                "historical_only"
            );
        }
        assert_eq!(fs::read(log).unwrap(), previous);
    }

    pub(super) fn enroll(fx: &Fx, pin: &str) -> Option<Self> {
        let binary = fs::canonicalize(std::env::var_os("WTN_INTEGRATION")?).unwrap();
        let mut c = Self::fixture(fx, pin, binary.clone());
        if let Some(old) = std::env::var_os("WTN_VPN_V2") {
            let key = PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_65_SIGNING).unwrap();
            let path = c.home.join("controller.ml65.pub");
            fs::write(&path, key.public_key().as_ref()).unwrap();
            let plan = json!({"op":"plan","desired":c.desired});
            assert_eq!(c.call(&plan, false)["error"], "historical_only");
            c.binary = fs::canonicalize(old).unwrap();
            c.call(&plan, false);
            assert!(!c.home.join("policy.lines").exists());
            fs::remove_file(path).unwrap();
            c.binary = binary;
        }
        let public = c.new_key("fixture");
        let path = c.home.join("controller.ml87.pub");
        fs::write(&path, public).unwrap();
        chmod(&path, 0o600);
        let apply = c.signed();
        assert_eq!(apply["op"], "apply");
        assert_eq!(c.call(&apply, true)["revision"], 1);
        assert_eq!(c.call(&json!({"op":"observe"}), true)["live"], true);
        c.desired["revision"] = json!(2);
        c.pending = c.signed();
        Some(c)
    }

    pub(super) fn recover(mut self) {
        let plan = json!({"op":"plan","desired":self.desired});
        for request in [&plan, &self.pending] {
            assert_eq!(
                self.call(request, false)["error"],
                "fresh_wtn_mdm_security_report_required"
            );
        }
        self.desired["grants"] = json!([]);
        let recover = self.signed();
        assert_eq!(recover["op"], "recover");
        assert_eq!(self.call(&recover, true)["revision"], 2);
        assert_eq!(self.call(&json!({"op":"observe"}), true)["live"], false);
        self.desired["revision"] = json!(3);
        let next = self.new_key("replacement");
        let plan = self.call(
            &json!({"op":"plan","desired":self.desired,
            "next_public_key":hex(&next)}),
            true,
        );
        let mut rotate = plan["_links"]["next"].clone();
        assert_eq!(rotate["op"], "rotate");
        rotate["signature"] = json!(self.signature(&plan, "fixture"));
        rotate["next_signature"] = json!(self.signature(&plan, "replacement"));
        let result = self.call(&rotate, true);
        assert_eq!(result["authority_sha256"], hex(&Sha256::digest(next)));
        assert_eq!(self.call(&rotate, true)["changed"], false);
        self.desired["revision"] = json!(4);
        let plan = self.call(&json!({"op":"plan","desired":self.desired}), true);
        let mut request = plan["_links"]["next"].clone();
        request["signature"] = json!(self.signature(&plan, "fixture"));
        assert_eq!(
            self.call(&request, false)["error"],
            "invalid_policy_signature"
        );
        request["signature"] = json!(self.signature(&plan, "replacement"));
        assert_eq!(self.call(&request, true)["revision"], 4);
    }
}
