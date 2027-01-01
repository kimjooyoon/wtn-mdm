use super::*;
use aws_lc_rs::signature::{ML_DSA_87, ParsedPublicKey};

pub const DOMAIN: &str = "wtn-mdm/v3";
pub const ALGORITHM: &str = "ML-DSA-87";
pub const KEY: usize = 2592;
pub const SIGNATURE: usize = 4627;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Native,
}

impl Mode {
    pub fn configured(cfg: &Value) -> Result<Self> {
        ensure!(cfg["version"] == DOMAIN, "invalid_policy_version");
        Ok(Self::Native)
    }

    pub fn database(self) -> &'static str {
        "mdm-v3.db"
    }

    pub fn transport(self) -> &'static str {
        transport::SUITE
    }
}

fn decode(name: &str, value: &Value, len: usize) -> Result<Vec<u8>> {
    let s = value.as_str().context(name.to_owned())?;
    ensure!(
        s.len() == 2 * len
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{name}: {} lowercase hex chars required",
        len * 2
    );
    let mut out = vec![0; len];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

fn authority(policy: &Value) -> Result<ParsedPublicKey> {
    ensure!(
        policy["algorithm"] == ALGORITHM && policy["domain"] == DOMAIN,
        "pqc_activation_required"
    );
    let key = decode("public_key", &policy["public_key"], KEY)?;
    ensure!(key.iter().any(|&b| b != 0), "public_key: zero");
    ParsedPublicKey::new(&ML_DSA_87, key).map_err(|_| anyhow::anyhow!("invalid_agent_key"))
}

pub(super) fn ready(cfg: &Value, t: u64) -> Result<Mode> {
    let mode = Mode::configured(cfg)?;
    let agents = cfg["agents"]
        .as_object()
        .context("pqc_activation_required")?;
    let mut active = false;
    for (name, policy) in agents {
        ensure!((1..=512).contains(&name.len()), "invalid_agent_name");
        authority(policy)?;
        let expires = policy["expires"].as_u64().context("missing_agent_expiry")?;
        let ops = policy["operations"]
            .as_array()
            .context("missing_agent_operations")?;
        let commands = policy["commands"]
            .as_array()
            .context("missing_agent_commands")?;
        ensure!(
            ops.iter().chain(commands).all(Value::is_string),
            "invalid_agent_permissions"
        );
        active |= expires > t
            && ops.iter().any(|op| match op.as_str() {
                Some("queue") => commands.iter().any(|c| {
                    matches!(
                        c.as_str(),
                        Some(
                            "DeviceInformation"
                                | "SecurityInfo"
                                | "InstallProfile"
                                | "RemoveProfile"
                                | "InstallApplication"
                        )
                    )
                }),
                Some("refresh_posture") => commands.iter().any(|c| c == "SecurityInfo"),
                Some(
                    "enroll" | "invite" | "observe" | "push" | "audit" | "rotate" | "revoke"
                    | "fleet" | "profile",
                ) => true,
                _ => false,
            });
    }
    ensure!(active, "pqc_activation_required");
    Ok(mode)
}

pub(super) fn verify(policy: &Value, envelope: &Value, r: &Value, raw: &str) -> Result<()> {
    let key = authority(policy)?;
    ensure!(
        r["domain"] == DOMAIN && r["algorithm"] == ALGORITHM,
        "request: suite"
    );
    ensure!(
        envelope.as_object().is_some_and(|o| o.len() == 2),
        "envelope: payload and signature only"
    );
    let signature = decode("signature", &envelope["signature"], SIGNATURE)?;
    key.verify_sig(raw.as_bytes(), &signature)
        .map_err(|_| anyhow::anyhow!("signature: verification failed"))
}
