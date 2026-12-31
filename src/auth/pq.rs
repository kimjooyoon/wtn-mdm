use super::*;
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};

pub const DOMAIN: &str = "wtn-mdm/v2";
pub const ALGORITHM: &str = "ML-DSA-65";
pub const KEY: usize = 1952;
pub const SIGNATURE: usize = 3309;

fn decode<const N: usize>(name: &str, value: &Value) -> Result<[u8; N]> {
    let s = value.as_str().context(name.to_owned())?;
    ensure!(
        s.len() == 2 * N
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{name}: {} lowercase hex chars required",
        N * 2
    );
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

pub(super) fn verify(policy: &Value, envelope: &Value, r: &Value, raw: &str) -> Result<()> {
    ensure!(policy["algorithm"] == ALGORITHM, "pqc_activation_required");
    ensure!(
        r["domain"] == DOMAIN && r["algorithm"] == ALGORITHM,
        "request: suite"
    );
    ensure!(
        envelope.as_object().is_some_and(|o| o.len() == 2),
        "envelope: payload and signature only"
    );
    let key = decode::<KEY>("public_key", &policy["public_key"])?;
    ensure!(key.iter().any(|&b| b != 0), "public_key: zero");
    let signature = decode::<SIGNATURE>("signature", &envelope["signature"])?;
    UnparsedPublicKey::new(&ML_DSA_65, key)
        .verify(raw.as_bytes(), &signature)
        .map_err(|_| anyhow::anyhow!("signature: verification failed"))
}
