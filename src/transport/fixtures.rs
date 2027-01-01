use super::*;
pub(super) fn fixture(scheme: &'static rcgen::SignatureAlgorithm) -> Result<tempfile::TempDir> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, KeyPair};
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let pem = |name: &str, label: &str, data: &[u8]| -> Result<()> {
        let text = STANDARD.encode(data);
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in text.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line)?);
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        let path = dir.path().join(name);
        fs::write(&path, out)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    let mut ca = CertificateParams::new(Vec::new())?;
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "fixture");
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate_for(scheme)?)?;
    pem("ca.pem", "CERTIFICATE", ca.der())?;
    for (name, usage) in [
        ("server", ExtendedKeyUsagePurpose::ServerAuth),
        ("apns", ExtendedKeyUsagePurpose::ClientAuth),
    ] {
        let mut cert = CertificateParams::new(vec!["127.0.0.1".into()])?;
        cert.distinguished_name
            .push(rcgen::DnType::CommonName, name);
        cert.extended_key_usages = vec![usage];
        let key = KeyPair::generate_for(scheme)?;
        let leaf = cert.signed_by(&key, &ca)?;
        pem(&format!("{name}.pem"), "CERTIFICATE", leaf.der())?;
        pem(&format!("{name}.key"), "PRIVATE KEY", &key.serialize_der())?;
    }
    Ok(dir)
}

#[test]
fn native_only() -> Result<()> {
    for scheme in [&rcgen::PKCS_RSA_SHA256, &rcgen::PKCS_ML_DSA_65] {
        let dir = fixture(scheme)?;
        let root = dir.path();
        fs::copy(root.join("ca.pem"), root.join("apns-ca.pem"))?;
        assert!(tls::server(root).is_err());
        assert!(client(root).is_err());
    }
    Ok(())
}
