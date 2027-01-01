use super::*;
use rustls::{
    SignatureScheme,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::UnixTime,
    sign::{CertifiedKey, SingleCertAndKey},
};

pub const KX: &str = "secp384r1MLKEM1024";
pub const SUITE: &str = "TLS1.3/secp384r1MLKEM1024/ML-DSA-87";

pub(super) fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[webpki::aws_lc_rs::ML_DSA_87],
        mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
    };
    provider.signature_verification_algorithms = SIGNATURES;
    Arc::new(provider)
}

fn checked(root: &Path, name: &str, mask: u32) -> Result<std::path::PathBuf> {
    let path = root.join(name);
    let m = fs::symlink_metadata(&path)?;
    ensure!(
        m.is_file() && m.len() <= MAX as u64 && m.permissions().mode() & mask == 0,
        "unsafe_tls_input: {name}"
    );
    Ok(path)
}

fn certs(root: &Path, name: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(checked(root, name, 0o022)?)?
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "empty_certificate_file: {name}");
    Ok(certs)
}

fn validity(der: &CertificateDer<'_>, root: bool) -> Result<u64> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| anyhow::anyhow!("invalid_certificate"))?;
    ensure!(
        rest.is_empty()
            && cert.validity().is_valid()
            && cert.signature_algorithm == cert.tbs_certificate.signature
            && cert.signature_algorithm == cert.public_key().algorithm,
        "invalid_certificate_or_suite"
    );
    if root {
        ensure!(
            cert.subject() == cert.issuer()
                && cert.is_ca()
                && cert.key_usage()?.is_none_or(|v| v.value.key_cert_sign())
                && cert.signature_value.unused_bits == 0,
            "invalid_device_ca"
        );
        webpki::EndEntityCert::try_from(der)?
            .verify_signature(
                webpki::aws_lc_rs::ML_DSA_87,
                cert.tbs_certificate.as_ref(),
                &cert.signature_value.data,
            )
            .context("ml_dsa_87_device_ca_required")?;
    }
    Ok(cert.validity().not_after.timestamp().try_into()?)
}

fn identity(
    root: &Path,
    purpose: &str,
) -> Result<(Arc<CryptoProvider>, RootCertStore, CertifiedKey, u64)> {
    let (ca_name, cert_name, key_name, usage) = match purpose {
        "device" => (
            "ca.pem",
            "server.pem",
            "server.key",
            webpki::KeyUsage::server_auth(),
        ),
        "push" => (
            "apns-ca.pem",
            "apns.pem",
            "apns.key",
            webpki::KeyUsage::client_auth(),
        ),
        _ => bail!("invalid_identity_scope"),
    };
    let mut trust = RootCertStore::empty();
    let mut until = u64::MAX;
    for ca in certs(root, ca_name)? {
        until = until.min(validity(&ca, true)?);
        trust.add(ca)?;
    }
    let chain = certs(root, cert_name)?;
    for c in &chain {
        until = until.min(validity(c, false)?);
    }
    let crypto = provider();
    webpki::EndEntityCert::try_from(&chain[0])?
        .verify_for_usage(
            crypto.signature_verification_algorithms.all,
            &trust.roots,
            &chain[1..],
            UnixTime::now(),
            usage,
            None,
            None,
        )
        .context("untrusted_identity_chain")?;
    let key = PrivateKeyDer::from_pem_file(checked(root, key_name, 0o077)?)?;
    let signing = CertifiedKey::from_der(chain, key, &crypto)?;
    signing.keys_match()?;
    ensure!(
        signing
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_87])
            .is_some(),
        "ml_dsa_87_identity_required"
    );
    Ok((crypto, trust, signing, until))
}

pub(super) fn server(root: &Path) -> Result<(Arc<ServerConfig>, u64)> {
    let (crypto, trust, signing, until) = identity(root, "device")?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(trust), crypto.clone()).build()?;
    let mut tls = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(signing)));
    tls.send_tls13_tickets = 0;
    Ok((Arc::new(tls), until))
}

pub(super) fn push(root: &Path) -> Result<rustls::ClientConfig> {
    let (crypto, trust, signing, _) = identity(root, "push")?;
    let mut client = rustls::ClientConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(trust)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(signing)));
    client.resumption = rustls::client::Resumption::disabled();
    client.alpn_protocols = vec![b"h2".to_vec()];
    Ok(client)
}
