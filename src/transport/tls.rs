use super::*;
use rustls::{
    SignatureScheme,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::UnixTime,
    sign::{CertifiedKey, SingleCertAndKey},
};

pub const KX: &str = "secp384r1MLKEM1024";
pub const SUITE: &str = "TLS1.3/secp384r1MLKEM1024/ML-DSA-87";

fn provider() -> Arc<CryptoProvider> {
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

pub(super) fn server(root: &Path, mode: auth::Mode) -> Result<(Arc<ServerConfig>, u64)> {
    let mut trust = RootCertStore::empty();
    let mut until = u64::MAX;
    for ca in certs(root, "ca.pem")? {
        if mode == auth::Mode::Native {
            until = until.min(validity(&ca, true)?);
        }
        trust.add(ca)?;
    }
    let chain = certs(root, "server.pem")?;
    let crypto = match mode {
        auth::Mode::Native => {
            until = until.min(validity(&chain[0], false)?);
            let crypto = provider();
            webpki::EndEntityCert::try_from(&chain[0])?
                .verify_for_usage(
                    crypto.signature_verification_algorithms.all,
                    &trust.roots,
                    &chain[1..],
                    UnixTime::now(),
                    webpki::KeyUsage::server_auth(),
                    None,
                    None,
                )
                .context("untrusted_server_chain")?;
            crypto
        }
        auth::Mode::Existing => {
            // Existing public server certificates need not share the SCEP client CA.
            let (_, leaf) = x509_parser::parse_x509_certificate(&chain[0])
                .map_err(|_| anyhow::anyhow!("invalid_certificate"))?;
            ensure!(leaf.validity().is_valid(), "expired_server_certificate");
            until = leaf.validity().not_after.timestamp().try_into()?;
            Arc::new(aws_lc_rs::default_provider())
        }
    };
    let key = PrivateKeyDer::from_pem_file(checked(root, "server.key", 0o077)?)?;
    let signing = CertifiedKey::from_der(chain, key, &crypto)?;
    signing.keys_match()?;
    ensure!(
        mode == auth::Mode::Existing
            || signing
                .key
                .choose_scheme(&[SignatureScheme::ML_DSA_87])
                .is_some(),
        "ml_dsa_87_server_required"
    );
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(trust), crypto.clone()).build()?;
    let mut tls = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(signing)));
    tls.send_tls13_tickets = 0;
    Ok((Arc::new(tls), until))
}

pub(super) fn existing_push(root: &Path) -> Result<reqwest::Identity> {
    ensure!(
        fs::symlink_metadata(root.join("apns-ca.pem"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "unexpected_native_push_root"
    );
    let mut pem = fs::read(checked(root, "apns.pem", 0o022)?)?;
    pem.push(b'\n');
    pem.extend(fs::read(checked(root, "apns.key", 0o077)?)?);
    Ok(reqwest::Identity::from_pem(&pem)?)
}

// APNs carries a wakeup only. Its external PKI is separate from device admission.
pub(super) fn push(root: &Path) -> Result<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    for ca in certs(root, "apns-ca.pem")? {
        roots.add(ca)?;
    }
    let mut crypto = aws_lc_rs::default_provider();
    crypto.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    let certs = certs(root, "apns.pem")?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&certs[0])
        .map_err(|_| anyhow::anyhow!("invalid_apns_certificate"))?;
    ensure!(leaf.validity().is_valid(), "expired_apns_certificate");
    let key = PrivateKeyDer::from_pem_file(checked(root, "apns.key", 0o077)?)?;
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    client.alpn_protocols = vec![b"h2".to_vec()];
    Ok(client)
}
