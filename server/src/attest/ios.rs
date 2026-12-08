//! App Attest (spec 4.2). The root and the clock are inputs so tests can use a private test CA.
//! A CBOR attestation object whose leaf nonce is SHA-256(authenticator data || SHA-256(challenge)), counter 0,
//! production AAGUID; the development one (`appattestdevelop`) only where the app allows it (a dev hub).

use ciborium::Value;
use oyip::sha256;
use rustls_pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};
use x509_parser::prelude::*;

// Apple's App Attestation Root CA, SHA-256 of DER:
// 1CB9823BA28BA6AD2D33A006941DE2AE4F513EF1D4E831B9F7E0FA7B6242C932.
pub(super) const ROOT: &[u8] = include_bytes!("apple-root.der");

fn field<'a>(object: &'a Value, name: &str) -> Result<&'a Value, &'static str> {
    let mut matches = object.as_map().ok_or("format")?.iter().filter(|(k, _)| k.as_text() == Some(name));
    let (_, value) = matches.next().ok_or("format")?;
    matches.next().is_none().then_some(value).ok_or("format")
}

fn cert(bytes: &[u8]) -> Result<X509Certificate<'_>, &'static str> {
    let (rest, cert) = X509Certificate::from_der(bytes).map_err(|_| "chain")?;
    rest.is_empty().then_some(cert).ok_or("chain")
}

/// The attested key's id (SHA-256 of its public key, as the app's `keyId`) if the attestation holds.
pub(super) fn verify(
    mut payload: &[u8],
    client_data_hash: &[u8],
    ids: &[String],
    development: bool,
    root: &[u8],
    now: u64,
) -> Result<[u8; 32], &'static str> {
    let obj: Value = ciborium::de::from_reader_with_recursion_limit(&mut payload, 12).map_err(|_| "format")?;
    if !payload.is_empty() || field(&obj, "fmt")?.as_text() != Some("apple-appattest") {
        return Err("format");
    }
    let stmt = field(&obj, "attStmt")?;
    field(stmt, "receipt")?.as_bytes().ok_or("format")?;
    let [leaf, intermediate] = field(stmt, "x5c")?.as_array().ok_or("format")?.as_slice() else { return Err("chain") };
    let leaf_der = CertificateDer::from(leaf.as_bytes().ok_or("chain")?.as_slice());
    let intermediate = CertificateDer::from(intermediate.as_bytes().ok_or("chain")?.as_slice());
    let root_der = CertificateDer::from(root);
    let time = ASN1Time::from_timestamp((now / 1000) as i64).map_err(|_| "chain")?;
    if !cert(root)?.validity().is_valid_at(time) {
        return Err("chain");
    }
    let leaf_cert = EndEntityCert::try_from(&leaf_der).map_err(|_| "chain")?;
    let anchors = [anchor_from_trusted_cert(&root_der).map_err(|_| "chain")?];
    let intermediates = [intermediate];
    let path = leaf_cert
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_millis(now)),
            // Apple App Attest signing (1.2.840.113635.100.4.24).
            KeyUsage::required_if_present(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x04, 0x18]),
            None,
            None,
        )
        .map_err(|_| "chain")?;
    if path.intermediate_certificates().count() != 1 {
        return Err("chain");
    }

    let leaf = cert(&leaf_der)?;
    let data = field(&obj, "authData")?.as_bytes().ok_or("format")?;
    if data.len() < 87 || data[32] & 0x40 == 0 {
        return Err("format");
    }
    let extension = leaf
        .get_extension_unique(&x509_parser::asn1_rs::oid!(1.2.840 .113635 .100 .8 .2))
        .map_err(|_| "nonce")?
        .ok_or("nonce")?;
    let nonce = sha256(&[data.as_slice(), client_data_hash].concat());
    if extension.value.strip_prefix(&[0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]) != Some(nonce.as_slice()) {
        return Err("nonce");
    }
    let spki = leaf.public_key();
    if spki.algorithm.algorithm != oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        || spki.algorithm.parameters().and_then(|p| p.as_oid().ok()) != Some(oid_registry::OID_EC_P256)
    {
        return Err("credential");
    }
    let point = spki.subject_public_key.data.as_ref();
    if point.len() != 65 || point[0] != 4 || data[53..55] != [0, 32] || data[55..87] != sha256(point) {
        return Err("credential");
    }
    if !ids.iter().any(|id| sha256(id.as_bytes()) == data[..32]) {
        return Err("rp_id");
    }
    if data[33..37] != [0; 4] {
        return Err("counter");
    }
    let key_id = sha256(point);
    match &data[37..53] {
        b"appattest\0\0\0\0\0\0\0" => Ok(key_id),
        b"appattestdevelop" if development => Ok(key_id),
        b"appattestdevelop" => Err("development"),
        _ => Err("aaguid"),
    }
}

/// Attestations as a device makes them, under a private test CA (the hub's tests: no test has Apple's keys).
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair};

    /// A root and an intermediate, as Apple's.
    pub(crate) struct TestCa {
        pub root: Vec<u8>,
        intermediate: Vec<u8>,
        issuer: Issuer<'static, KeyPair>,
    }

    fn ca(name: &str) -> (CertificateParams, KeyPair) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (params, KeyPair::generate().unwrap())
    }

    pub(crate) fn test_ca() -> TestCa {
        let (params, key) = ca("root");
        let root = params.self_signed(&key).unwrap();
        let root_issuer = Issuer::new(params, key);
        let (params, key) = ca("intermediate");
        let intermediate = params.signed_by(&key, &root_issuer).unwrap();
        TestCa {
            root: root.der().to_vec(),
            intermediate: intermediate.der().to_vec(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A device's App Attest key: P-256, as the Secure Enclave's (rcgen's default is P-384 since 0.14.11).
    pub(crate) fn device_key() -> KeyPair {
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    }

    /// `key`'s attestation object for `app_id` over `challenge`, with `aaguid`.
    pub(crate) fn attestation(
        ca: &TestCa,
        key: &KeyPair,
        app_id: &str,
        aaguid: &[u8; 16],
        challenge: &[u8],
    ) -> Vec<u8> {
        let mut auth = sha256(app_id.as_bytes()).to_vec();
        auth.extend([0x40, 0, 0, 0, 0]);
        auth.extend(aaguid);
        auth.extend([0, 32]);
        auth.extend(sha256(key.public_key_raw()));
        let nonce = sha256(&[auth.as_slice(), &sha256(challenge)].concat());
        let mut ext = vec![0x30, 0x24, 0xa1, 0x22, 0x04, 0x20];
        ext.extend(nonce);
        let mut params = CertificateParams::default();
        params.custom_extensions.push(CustomExtension::from_oid_content(&[1, 2, 840, 113635, 100, 8, 2], ext));
        let leaf = params.signed_by(key, &ca.issuer).unwrap();
        let stmt = Value::Map(vec![
            (
                "x5c".into(),
                Value::Array(vec![Value::Bytes(leaf.der().to_vec()), Value::Bytes(ca.intermediate.clone())]),
            ),
            ("receipt".into(), Value::Bytes(vec![])),
        ]);
        let obj = Value::Map(vec![
            ("fmt".into(), "apple-appattest".into()),
            ("attStmt".into(), stmt),
            ("authData".into(), Value::Bytes(auth)),
        ]);
        let mut payload = Vec::new();
        ciborium::into_writer(&obj, &mut payload).unwrap();
        payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_chain_nonce_app_and_environment() {
        let ca = testing::test_ca();
        let key = testing::device_key();
        let ids = ["test.app".into()];
        let challenge = b"fresh challenge";
        let now = crate::now_ms();
        let key_id: [u8; 32] = sha256(key.public_key_raw());
        // Development builds' AAGUID only where the app allows it (a dev hub); production's everywhere.
        for (aaguid, development, expected) in [
            (b"appattest\0\0\0\0\0\0\0", false, Ok(key_id)),
            (b"appattest\0\0\0\0\0\0\0", true, Ok(key_id)),
            (b"appattestdevelop", false, Err("development")),
            (b"appattestdevelop", true, Ok(key_id)),
            (b"appattestfoobarr", true, Err("aaguid")),
        ] {
            let payload = testing::attestation(&ca, &key, "test.app", aaguid, challenge);
            let root = ca.root.as_slice();
            assert_eq!(verify(&payload, &sha256(challenge), &ids, development, root, now), expected);
            assert_eq!(verify(&payload, &sha256(b"other"), &ids, development, root, now), Err("nonce"));
            assert_eq!(verify(&payload, &sha256(challenge), &[], development, root, now), Err("rp_id"));
            assert_eq!(verify(&payload, &sha256(challenge), &ids, development, ROOT, now), Err("chain"));
        }
        // Another key, another id: the id is the key's, not the app's or the challenge's.
        let other =
            testing::attestation(&ca, &testing::device_key(), "test.app", b"appattest\0\0\0\0\0\0\0", challenge);
        let id = verify(&other, &sha256(challenge), &ids, false, &ca.root, now).unwrap();
        assert_ne!(id, key_id);
    }

    /// Apple's own sample (developer documentation, "Validating apps that connect to your server"), at a time its
    /// leaf was valid: the chain to the real root, its nonce and its app. Its clientDataHash is the text itself.
    #[test]
    fn apples_published_sample() {
        let payload = include_bytes!("apple-sample.cbor");
        let hash = b"example_server_challenge";
        let ids = ["1234567890.com.example.myapp".to_string()];
        assert!(verify(payload, hash, &ids, false, ROOT, 1_776_772_800_000).is_ok());
        assert_eq!(verify(payload, &sha256(b"other"), &ids, false, ROOT, 1_776_772_800_000), Err("nonce"));
    }
}
