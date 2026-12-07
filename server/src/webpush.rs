//! A UnifiedPush wake's encryption (spec 4.2): RFC 8291 Web Push message encryption, the `aes128gcm` content coding
//! of RFC 8188 in one record, to the device's P-256 key and 16-byte auth secret. A fresh sender key and salt per
//! message; no VAPID. The distributor sees only ciphertext (its size tells urgent from not, as the `Urgency` header
//! does anyway).

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use aws_lc_rs::agreement::{agree, ParsedPublicKey, PrivateKey, UnparsedPublicKey, ECDH_P256};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// A device's subscription keys (the UnifiedPush token's `P256DH` and `AUTH`), checked when made: the public key is
/// an uncompressed P-256 point on the curve (`0x04`, 65 bytes; no compressed or hybrid form), the auth secret 16
/// bytes. The auth secret is wiped on drop and never shown in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Keys {
    p256dh: [u8; 65],
    auth: [u8; 16],
}

impl Keys {
    pub fn new(p256dh: &[u8], auth: &[u8]) -> Option<Keys> {
        let p256dh: [u8; 65] = p256dh.try_into().ok()?;
        let auth: [u8; 16] = auth.try_into().ok()?;
        let on_curve = ParsedPublicKey::try_from(&UnparsedPublicKey::new(&ECDH_P256, &p256dh)).is_ok();
        (p256dh[0] == 4 && on_curve).then_some(Keys { p256dh, auth })
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.auth.zeroize();
    }
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").field("p256dh", &oyip::b64(&self.p256dh)).finish_non_exhaustive()
    }
}

/// The record size in the header: the wake (a few bytes), the delimiter and the tag fit in one record.
const RECORD_SIZE: u32 = 4096;

/// `plaintext` encrypted for `keys`: the 86-byte header (salt, record size, the sender's public key) and the one
/// record. None only on a local failure (no randomness, a plaintext too large for one record): the device's keys
/// were checked in `Keys::new`, so its subscription stays.
pub fn encrypt(keys: &Keys, plaintext: &[u8]) -> Option<Vec<u8>> {
    let sender = PrivateKey::generate(&ECDH_P256).ok()?;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).ok()?;
    encrypt_with(keys, plaintext, &sender, salt)
}

fn encrypt_with(keys: &Keys, plaintext: &[u8], sender: &PrivateKey, salt: [u8; 16]) -> Option<Vec<u8>> {
    // The record size must be greater than the record (RFC 8291 §4).
    if plaintext.len() + 1 + AES_128_GCM.tag_len() >= RECORD_SIZE as usize {
        return None;
    }
    let as_public = sender.compute_public_key().ok()?;
    let as_public = as_public.as_ref();
    // The device's key is parsed and checked on the curve here (RFC 8291 §7).
    let secret =
        agree(sender, UnparsedPublicKey::new(&ECDH_P256, &keys.p256dh), (), |s| Ok(Zeroizing::new(s.to_vec()))).ok()?;
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(&keys.p256dh);
    key_info.extend_from_slice(as_public);
    let mut ikm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&keys.auth), &secret).expand(&key_info, ikm.as_mut()).ok()?;
    let prk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_ref());
    let mut cek = Zeroizing::new([0u8; 16]);
    prk.expand(b"Content-Encoding: aes128gcm\0", cek.as_mut()).ok()?;
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce).ok()?;
    // The last (and only) record: the plaintext, then the delimiter 0x02, no padding.
    let mut record = plaintext.to_vec();
    record.push(2);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, cek.as_ref()).ok()?);
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut record).ok()?;
    let mut body = Vec::with_capacity(16 + 4 + 1 + as_public.len() + record.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(as_public.len()).ok()?);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&record);
    Some(body)
}

/// The device's side (tests only): the plaintext of a body for the private key `ua_private` and `auth`.
#[cfg(test)]
pub(crate) fn decrypt(ua_private: &[u8], auth: &[u8; 16], body: &[u8]) -> Option<Vec<u8>> {
    let (salt, rest) = body.split_at_checked(16)?;
    let (_record_size, rest) = rest.split_at_checked(4)?;
    let (&id_len, rest) = rest.split_first()?;
    let (as_public, record) = rest.split_at_checked(id_len as usize)?;
    let ua = PrivateKey::from_private_key(&ECDH_P256, ua_private).ok()?;
    let ua_public = ua.compute_public_key().ok()?;
    let secret = agree(&ua, UnparsedPublicKey::new(&ECDH_P256, as_public), (), |s| Ok(s.to_vec())).ok()?;
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(ua_public.as_ref());
    key_info.extend_from_slice(as_public);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), &secret).expand(&key_info, &mut ikm).ok()?;
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek).ok()?;
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce).ok()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).ok()?);
    let mut record = record.to_vec();
    let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut record).ok()?;
    let (&delimiter, message) = plain.split_last()?;
    (delimiter == 2).then(|| message.to_vec())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// RFC 8291 §5 and Appendix A: the device's keys.
    pub(crate) const UA_PUBLIC: &str =
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    pub(crate) const UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
    pub(crate) const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";

    pub(crate) fn keys() -> Keys {
        Keys::new(&oyip::unb64(UA_PUBLIC).unwrap(), &oyip::unb64(AUTH).unwrap()).unwrap()
    }

    pub(crate) fn auth() -> [u8; 16] {
        oyip::unb64(AUTH).unwrap().try_into().unwrap()
    }

    #[test]
    fn the_rfc_8291_example() {
        let sender = PrivateKey::from_private_key(
            &ECDH_P256,
            &oyip::unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw").unwrap(),
        )
        .unwrap();
        assert_eq!(
            oyip::b64(sender.compute_public_key().unwrap().as_ref()),
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
        );
        let salt = oyip::unb64("DGv6ra1nlYgDCS1FRnbzlw").unwrap().try_into().unwrap();
        let body = encrypt_with(&keys(), b"When I grow up, I want to be a watermelon", &sender, salt).unwrap();
        assert_eq!(
            oyip::b64(&body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn each_wake_has_its_own_key_and_salt_and_opens_on_the_device() {
        let wake = br#"{"yo":1,"urgent":true}"#;
        let (a, b) = (encrypt(&keys(), wake).unwrap(), encrypt(&keys(), wake).unwrap());
        assert_ne!(a[..16], b[..16], "a fresh salt each time");
        assert_ne!(a[21..86], b[21..86], "a fresh sender key each time");
        assert_eq!(a.len(), 86 + wake.len() + 1 + 16);
        let ua_private = oyip::unb64(UA_PRIVATE).unwrap();
        for body in [&a, &b] {
            assert_eq!(decrypt(&ua_private, &auth(), body).unwrap(), wake);
        }
        // Another device's auth secret does not open it, nor a changed or cut body.
        assert!(decrypt(&ua_private, &[0; 16], &a).is_none());
        let mut changed = a.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(decrypt(&ua_private, &auth(), &changed).is_none());
        assert!(decrypt(&ua_private, &auth(), &a[..a.len() - 1]).is_none());
    }

    #[test]
    fn only_an_uncompressed_point_on_the_curve_makes_keys() {
        let public = oyip::unb64(UA_PUBLIC).unwrap();
        let auth = auth();
        let mut off = public.clone();
        off[64] ^= 1;
        // The same point in hybrid form (0x06 / 0x07 by the parity of y; one of them is a valid encoding).
        let (mut hybrid6, mut hybrid7) = (public.clone(), public.clone());
        (hybrid6[0], hybrid7[0]) = (6, 7);
        let mut compressed = public[..33].to_vec();
        compressed[0] = 2 | (public[64] & 1);
        for bad in [off, hybrid6, hybrid7, compressed, vec![0; 65], vec![0], public[..64].to_vec()] {
            assert!(Keys::new(&bad, &auth).is_none(), "{bad:?}");
        }
        assert!(Keys::new(&public, &auth[..15]).is_none());
        assert!(!format!("{:?}", keys()).contains(&format!("{:?}", auth)), "Debug leaves the auth secret out");
    }

    #[test]
    fn too_long_a_message_is_a_local_failure() {
        assert!(encrypt(&keys(), &[0; 4096 - 17]).is_none());
        assert!(encrypt(&keys(), &[0; 4096 - 18]).is_some());
    }
}
