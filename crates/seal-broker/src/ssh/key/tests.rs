#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey, VerificationAlgorithm,
};
use russh::keys::ssh_key::public::KeyData;

use super::*;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ssh/",
            $name
        ))
    };
}

const DATA: &[u8] = b"session id and the login request";

/// Splits SSH's encoding of a signature into the algorithm and the signature.
fn decode(signature: &[u8]) -> (String, Vec<u8>) {
    fn take<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
        let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let (value, rest) = bytes[4..].split_at(length);
        *bytes = rest;
        value
    }
    let mut outer = signature;
    let mut inner = take(&mut outer);
    assert!(outer.is_empty());
    let name = String::from_utf8(take(&mut inner).to_vec()).unwrap();
    let blob = take(&mut inner).to_vec();
    assert!(inner.is_empty());
    (name, blob)
}

/// Checks a signature against the key's public key, as a server would.
fn verify(key: &UserKey, hash: Option<HashAlg>) -> String {
    let (name, blob) = decode(&key.sign(hash, DATA).unwrap());
    let (algorithm, public, signature): (&dyn VerificationAlgorithm, Vec<u8>, Vec<u8>) =
        match key.public_key().key_data() {
            KeyData::Ed25519(public) => (&ED25519, public.0.to_vec(), blob),
            KeyData::Ecdsa(public) => {
                let mut reader = blob.as_slice();
                let width = public.as_sec1_bytes().len() / 2;
                let mut fixed = Vec::new();
                for _ in 0..2 {
                    let length = u32::from_be_bytes(reader[..4].try_into().unwrap()) as usize;
                    let value = &reader[4..4 + length];
                    let value = value.strip_prefix(&[0]).unwrap_or(value);
                    fixed.extend(std::iter::repeat_n(0, width - value.len()));
                    fixed.extend_from_slice(value);
                    reader = &reader[4 + length..];
                }
                let algorithm: &dyn VerificationAlgorithm = if width == 32 {
                    &ECDSA_P256_SHA256_FIXED
                } else {
                    &ECDSA_P384_SHA384_FIXED
                };
                (algorithm, public.as_sec1_bytes().to_vec(), fixed)
            }
            KeyData::Rsa(public) => {
                let mut der = Vec::new();
                let encode = |der: &mut Vec<u8>, value: &[u8]| {
                    let value = if value[0] & 0x80 == 0 {
                        value.to_vec()
                    } else {
                        [&[0][..], value].concat()
                    };
                    der.push(0x02);
                    push_length(der, value.len());
                    der.extend(value);
                };
                encode(&mut der, public.n().as_positive_bytes().unwrap());
                encode(&mut der, public.e().as_positive_bytes().unwrap());
                let mut sequence = vec![0x30];
                push_length(&mut sequence, der.len());
                sequence.extend(der);
                let algorithm: &dyn VerificationAlgorithm = if name == "rsa-sha2-512" {
                    &RSA_PKCS1_2048_8192_SHA512
                } else {
                    &RSA_PKCS1_2048_8192_SHA256
                };
                (algorithm, sequence, blob)
            }
            _ => panic!("unexpected key type"),
        };
    UnparsedPublicKey::new(algorithm, public)
        .verify(DATA, &signature)
        .unwrap();
    name
}

fn push_length(der: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        der.push(u8::try_from(length).unwrap());
    } else {
        let bytes = length.to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap();
        der.push(0x80 | u8::try_from(bytes.len() - start).unwrap());
        der.extend(&bytes[start..]);
    }
}

fn public(file: &[u8]) -> PublicKey {
    PublicKey::from_openssh(std::str::from_utf8(file).unwrap().trim()).unwrap()
}

fn same_key(left: &PublicKey, right: &PublicKey) {
    assert_eq!(left.key_data(), right.key_data());
}

#[test]
fn keys_in_openssh_format_sign_logins_their_public_keys_verify() {
    let cases: [(&[u8], &[u8], &str); 3] = [
        (
            fixture!("user_ed25519"),
            fixture!("user_ed25519.pub"),
            "ssh-ed25519",
        ),
        (
            fixture!("user_p256"),
            fixture!("user_p256.pub"),
            "ecdsa-sha2-nistp256",
        ),
        (
            fixture!("user_p384"),
            fixture!("user_p384.pub"),
            "ecdsa-sha2-nistp384",
        ),
    ];
    for (private, public_file, name) in cases {
        let key = UserKey::parse(private).unwrap();
        same_key(key.public_key(), &public(public_file));
        assert!(!key.is_rsa());
        assert_eq!(verify(&key, None), name);
    }
}

#[test]
fn an_rsa_key_signs_with_the_hash_the_server_takes_and_never_sha1() {
    let key = UserKey::parse(fixture!("user_rsa")).unwrap();
    same_key(key.public_key(), &public(fixture!("user_rsa.pub")));
    assert!(key.is_rsa());
    assert_eq!(verify(&key, Some(HashAlg::Sha512)), "rsa-sha2-512");
    assert_eq!(verify(&key, Some(HashAlg::Sha256)), "rsa-sha2-256");
    assert_eq!(
        key.sign(None, DATA).unwrap_err().code(),
        ErrorCode::Internal
    );
}

#[test]
fn pem_keys_are_read_as_pkcs8_or_pkcs1() {
    let rsa = public(fixture!("user_rsa.pub"));
    for pem in [
        &fixture!("user_rsa_pkcs1.pem")[..],
        &fixture!("user_rsa_pkcs8.pem")[..],
    ] {
        let key = UserKey::parse(pem).unwrap();
        same_key(key.public_key(), &rsa);
        verify(&key, Some(HashAlg::Sha256));
    }
    let key = UserKey::parse(fixture!("user_p256_pkcs8.pem")).unwrap();
    same_key(key.public_key(), &public(fixture!("user_p256.pub")));
    verify(&key, None);
    let key = UserKey::parse(fixture!("user_ed25519_pkcs8.pem")).unwrap();
    assert_eq!(verify(&key, None), "ssh-ed25519");
}

#[test]
fn leading_whitespace_is_ignored() {
    let mut padded = b"\n  ".to_vec();
    padded.extend_from_slice(fixture!("user_ed25519"));
    UserKey::parse(&padded).unwrap();
}

#[test]
fn other_keys_are_refused_without_their_contents() {
    let cases: [&[u8]; 7] = [
        fixture!("user_p521"),
        fixture!("user_rsa1024"),
        fixture!("user_encrypted"),
        fixture!("user_p256_sec1.pem"),
        fixture!("user_ed25519.pub"),
        b"",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot base64\n-----END OPENSSH PRIVATE KEY-----\n",
    ];
    for secret in cases {
        let error = UserKey::parse(secret).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
        // Static text only.
        assert!(!error.detail().contains("BEGIN"));
        assert!(!error.detail().contains("AAAA"));
    }
    assert!(
        UserKey::parse(fixture!("user_encrypted"))
            .unwrap_err()
            .detail()
            .contains("passphrase")
    );
}

#[test]
fn a_tampered_rsa_key_is_refused() {
    // The CRT exponents come from d, p and q. A key whose d does not fit the rest is
    // refused when it is read, not when the server is waiting for its signature.
    let key = PrivateKey::from_openssh(fixture!("user_rsa")).unwrap();
    let KeypairData::Rsa(pair) = key.key_data() else {
        panic!()
    };
    let private = pair.private();
    let mut d = private.d().as_positive_bytes().unwrap().to_vec();
    *d.last_mut().unwrap() ^= 2;
    let tampered = RsaKeypair::new(
        pair.public().clone(),
        russh::keys::ssh_key::private::RsaPrivateKey::new(
            Mpint::from_positive_bytes(&d),
            private.iqmp().clone(),
            private.p().clone(),
            private.q().clone(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(rsa_from_openssh(&tampered).is_err());
}

#[test]
fn crt_exponents_are_d_mod_prime_less_one() {
    // d = 1000, p = 13: d mod 12 = 4, as long as p.
    assert_eq!(crt_exponent(&[0x03, 0xe8], &[13]).unwrap().as_slice(), &[4]);
    // A prime of two bytes keeps a leading zero.
    assert_eq!(
        crt_exponent(&[0x01, 0x00, 0x10], &[0x01, 0x01])
            .unwrap()
            .as_slice(),
        &[0x00, 0x10]
    );
}

#[test]
fn mpints_have_no_leading_zeros_and_no_sign_bit() {
    let mut out = Vec::new();
    put_mpint(&mut out, &[0, 0, 0x7f]);
    put_mpint(&mut out, &[0x80, 1]);
    put_mpint(&mut out, &[0, 0]);
    assert_eq!(
        out,
        [
            &[0, 0, 0, 1, 0x7f][..],
            &[0, 0, 0, 3, 0, 0x80, 1],
            &[0, 0, 0, 0]
        ]
        .concat()
    );
}

#[test]
fn debug_names_the_algorithm_only() {
    let key = UserKey::parse(fixture!("user_ed25519")).unwrap();
    assert_eq!(
        format!("{key:?}"),
        "UserKey { algorithm: \"ssh-ed25519\", .. }"
    );
}
