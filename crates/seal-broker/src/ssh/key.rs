//! A user's private key, sealed as an `ssh_key` value, and the login signature seal makes
//! with it.
//!
//! seal signs with `ring`, and russh only asks for the signature: it is never handed the
//! private key. An RSA key is therefore never used with the `rsa` crate, whose signing is
//! not constant-time.

use crypto_bigint::{BoxedUint, NonZero};
use ring::rand::SystemRandom;
use ring::rsa::{KeyPairComponents, PublicKeyComponents};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair,
};
use russh::keys::ssh_key::Mpint;
use russh::keys::ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use russh::keys::ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use zeroize::Zeroizing;

use crate::error::{BrokerError, ErrorCode};

const OPENSSH_HEADER: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";

/// A private key ready to sign a login, and its public key.
pub struct UserKey {
    public: PublicKey,
    pair: Pair,
}

impl std::fmt::Debug for UserKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKey")
            .field("algorithm", &self.public.algorithm().as_str())
            .finish_non_exhaustive()
    }
}

enum Pair {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair, &'static str),
    Rsa(RsaKeyPair),
}

fn refused(detail: &'static str) -> BrokerError {
    BrokerError::new(ErrorCode::BadRequest, detail)
}

impl UserKey {
    /// Reads a private key: OpenSSH's format, as `ssh-keygen` writes it, or PEM, as
    /// PKCS #8 (`BEGIN PRIVATE KEY`) or, for RSA, PKCS #1 (`BEGIN RSA PRIVATE KEY`). It
    /// may be Ed25519, ECDSA on P-256 or P-384, or RSA of 2048 to 4096 bits, and may not
    /// have a passphrase.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::BadRequest`] if the key is not one of these. The error never holds
    /// any of the key.
    pub fn parse(secret: &[u8]) -> Result<Self, BrokerError> {
        let start = secret
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .unwrap_or(secret.len());
        let trimmed = secret.get(start..).unwrap_or_default();
        if trimmed.starts_with(OPENSSH_HEADER) {
            Self::from_openssh(trimmed)
        } else {
            Self::from_pem(trimmed)
        }
    }

    fn from_openssh(secret: &[u8]) -> Result<Self, BrokerError> {
        let key = PrivateKey::from_openssh(secret)
            .map_err(|_| refused("the SSH key is not a valid OpenSSH private key"))?;
        if key.is_encrypted() {
            return Err(refused("the SSH key has a passphrase"));
        }
        let pair = match key.key_data() {
            KeypairData::Ed25519(pair) => {
                let seed = Zeroizing::new(pair.private.to_bytes());
                Pair::Ed25519(
                    Ed25519KeyPair::from_seed_and_public_key(seed.as_slice(), &pair.public.0)
                        .map_err(|_| refused("the SSH key is not a valid Ed25519 key"))?,
                )
            }
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public, private }) => ecdsa(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                "ecdsa-sha2-nistp256",
                private.as_slice(),
                public.as_bytes(),
            )?,
            KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, private }) => ecdsa(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                "ecdsa-sha2-nistp384",
                private.as_slice(),
                public.as_bytes(),
            )?,
            KeypairData::Rsa(pair) => Pair::Rsa(rsa_from_openssh(pair)?),
            _ => {
                return Err(refused(
                    "the SSH key is not Ed25519, ECDSA on P-256 or P-384, or RSA",
                ));
            }
        };
        Self::with_public(pair)
    }

    fn from_pem(secret: &[u8]) -> Result<Self, BrokerError> {
        let der = PrivateKeyDer::from_pem_slice(secret)
            .map_err(|_| refused("the SSH key is not in OpenSSH's format or PEM"))?;
        let pair = match &der {
            PrivateKeyDer::Pkcs8(der) => {
                let der = der.secret_pkcs8_der();
                if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                    Pair::Ed25519(pair)
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &SystemRandom::new(),
                ) {
                    Pair::Ecdsa(pair, "ecdsa-sha2-nistp256")
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &SystemRandom::new(),
                ) {
                    Pair::Ecdsa(pair, "ecdsa-sha2-nistp384")
                } else {
                    Pair::Rsa(RsaKeyPair::from_pkcs8(der).map_err(|_| {
                        refused("the SSH key is not Ed25519, ECDSA on P-256 or P-384, or RSA of 2048 to 4096 bits")
                    })?)
                }
            }
            PrivateKeyDer::Pkcs1(der) => Pair::Rsa(
                RsaKeyPair::from_der(der.secret_pkcs1_der())
                    .map_err(|_| refused("the SSH key is not an RSA key of 2048 to 4096 bits"))?,
            ),
            _ => {
                return Err(refused(
                    "the SSH key's PEM is not PKCS #8, or PKCS #1 for RSA",
                ));
            }
        };
        Self::with_public(pair)
    }

    fn with_public(pair: Pair) -> Result<Self, BrokerError> {
        let invalid = || refused("the SSH key's public key is not valid");
        let data = match &pair {
            Pair::Ed25519(pair) => KeyData::Ed25519(Ed25519PublicKey(
                pair.public_key()
                    .as_ref()
                    .try_into()
                    .map_err(|_| invalid())?,
            )),
            Pair::Ecdsa(pair, _) => KeyData::Ecdsa(
                EcdsaPublicKey::from_sec1_bytes(pair.public_key().as_ref())
                    .map_err(|_| invalid())?,
            ),
            Pair::Rsa(pair) => {
                let public: PublicKeyComponents<Vec<u8>> = pair.public().into();
                KeyData::Rsa(
                    RsaPublicKey::new(
                        Mpint::from_positive_bytes(&public.e),
                        Mpint::from_positive_bytes(&public.n),
                    )
                    .map_err(|_| invalid())?,
                )
            }
        };
        Ok(Self {
            public: PublicKey::new(data, ""),
            pair,
        })
    }

    /// The public key, which the login names.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Whether this is an RSA key, which signs with a hash the server must accept.
    #[must_use]
    pub fn is_rsa(&self) -> bool {
        matches!(self.pair, Pair::Rsa(_))
    }

    /// Signs `data` for a login, as SSH encodes a signature: the algorithm's name and its
    /// signature, each a string, in a string.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Internal`] if signing fails, or an RSA key is asked to sign with
    /// SHA-1.
    pub fn sign(&self, hash: Option<HashAlg>, data: &[u8]) -> Result<Vec<u8>, BrokerError> {
        let failed = || BrokerError::new(ErrorCode::Internal, "could not sign the SSH login");
        let rng = SystemRandom::new();
        let (name, signature): (&str, Vec<u8>) = match &self.pair {
            Pair::Ed25519(pair) => ("ssh-ed25519", pair.sign(data).as_ref().to_vec()),
            Pair::Ecdsa(pair, name) => {
                let fixed = pair.sign(&rng, data).map_err(|_| failed())?;
                let (r, s) = fixed.as_ref().split_at(fixed.as_ref().len() / 2);
                let mut blob = Vec::with_capacity(fixed.as_ref().len() + 10);
                put_mpint(&mut blob, r);
                put_mpint(&mut blob, s);
                (name, blob)
            }
            Pair::Rsa(pair) => {
                let (name, padding) = match hash {
                    Some(HashAlg::Sha512) => ("rsa-sha2-512", &RSA_PKCS1_SHA512),
                    Some(HashAlg::Sha256) => ("rsa-sha2-256", &RSA_PKCS1_SHA256),
                    _ => return Err(failed()),
                };
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(padding, &rng, data, &mut signature)
                    .map_err(|_| failed())?;
                (name, signature)
            }
        };
        let inner = 4 + name.len() + 4 + signature.len();
        let mut out = Vec::with_capacity(4 + inner);
        put_u32(&mut out, inner)?;
        put_string(&mut out, name.as_bytes())?;
        put_string(&mut out, &signature)?;
        Ok(out)
    }
}

fn ecdsa(
    algorithm: &'static EcdsaSigningAlgorithm,
    name: &'static str,
    private: &[u8],
    public: &[u8],
) -> Result<Pair, BrokerError> {
    EcdsaKeyPair::from_private_key_and_public_key(algorithm, private, public, &SystemRandom::new())
        .map(|pair| Pair::Ecdsa(pair, name))
        .map_err(|_| refused("the SSH key is not a valid ECDSA key"))
}

/// OpenSSH keeps n, e, d, p, q and q⁻¹ mod p. `ring` also needs d mod (p − 1) and
/// d mod (q − 1), computed here in constant time.
fn rsa_from_openssh(pair: &RsaKeypair) -> Result<RsaKeyPair, BrokerError> {
    fn invalid() -> BrokerError {
        refused("the SSH key is not an RSA key of 2048 to 4096 bits")
    }
    fn bytes(value: &Mpint) -> Result<&[u8], BrokerError> {
        value.as_positive_bytes().ok_or_else(invalid)
    }
    let (n, e) = (bytes(pair.public().n())?, bytes(pair.public().e())?);
    let private = pair.private();
    let (d, p, q, iqmp) = (
        bytes(private.d())?,
        bytes(private.p())?,
        bytes(private.q())?,
        bytes(private.iqmp())?,
    );
    let d_mod_p1 = crt_exponent(d, p).ok_or_else(invalid)?;
    let d_mod_q1 = crt_exponent(d, q).ok_or_else(invalid)?;
    let pair = RsaKeyPair::from_components(&KeyPairComponents {
        public_key: PublicKeyComponents { n, e },
        d,
        p,
        q,
        dP: d_mod_p1.as_slice(),
        dQ: d_mod_q1.as_slice(),
        qInv: iqmp,
    })
    .map_err(|_| invalid())?;
    // `ring` checks the parts it is given, but takes d mod (p − 1) on trust, and only
    // finds out when a signature fails its own check. Sign once here, so that a key whose
    // d does not fit is refused before the server is contacted.
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        b"seal checks an RSA key",
        &mut signature,
    )
    .map_err(|_| invalid())?;
    Ok(pair)
}

/// d mod (prime − 1), as many bytes as the prime has.
fn crt_exponent(d: &[u8], prime: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // A prime's length is not secret: it is half the modulus's.
    let length = prime.len();
    let bits = u32::try_from(d.len().max(length).checked_mul(8)?).ok()?;
    let d = Zeroizing::new(BoxedUint::from_be_slice(d, bits).ok()?);
    let prime = Zeroizing::new(BoxedUint::from_be_slice(prime, bits).ok()?);
    let one = BoxedUint::one_with_precision(bits);
    let less_one = Zeroizing::new(prime.wrapping_sub(&one));
    let modulus = NonZero::new((*less_one).clone()).into_option()?;
    let remainder = Zeroizing::new(d.rem(&modulus));
    let all = Zeroizing::new(remainder.to_be_bytes().into_vec());
    let start = all.len().checked_sub(length)?;
    Some(Zeroizing::new(all.get(start..)?.to_vec()))
}

fn put_u32(out: &mut Vec<u8>, value: usize) -> Result<(), BrokerError> {
    let value = u32::try_from(value)
        .map_err(|_| BrokerError::new(ErrorCode::Internal, "an SSH signature is too long"))?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), BrokerError> {
    put_u32(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// An unsigned integer as an SSH mpint: no leading zeros, and a zero byte before a
/// high bit.
fn put_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let bytes = bytes.get(start..).unwrap_or_default();
    let pad = bytes.first().is_some_and(|byte| byte & 0x80 != 0);
    let length = bytes.len() + usize::from(pad);
    // A coordinate is at most 48 bytes here.
    out.extend_from_slice(&u32::try_from(length).unwrap_or(0).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests;
