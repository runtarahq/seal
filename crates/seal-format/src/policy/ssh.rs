//! An SSH server's public host key, as a rule pins it.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FormatError;

/// The smallest RSA host key a rule may pin, in bits.
const MIN_RSA_BITS: usize = 2048;

/// The largest RSA host key a rule may pin, in bits: OpenSSH's own limit.
const MAX_RSA_BITS: usize = 16384;

/// The largest RSA public exponent a rule may pin: the largest `ring` and the `rsa` crate
/// verify with, so a pinned key is one a session can check.
const MAX_RSA_EXPONENT: u64 = (1 << 33) - 1;

/// The bytes [`MAX_RSA_EXPONENT`] takes, needing no sign byte.
const MAX_RSA_EXPONENT_BYTES: usize = 5;

/// The largest valid host key wire encoding: a 16384-bit RSA key, its modulus with a
/// leading sign byte, and the largest exponent.
const MAX_BLOB_BYTES: usize =
    (4 + "ssh-rsa".len()) + (4 + MAX_RSA_EXPONENT_BYTES) + (4 + 1 + MAX_RSA_BITS / 8);

/// The base64 length of [`MAX_BLOB_BYTES`], checked before decoding untrusted input.
const MAX_ENCODED_BYTES: usize = MAX_BLOB_BYTES.div_ceil(3) * 4;

/// The host key algorithms a rule may pin, with the curve each ECDSA one names.
const ALGORITHMS: &[(&str, Option<(&str, usize)>)] = &[
    ("ssh-ed25519", None),
    ("ecdsa-sha2-nistp256", Some(("nistp256", 65))),
    ("ecdsa-sha2-nistp384", Some(("nistp384", 97))),
    ("ecdsa-sha2-nistp521", Some(("nistp521", 133))),
    ("ssh-rsa", None),
];

/// An SSH server's public host key, written as in `known_hosts` or a `.pub` file: the
/// algorithm, one space, and the key in base64, such as `ssh-ed25519 AAAAC3Nz…`. There
/// is no comment, so a key has one canonical form. A key that would change when
/// normalised is refused, not rewritten.
///
/// The key is checked for its structure: an Ed25519 key of 32 bytes, an ECDSA key that
/// names its own curve with an uncompressed point of the curve's length, or an RSA key
/// of 2048 to 16384 bits. Whether the point is on its curve is for the session to find
/// out: a key that is not one no server can prove it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SshHostKey {
    /// The key as written.
    written: String,
    /// The key in SSH's wire encoding, which a server sends and a fingerprint hashes.
    blob: Vec<u8>,
}

impl SshHostKey {
    /// Validates a host key.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if the key is not written as `algorithm
    /// base64` with standard, padded base64, its algorithm is not one a rule may pin,
    /// or its encoding does not match its algorithm.
    pub fn new(value: impl Into<String>) -> Result<Self, FormatError> {
        let written = value.into();
        let (algorithm, encoded) = written.split_once(' ').ok_or(FormatError::InvalidPolicy(
            "a host key is not `algorithm base64`",
        ))?;
        let curve = ALGORITHMS
            .iter()
            .find(|(name, _)| *name == algorithm)
            .ok_or(FormatError::InvalidPolicy(
                "a host key's algorithm is not one a rule may pin",
            ))?
            .1;
        if encoded.len() > MAX_ENCODED_BYTES {
            return Err(FormatError::InvalidPolicy("a host key is too large"));
        }
        let blob = STANDARD
            .decode(encoded)
            .map_err(|_| FormatError::InvalidPolicy("a host key is not valid base64"))?;
        // The decoder forgives some spellings of the same bytes; a pinned key has one.
        if STANDARD.encode(&blob) != encoded {
            return Err(FormatError::InvalidPolicy("a host key is not normalised"));
        }
        check_blob(algorithm, curve, &blob)?;
        Ok(Self { written, blob })
    }

    /// The key's algorithm, such as `ssh-ed25519`. For RSA this is `ssh-rsa`, the key's
    /// type; the server then signs with `rsa-sha2-256` or `rsa-sha2-512`.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        self.written
            .split_once(' ')
            .map_or(self.written.as_str(), |(algorithm, _)| algorithm)
    }

    /// The key in SSH's wire encoding, as a server sends it.
    #[must_use]
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The key's fingerprint as OpenSSH shows it, such as `SHA256:glIkHchX…`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(&self.blob))
        )
    }

    /// The key as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.written
    }
}

impl TryFrom<String> for SshHostKey {
    type Error = FormatError;

    fn try_from(value: String) -> Result<Self, FormatError> {
        Self::new(value)
    }
}

impl From<SshHostKey> for String {
    fn from(key: SshHostKey) -> Self {
        key.written
    }
}

/// Checks that a key's wire encoding is what its algorithm says, with nothing after it.
fn check_blob(
    algorithm: &str,
    curve: Option<(&str, usize)>,
    blob: &[u8],
) -> Result<(), FormatError> {
    let mismatch = FormatError::InvalidPolicy("a host key's encoding does not match its algorithm");
    let mut reader = Reader(blob);
    if reader.string()? != algorithm.as_bytes() {
        return Err(mismatch);
    }
    match (algorithm, curve) {
        ("ssh-ed25519", _) => {
            if reader.string()?.len() != 32 {
                return Err(mismatch);
            }
        }
        (_, Some((name, point_length))) => {
            let named = reader.string()?;
            let point = reader.string()?;
            if named != name.as_bytes() || point.len() != point_length || point[0] != 4 {
                return Err(mismatch);
            }
        }
        _ => {
            let exponent = reader.mpint()?;
            let modulus = reader.mpint()?;
            let exponent = (exponent.len() <= MAX_RSA_EXPONENT_BYTES).then(|| {
                exponent
                    .iter()
                    .fold(0_u64, |value, byte| value << 8 | u64::from(*byte))
            });
            if !exponent.is_some_and(|e| e % 2 == 1 && (3..=MAX_RSA_EXPONENT).contains(&e)) {
                return Err(FormatError::InvalidPolicy(
                    "an RSA host key's exponent is not valid",
                ));
            }
            if modulus.last().is_some_and(|byte| byte % 2 == 0) {
                return Err(FormatError::InvalidPolicy(
                    "an RSA host key's modulus is not valid",
                ));
            }
            let bits = modulus.first().map_or(0, |byte| {
                modulus
                    .len()
                    .saturating_mul(8)
                    .saturating_sub(byte.leading_zeros() as usize)
            });
            if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
                return Err(FormatError::InvalidPolicy(
                    "an RSA host key has fewer than 2048 bits or more than 16384",
                ));
            }
        }
    }
    if !reader.0.is_empty() {
        return Err(mismatch);
    }
    Ok(())
}

/// Reads SSH's wire encoding (RFC 4251, section 5).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn string(&mut self) -> Result<&'a [u8], FormatError> {
        let truncated = FormatError::InvalidPolicy("a host key is truncated");
        let (length, rest) = self.0.split_first_chunk::<4>().ok_or(truncated)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| truncated)?;
        if rest.len() < length {
            return Err(truncated);
        }
        let (value, rest) = rest.split_at(length);
        self.0 = rest;
        Ok(value)
    }

    /// A positive integer, in its one canonical encoding: no leading zero byte, except
    /// the one that keeps the top bit clear.
    fn mpint(&mut self) -> Result<&'a [u8], FormatError> {
        let not_canonical = FormatError::InvalidPolicy("a host key's integer is not canonical");
        let value = self.string()?;
        match value {
            [] => Err(not_canonical),
            [first, ..] if first & 0x80 != 0 => Err(not_canonical),
            [0, rest @ ..] => match rest.first() {
                Some(next) if next & 0x80 != 0 => Ok(rest),
                _ => Err(not_canonical),
            },
            _ => Ok(value),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Written by `ssh-keygen`, with the comment left off.
    pub(crate) const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU";
    pub(crate) const P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAZnu5P8O1th6SmUzb/RlVOFrGsAm3XWDKS7a1rezL0XPyylxMKn3j9SOITjDWHJhVaa1SD/cGCrN/Iji0e9YDE=";
    const P384: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIIY/OHMXry05BCYKE4NoBnINAPNK0LVZ8aIE/+Op5UlAbtf+KB+wkLBs4pmFnz+dNrPrHcoWDHWmLw13HSVnNsUejRf6vbaAJg1mw7N3HuDSZ99DUlzc6dkWUFjtHtrcQ==";
    const P521: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAAeG3cY5u4uGKAr3Fj5UzgWbIhYxLWR8prLB1lxPqPU4nvvk8wGvxwHpra45nbwrmP73wdaugiZTKQmuqV74q0t/gF1p0K/FOX6K60tc8/Suf077RmixaMTp1ImuTeiphvvBu/mvQAmGbce6Um0XRy3QPNRIJZzVaTT46aKepFqcTzNCA==";
    const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCx1ckBFVpZy2JRVsRc4Hux90hbYHkssdGgXE7dqOwCpg/554e9DMTFCUkPNvTBrV6SbSLC2fqYDWsZLlvVAHr69dAHgRFPw5yYSdO8zZ6QOZ6brubebkwguSShIE2jg0bw/w9kSbQd5ZPVIWDs9JSYMmZnBupHjuKaYK/3LzIQWf5yz4F61dcudmCbWmN3eRZ0LlKsNsby1wXjkjvIfLXshIqkyjW7sFrgnjjbpY3OcIumM8epremL6DNReljM+DhrYNZ48Q3w05lHvPLwveFWsiDGx8A6gFfIYNOQ9hkOSnjilBW9w5R/noA9CdwcNVMx6POHb2i4ENUIigwTJDL9";
    const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDDvX9PSQhZleda25tukCRn1+8BTIBbGOdvGP1gG8wiRNwDcxPqD9H4ibBAWpNUaEBqV11u0foHa465TWDkmUHSByoEOjOzrD1vYYeVZ59BnpWcswi9xOTw2etD1qaHjxWv+fgYY9CW3eXpTyjVkkXSmPqF1KLZ7y6Dd5x3tKG05w==";

    fn encode(parts: &[&[u8]]) -> String {
        let mut blob = Vec::new();
        for part in parts {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        STANDARD.encode(blob)
    }

    #[test]
    fn accepts_keys_as_ssh_keygen_writes_them_with_their_fingerprints() {
        // Each fingerprint is what `ssh-keygen -l` printed for the key.
        for (written, algorithm, fingerprint) in [
            (
                ED25519,
                "ssh-ed25519",
                "SHA256:glIkHchXnF8NOiW6NJV0pXCgtV0QzkFSY/sIgTj9Y0k",
            ),
            (
                P256,
                "ecdsa-sha2-nistp256",
                "SHA256:nuiHF/QM4eGWnUWRRQLsQSIHqIjeB/YmpZgO+/fCHnk",
            ),
            (
                P384,
                "ecdsa-sha2-nistp384",
                "SHA256:fZIsR9hucpDJtkZnZ3jaD5RpCAJIfIszV7+MU2UKkyE",
            ),
            (
                P521,
                "ecdsa-sha2-nistp521",
                "SHA256:orIJW179QP9ggBSlP5dfs4qpshGV83pJOYt4ziSAO+0",
            ),
            (
                RSA_2048,
                "ssh-rsa",
                "SHA256:5TRpZXm2Gw7WxykG1CmEEZ0EkomKdOpvF2VlBBuX4cU",
            ),
        ] {
            let key = SshHostKey::new(written).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(key.fingerprint(), fingerprint);
            assert_eq!(key.as_str(), written);
            assert_eq!(String::from(key), written);
        }
    }

    #[test]
    fn refuses_a_key_not_written_in_its_one_form() {
        let (_, encoded) = ED25519.split_once(' ').unwrap();
        for written in [
            format!("{ED25519} comment"),
            format!("ssh-ed25519  {encoded}"),
            format!("ssh-ed25519\t{encoded}"),
            format!(" {ED25519}"),
            // Padding left off, and bits set after the last byte.
            P256.trim_end_matches('=').to_owned(),
            P256.replace("YDE=", "YDF="),
            encoded.to_owned(),
            String::new(),
        ] {
            SshHostKey::new(written.clone()).unwrap_err();
        }
    }

    #[test]
    fn refuses_algorithms_a_rule_may_not_pin() {
        let blob = |name: &str| encode(&[name.as_bytes(), &[0; 32]]);
        for algorithm in [
            "ssh-dss",
            "rsa-sha2-256",
            "sk-ssh-ed25519@openssh.com",
            "ssh-ed25519-cert-v01@openssh.com",
            "SSH-ED25519",
        ] {
            SshHostKey::new(format!("{algorithm} {}", blob(algorithm))).unwrap_err();
        }
    }

    #[test]
    fn refuses_an_encoding_that_does_not_match_its_algorithm() {
        let (_, ed25519) = ED25519.split_once(' ').unwrap();
        let (_, p256) = P256.split_once(' ').unwrap();
        for written in [
            // Another algorithm's key under this name.
            format!("ecdsa-sha2-nistp256 {ed25519}"),
            format!("ssh-ed25519 {p256}"),
            format!("ecdsa-sha2-nistp384 {p256}"),
            // The wrong length, a curve that is not the algorithm's, and a compressed point.
            format!("ssh-ed25519 {}", encode(&[b"ssh-ed25519", &[0; 31]])),
            format!(
                "ecdsa-sha2-nistp256 {}",
                encode(&[b"ecdsa-sha2-nistp256", b"nistp384", &[4; 65]])
            ),
            format!(
                "ecdsa-sha2-nistp256 {}",
                encode(&[b"ecdsa-sha2-nistp256", b"nistp256", &[2; 65]])
            ),
            // Something after the key, and a key cut short.
            format!("ssh-ed25519 {}", encode(&[b"ssh-ed25519", &[0; 32], b""])),
            format!(
                "ssh-ed25519 {}",
                STANDARD.encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
            ),
        ] {
            SshHostKey::new(written.clone()).expect_err(&written);
        }
    }

    #[test]
    fn an_rsa_key_has_2048_bits_or_more_and_canonical_integers() {
        SshHostKey::new(RSA_1024).unwrap_err();
        let rsa = |exponent: &[u8], modulus: &[u8]| {
            SshHostKey::new(format!(
                "ssh-rsa {}",
                encode(&[b"ssh-rsa", exponent, modulus])
            ))
        };
        let mut modulus = vec![0_u8];
        modulus.extend([0xff; 256]);
        rsa(&[1, 0, 1], &modulus).unwrap();
        // 16384 bits with the largest allowed exponent, 2^33 - 1, fits the size cap.
        let max_exponent = [0x01, 0xff, 0xff, 0xff, 0xff];
        let mut max_modulus = vec![0_u8];
        max_modulus.extend([0xff; MAX_RSA_BITS / 8]);
        rsa(&max_exponent, &max_modulus).unwrap();
        // 2047 bits.
        rsa(&[1, 0, 1], &[0x7f; 256]).unwrap_err();
        // 16385 bits.
        let mut large = vec![1_u8];
        large.extend([0xff; 2048]);
        rsa(&[1, 0, 1], &large).unwrap_err();
        // Empty modulus (zero) and even modulus.
        rsa(&[1, 0, 1], &[]).unwrap_err();
        let mut even_modulus = modulus.clone();
        *even_modulus.last_mut().unwrap() = 0xfe;
        rsa(&[1, 0, 1], &even_modulus).unwrap_err();
        // A negative modulus, a needless leading zero, and an invalid exponent
        // (missing, 1, even, or over 2^33 - 1). 3 is the smallest allowed.
        rsa(&[1, 0, 1], &[0xff; 256]).unwrap_err();
        let mut padded = vec![0_u8, 0x7f];
        padded.extend([0xff; 256]);
        rsa(&[1, 0, 1], &padded).unwrap_err();
        rsa(&[1, 0, 0], &modulus).unwrap_err();
        rsa(&[1], &modulus).unwrap_err();
        rsa(&[], &modulus).unwrap_err();
        rsa(&[3], &modulus).unwrap();
        rsa(&[0x02, 0x00, 0x00, 0x00, 0x01], &modulus).unwrap_err();
        let mut huge_exponent = vec![1_u8];
        huge_exponent.extend([0xff; 32]);
        rsa(&huge_exponent, &modulus).unwrap_err();
        // An oversized payload is refused before decoding.
        let oversized = format!("ssh-ed25519 {}", "A".repeat(MAX_ENCODED_BYTES + 4));
        SshHostKey::new(oversized).unwrap_err();
    }

    #[test]
    fn deserialises_through_the_same_checks() {
        let key: SshHostKey = serde_json::from_str(&format!("\"{ED25519}\"")).unwrap();
        assert_eq!(
            serde_json::to_string(&key).unwrap(),
            format!("\"{ED25519}\"")
        );
        serde_json::from_str::<SshHostKey>(&format!("\"{RSA_1024}\"")).unwrap_err();
    }
}
