//! SCRAM-SHA-256(-PLUS) (RFC 5802 / RFC 7677) and Postgres MD5 password hashing.
//!
//! Every secret buffer (the password, PBKDF2 salted password, client/server keys, proofs,
//! signatures and MD5 digest state) is wiped on drop.

use std::num::NonZeroU32;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::{constant_time, digest, hmac, pbkdf2};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on SCRAM iterations accepted from a server, preventing CPU exhaustion.
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

/// Error returned when a SCRAM exchange fails validation or authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScramError;

/// GS2 channel-binding mode for a SCRAM-SHA-256 exchange.
#[derive(Clone, Debug)]
pub(crate) enum ChannelBinding {
    /// Client does not support channel binding (`n,,`).
    Unsupported,
    /// Client supports channel binding, but the server did not offer `-PLUS` (`y,,`).
    Unrequested,
    /// Client binds to the server's TLS certificate hash (`p=tls-server-end-point,,`).
    TlsServerEndPoint(Vec<u8>),
}

impl ChannelBinding {
    pub(crate) fn unsupported() -> Self {
        Self::Unsupported
    }

    pub(crate) fn unrequested() -> Self {
        Self::Unrequested
    }

    pub(crate) fn tls_server_end_point(data: Vec<u8>) -> Self {
        Self::TlsServerEndPoint(data)
    }

    fn gs2_header(&self) -> &'static str {
        match self {
            Self::Unsupported => "n,,",
            Self::Unrequested => "y,,",
            Self::TlsServerEndPoint(_) => "p=tls-server-end-point,,",
        }
    }
}

enum State {
    Initial {
        password: Zeroizing<Vec<u8>>,
        binding: ChannelBinding,
        nonce: String,
        client_first_bare: String,
        message: Vec<u8>,
    },
    Challenge {
        expected_server_signature: Zeroizing<[u8; 32]>,
        message: Zeroizing<Vec<u8>>,
    },
    Done,
}

/// Client-side SCRAM-SHA-256 / SCRAM-SHA-256-PLUS state machine.
pub(crate) struct ScramSha256 {
    state: State,
}

impl ScramSha256 {
    /// Starts a new SCRAM-SHA-256 exchange with fresh cryptographic nonce entropy.
    pub(crate) fn new(password: &[u8], binding: ChannelBinding) -> Result<Self, ScramError> {
        let mut raw_nonce = [0_u8; 18];
        SystemRandom::new()
            .fill(&mut raw_nonce)
            .map_err(|_| ScramError)?;
        let nonce = STANDARD.encode(raw_nonce);
        let client_first_bare = format!("n=,r={nonce}");
        let mut message = Vec::with_capacity(binding.gs2_header().len() + client_first_bare.len());
        message.extend_from_slice(binding.gs2_header().as_bytes());
        message.extend_from_slice(client_first_bare.as_bytes());
        Ok(Self {
            state: State::Initial {
                password: Zeroizing::new(password.to_vec()),
                binding,
                nonce,
                client_first_bare,
                message,
            },
        })
    }

    /// The current outgoing SASL message bytes.
    pub(crate) fn message(&self) -> &[u8] {
        match &self.state {
            State::Initial { message, .. } => message,
            State::Challenge { message, .. } => message,
            State::Done => &[],
        }
    }

    /// Processes `server-first-message` and prepares `client-final-message`.
    pub(crate) fn update(&mut self, server_first: &[u8]) -> Result<(), ScramError> {
        let State::Initial {
            password,
            binding,
            nonce,
            client_first_bare,
            ..
        } = std::mem::replace(&mut self.state, State::Done)
        else {
            return Err(ScramError);
        };

        let server_first_str = std::str::from_utf8(server_first).map_err(|_| ScramError)?;
        let (server_nonce, salt, iterations) = parse_server_first(server_first_str, &nonce)?;

        let mut salted_password = Zeroizing::new([0_u8; 32]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            &password,
            salted_password.as_mut_slice(),
        );
        drop(password);

        let client_key = hmac_sha256(&*salted_password, b"Client Key");
        let stored_key = sha256(&*client_key);
        let server_key = hmac_sha256(&*salted_password, b"Server Key");
        drop(salted_password);

        let gs2 = binding.gs2_header().as_bytes();
        let mut cbind_input = Vec::with_capacity(
            gs2.len()
                + match &binding {
                    ChannelBinding::TlsServerEndPoint(data) => data.len(),
                    ChannelBinding::Unsupported | ChannelBinding::Unrequested => 0,
                },
        );
        cbind_input.extend_from_slice(gs2);
        if let ChannelBinding::TlsServerEndPoint(data) = &binding {
            cbind_input.extend_from_slice(data);
        }
        let client_final_without_proof =
            format!("c={},r={server_nonce}", STANDARD.encode(&cbind_input));

        let mut auth_message = String::with_capacity(
            client_first_bare.len()
                + 1
                + server_first_str.len()
                + 1
                + client_final_without_proof.len(),
        );
        auth_message.push_str(&client_first_bare);
        auth_message.push(',');
        auth_message.push_str(server_first_str);
        auth_message.push(',');
        auth_message.push_str(&client_final_without_proof);

        let client_signature = hmac_sha256(&*stored_key, auth_message.as_bytes());
        let mut client_proof = Zeroizing::new([0_u8; 32]);
        for (dst, (ck, cs)) in client_proof
            .iter_mut()
            .zip(client_key.iter().zip(client_signature.iter()))
        {
            *dst = ck ^ cs;
        }
        let expected_server_signature = hmac_sha256(&*server_key, auth_message.as_bytes());

        let proof_b64 = Zeroizing::new(STANDARD.encode(*client_proof));
        let mut message = Zeroizing::new(Vec::with_capacity(
            client_final_without_proof.len() + 3 + proof_b64.len(),
        ));
        message.extend_from_slice(client_final_without_proof.as_bytes());
        message.extend_from_slice(b",p=");
        message.extend_from_slice(proof_b64.as_bytes());

        self.state = State::Challenge {
            expected_server_signature,
            message,
        };
        Ok(())
    }

    /// Verifies `server-final-message` in constant time.
    pub(crate) fn finish(&mut self, server_final: &[u8]) -> Result<(), ScramError> {
        let State::Challenge {
            expected_server_signature,
            ..
        } = std::mem::replace(&mut self.state, State::Done)
        else {
            return Err(ScramError);
        };

        let text = std::str::from_utf8(server_final).map_err(|_| ScramError)?;
        let mut verifier: Option<&str> = None;
        for attr in text.split(',') {
            if attr.is_empty() {
                return Err(ScramError);
            }
            let (key, val) = attr.split_once('=').ok_or(ScramError)?;
            match key {
                "v" => {
                    if verifier.is_some() {
                        return Err(ScramError);
                    }
                    verifier = Some(val);
                }
                "e" => return Err(ScramError),
                _ => {
                    // RFC 5802 allows unknown single-letter optional extensions.
                    if key.len() != 1 || !key.bytes().all(|b| b.is_ascii_alphabetic()) {
                        return Err(ScramError);
                    }
                }
            }
        }
        let verifier = verifier.ok_or(ScramError)?;
        let decoded = Zeroizing::new(STANDARD.decode(verifier).map_err(|_| ScramError)?);
        constant_time::verify_slices_are_equal(&decoded, &*expected_server_signature)
            .map_err(|_| ScramError)
    }
}

fn parse_server_first<'a>(
    text: &'a str,
    client_nonce: &str,
) -> Result<(&'a str, Vec<u8>, NonZeroU32), ScramError> {
    let mut server_nonce: Option<&'a str> = None;
    let mut salt_b64: Option<&'a str> = None;
    let mut iterations: Option<NonZeroU32> = None;

    for attr in text.split(',') {
        if attr.is_empty() {
            return Err(ScramError);
        }
        let (key, val) = attr.split_once('=').ok_or(ScramError)?;
        match key {
            "m" => return Err(ScramError),
            "r" => {
                if server_nonce.is_some() {
                    return Err(ScramError);
                }
                server_nonce = Some(val);
            }
            "s" => {
                if salt_b64.is_some() {
                    return Err(ScramError);
                }
                salt_b64 = Some(val);
            }
            "i" => {
                if iterations.is_some() {
                    return Err(ScramError);
                }
                let parsed: u32 = val.parse().map_err(|_| ScramError)?;
                if parsed == 0 || parsed > MAX_SCRAM_ITERATIONS {
                    return Err(ScramError);
                }
                iterations = NonZeroU32::new(parsed);
            }
            _ => {
                if key.len() != 1 || !key.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(ScramError);
                }
            }
        }
    }

    let server_nonce = server_nonce.ok_or(ScramError)?;
    if !server_nonce.starts_with(client_nonce)
        || server_nonce.len() <= client_nonce.len()
        || !server_nonce
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b',')
    {
        return Err(ScramError);
    }
    let salt_b64 = salt_b64.ok_or(ScramError)?;
    let salt = STANDARD.decode(salt_b64).map_err(|_| ScramError)?;
    let iterations = iterations.ok_or(ScramError)?;
    Ok((server_nonce, salt, iterations))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let digest = digest::digest(&digest::SHA256, data);
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(digest.as_ref());
    out
}

/// Computes Postgres's `md5<hex(md5(hex(md5(password || user)) || salt))>` response.
pub(crate) fn md5_hash(user: &[u8], password: &[u8], salt: [u8; 4]) -> Zeroizing<String> {
    let mut inner_input = Zeroizing::new(Vec::with_capacity(password.len() + user.len()));
    inner_input.extend_from_slice(password);
    inner_input.extend_from_slice(user);
    let inner_digest = Zeroizing::new(md5_digest(&inner_input));
    drop(inner_input);

    let mut outer_input = Zeroizing::new([0_u8; 36]);
    write_hex(&inner_digest, &mut outer_input[..32]);
    outer_input[32..36].copy_from_slice(&salt);
    let outer_digest = Zeroizing::new(md5_digest(&*outer_input));
    drop(outer_input);

    let mut out = Zeroizing::new(String::with_capacity(35));
    out.push_str("md5");
    let mut hex_buf = Zeroizing::new([0_u8; 32]);
    write_hex(&outer_digest, &mut *hex_buf);
    if let Ok(hex) = std::str::from_utf8(&*hex_buf) {
        out.push_str(hex);
    }
    out
}

fn write_hex(bytes: &[u8; 16], out: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (idx, &byte) in bytes.iter().enumerate() {
        out[idx * 2] = HEX[usize::from(byte >> 4)];
        out[idx * 2 + 1] = HEX[usize::from(byte & 0x0f)];
    }
}

/// Pure-Rust RFC 1321 MD5 used solely for legacy Postgres `allow_md5` logins.
/// Intermediate compression state is wiped before returning.
fn md5_digest(input: &[u8]) -> [u8; 16] {
    #[rustfmt::skip]
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];

    let mut state = Zeroizing::new([0x6745_2301_u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]);

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Zeroizing::new(Vec::with_capacity(input.len() + 72));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = Zeroizing::new([0_u32; 16]);
    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let (words, _) = block.as_chunks::<4>();
        for (dst, &word) in m.iter_mut().zip(words) {
            *dst = u32::from_le_bytes(word);
        }
        let [mut a, mut b, mut c, mut d] = *state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        a.zeroize();
        b.zeroize();
        c.zeroize();
        d.zeroize();
    }

    let mut out = [0_u8; 16];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_hex(input: &[u8]) -> String {
        let mut hex = [0_u8; 32];
        write_hex(&md5_digest(input), &mut hex);
        std::str::from_utf8(&hex).unwrap().to_owned()
    }

    #[test]
    fn md5_matches_rfc_1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
    }

    #[test]
    fn postgres_md5_hash_matches_known_vector() {
        // md5("secret" || "postgres") = "4a7d1ed414474e4033ac29ccb8653d9b"? Let's verify:
        // md5("postgres" + "postgres") = "3175bce1d3201d16594cebf9d7eb3f9d"
        // md5("3175bce1d3201d16594cebf9d7eb3f9d" || [1, 2, 3, 4])
        let hash = md5_hash(b"postgres", b"postgres", [0x01, 0x02, 0x03, 0x04]);
        let inner = md5_hex(b"postgrespostgres");
        assert_eq!(inner, "3175bce1d3201d16594cebf9d7eb3f9d");
        let mut outer_in = inner.into_bytes();
        outer_in.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(*hash, format!("md5{}", md5_hex(&outer_in)));
    }

    #[test]
    fn scram_rejects_excessive_iterations_and_mandatory_extensions() {
        let mut s = ScramSha256::new(b"pw", ChannelBinding::unsupported()).unwrap();
        let client_first = std::str::from_utf8(s.message()).unwrap().to_owned();
        let nonce = client_first.split_once(",r=").unwrap().1;
        // Mandatory extension `m=` must be rejected.
        let bad_ext = format!("m=foo,r={nonce}srv,s=c2FsdA==,i=4096");
        assert!(s.update(bad_ext.as_bytes()).is_err());

        // Iterations above cap must be rejected.
        let mut s2 = ScramSha256::new(b"pw", ChannelBinding::unsupported()).unwrap();
        let client_first2 = std::str::from_utf8(s2.message()).unwrap().to_owned();
        let nonce2 = client_first2.split_once(",r=").unwrap().1;
        let too_high = format!("r={nonce2}srv,s=c2FsdA==,i=2000000");
        assert!(s2.update(too_high.as_bytes()).is_err());
    }
}
