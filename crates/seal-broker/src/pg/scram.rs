//! SCRAM-SHA-256(-PLUS) (RFC 5802 / RFC 7677), RFC 4013 SASLprep, and Postgres MD5
//! password hashing.
//!
//! Every secret buffer (the password, SASLprep output, PBKDF2 salted password,
//! client/server keys, proofs, signatures and MD5 digest state) is wiped on drop.

use std::num::NonZeroU32;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::{constant_time, digest, hmac, pbkdf2};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use icu_normalizer::ComposingNormalizer;
use icu_properties::CodePointMapData;
use icu_properties::props::BidiClass;
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on SCRAM iterations accepted from a server, preventing CPU exhaustion
/// (matches `postgres-protocol` / pgjdbc mitigation for CVE-2026-42198).
const MAX_SCRAM_ITERATIONS: u32 = 100_000;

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
        Ok(Self::with_nonce(password, binding, "", nonce))
    }

    fn with_nonce(password: &[u8], binding: ChannelBinding, user: &str, nonce: String) -> Self {
        let prepared = normalize_password(password);
        let client_first_bare = format!("n={user},r={nonce}");
        let mut message = Vec::with_capacity(binding.gs2_header().len() + client_first_bare.len());
        message.extend_from_slice(binding.gs2_header().as_bytes());
        message.extend_from_slice(client_first_bare.as_bytes());
        Self {
            state: State::Initial {
                password: prepared,
                binding,
                nonce,
                client_first_bare,
                message,
            },
        }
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

/// Applies RFC 4013 SASLprep when the password is valid UTF-8 and accepted by SASLprep,
/// falling back to the raw password bytes otherwise — matching PostgreSQL's `pg_saslprep`
/// and `postgres-protocol`.
fn normalize_password(password: &[u8]) -> Zeroizing<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(password)
        && let Ok(prepared) = saslprep(text)
    {
        return Zeroizing::new(prepared.as_bytes().to_vec());
    }
    Zeroizing::new(password.to_vec())
}

/// RFC 4013 SASLprep profile of RFC 3454 Stringprep, wiping intermediate buffers on drop.
fn saslprep(input: &str) -> Result<Zeroizing<String>, ScramError> {
    // Fast path: printable ASCII + space is already SASLprep-normalized.
    if input.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Ok(Zeroizing::new(input.to_owned()));
    }

    // 2.1 Mapping: C.1.2 non-ASCII spaces -> ASCII space; B.1 mapped to nothing.
    let mut mapped = Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.chars() {
        if is_non_ascii_space(ch) {
            mapped.push(' ');
        } else if !is_mapped_to_nothing(ch) {
            mapped.push(ch);
        }
    }

    // 2.2 Normalization: Unicode NFKC.
    let normalizer = ComposingNormalizer::new_nfkc();
    let mut normalized = Zeroizing::new(String::with_capacity(mapped.len()));
    let _ = normalizer.normalize_to(&mapped, &mut *normalized);
    drop(mapped);

    // 2.3 Prohibited output (C.1.2, C.2.1, C.2.2, C.3, C.4, C.6, C.7, C.8, C.9).
    if normalized.chars().any(is_prohibited) {
        return Err(ScramError);
    }

    // 2.4 Bidirectional characters (RFC 3454 Section 6).
    let bidi = CodePointMapData::<BidiClass>::new();
    let mut has_r_or_al = false;
    let mut has_l = false;
    let mut first_is_r_or_al = false;
    let mut last_is_r_or_al = false;
    for (idx, ch) in normalized.chars().enumerate() {
        let class = bidi.get(ch);
        let is_r_or_al = matches!(class, BidiClass::RightToLeft | BidiClass::ArabicLetter);
        if is_r_or_al {
            has_r_or_al = true;
            if idx == 0 {
                first_is_r_or_al = true;
            }
        } else if class == BidiClass::LeftToRight {
            has_l = true;
        }
        last_is_r_or_al = is_r_or_al;
    }
    if has_r_or_al && (has_l || !first_is_r_or_al || !last_is_r_or_al) {
        return Err(ScramError);
    }

    Ok(normalized)
}

/// RFC 3454 Table B.1: Commonly mapped to nothing.
fn is_mapped_to_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{1806}'
            | '\u{180B}'..='\u{180D}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
    )
}

/// RFC 3454 Table C.1.2: Non-ASCII space characters.
fn is_non_ascii_space(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200B}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// RFC 4013 Section 2.3 prohibited character tables (C.1.2, C.2.1, C.2.2, C.3, C.4, C.6–C.9).
fn is_prohibited(c: char) -> bool {
    is_non_ascii_space(c)
        || matches!(
            c,
            // C.2.1 ASCII control characters
            '\u{0000}'..='\u{001F}'
                | '\u{007F}'
                // C.2.2 Non-ASCII control characters
                | '\u{0080}'..='\u{009F}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{180E}'
                | '\u{200C}'
                | '\u{200D}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{2060}'..='\u{2063}'
                | '\u{206A}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFC}'
                | '\u{1D173}'..='\u{1D17A}'
                // C.3 Private use
                | '\u{E000}'..='\u{F8FF}'
                | '\u{F0000}'..='\u{FFFFD}'
                | '\u{100000}'..='\u{10FFFD}'
                // C.4 Non-character code points
                | '\u{FDD0}'..='\u{FDEF}'
                | '\u{FFFE}'..='\u{FFFF}'
                | '\u{1FFFE}'..='\u{1FFFF}'
                | '\u{2FFFE}'..='\u{2FFFF}'
                | '\u{3FFFE}'..='\u{3FFFF}'
                | '\u{4FFFE}'..='\u{4FFFF}'
                | '\u{5FFFE}'..='\u{5FFFF}'
                | '\u{6FFFE}'..='\u{6FFFF}'
                | '\u{7FFFE}'..='\u{7FFFF}'
                | '\u{8FFFE}'..='\u{8FFFF}'
                | '\u{9FFFE}'..='\u{9FFFF}'
                | '\u{AFFFE}'..='\u{AFFFF}'
                | '\u{BFFFE}'..='\u{BFFFF}'
                | '\u{CFFFE}'..='\u{CFFFF}'
                | '\u{DFFFE}'..='\u{DFFFF}'
                | '\u{EFFFE}'..='\u{EFFFF}'
                | '\u{FFFFE}'..='\u{FFFFF}'
                | '\u{10FFFE}'..='\u{10FFFF}'
                // C.6 Inappropriate for plain text
                | '\u{FFFD}'
                // C.7 Inappropriate for canonical representation
                | '\u{2FF0}'..='\u{2FFB}'
                // C.8 Change display properties or deprecated
                | '\u{0340}'
                | '\u{0341}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                // C.9 Tagging characters
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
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
        let hash = md5_hash(b"postgres", b"postgres", [0x01, 0x02, 0x03, 0x04]);
        let inner = md5_hex(b"postgrespostgres");
        assert_eq!(inner, "3175bce1d3201d16594cebf9d7eb3f9d");
        let mut outer_in = inner.into_bytes();
        outer_in.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(*hash, format!("md5{}", md5_hex(&outer_in)));
    }

    #[test]
    fn saslprep_matches_rfc_4013_vectors() {
        // RFC 4013 Section 3 examples.
        assert_eq!(&*saslprep("I\u{00AD}X").unwrap(), "IX");
        assert_eq!(&*saslprep("user").unwrap(), "user");
        assert_eq!(&*saslprep("USER").unwrap(), "USER");
        assert_eq!(&*saslprep("\u{00AA}").unwrap(), "a");
        assert_eq!(&*saslprep("\u{2168}").unwrap(), "IX");
        assert!(saslprep("\u{0007}").is_err());
        assert!(saslprep("\u{0627}\u{0031}").is_err());

        // Non-ASCII space mapping and decomposed -> NFC/NFKC equivalence.
        assert_eq!(&*saslprep("a\u{00A0}b").unwrap(), "a b");
        assert_eq!(
            &*saslprep("pa sse\u{0301}word").unwrap(),
            "pa ss\u{00E9}word"
        );

        // Prohibited or non-UTF-8 inputs fall back to raw bytes, matching PostgreSQL.
        assert_eq!(&*normalize_password(b"bad\x07pw"), b"bad\x07pw");
        assert_eq!(&*normalize_password(&[0xff, 0xfe]), &[0xff, 0xfe]);
    }

    #[test]
    fn scram_matches_rfc_7677_section_3_vector() {
        let mut scram = ScramSha256::with_nonce(
            b"pencil",
            ChannelBinding::unsupported(),
            "user",
            "rOprNGfwEbeRWgbNEkqO".to_owned(),
        );
        assert_eq!(
            std::str::from_utf8(scram.message()).unwrap(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );
        scram
            .update(
                b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            )
            .unwrap();
        assert_eq!(
            std::str::from_utf8(scram.message()).unwrap(),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        scram
            .finish(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    #[test]
    fn scram_matches_recorded_psql_exchange() {
        let mut scram = ScramSha256::with_nonce(
            b"foobar",
            ChannelBinding::unsupported(),
            "",
            "9IZ2O01zb9IgiIZ1WJ/zgpJB".to_owned(),
        );
        assert_eq!(
            std::str::from_utf8(scram.message()).unwrap(),
            "n,,n=,r=9IZ2O01zb9IgiIZ1WJ/zgpJB"
        );
        scram
            .update(b"r=9IZ2O01zb9IgiIZ1WJ/zgpJBjx/oIRLs02gGSHcw1KEty3eY,s=fs3IXBy7U7+IvVjZ,i=4096")
            .unwrap();
        assert_eq!(
            std::str::from_utf8(scram.message()).unwrap(),
            "c=biws,r=9IZ2O01zb9IgiIZ1WJ/zgpJBjx/oIRLs02gGSHcw1KEty3eY,p=AmNKosjJzS31NTlQYNs5BTeQjdHdk7lOflDo5re2an8="
        );
        scram
            .finish(b"v=U+ppxD5XUKtradnv8e2MkeupiA8FU87Sg8CXzXHDAzw=")
            .unwrap();
    }

    #[test]
    fn scram_normalizes_unicode_password_with_saslprep() {
        // Decomposed UTF-8 (`e` + combining acute) and non-breaking space produce the
        // exact same client proof as precomposed `"pa sséword"`.
        let nonce = "9IZ2O01zb9IgiIZ1WJ/zgpJB";
        let challenge =
            b"r=9IZ2O01zb9IgiIZ1WJ/zgpJBjx/oIRLs02gGSHcw1KEty3eY,s=fs3IXBy7U7+IvVjZ,i=4096";
        let mut precomposed = ScramSha256::with_nonce(
            "pa ss\u{00E9}word".as_bytes(),
            ChannelBinding::unsupported(),
            "",
            nonce.to_owned(),
        );
        let mut decomposed = ScramSha256::with_nonce(
            "pa\u{00A0}sse\u{0301}\u{00AD}word".as_bytes(),
            ChannelBinding::unsupported(),
            "",
            nonce.to_owned(),
        );
        precomposed.update(challenge).unwrap();
        decomposed.update(challenge).unwrap();
        assert_eq!(precomposed.message(), decomposed.message());
    }

    #[test]
    fn scram_rejects_excessive_iterations_and_mandatory_extensions() {
        let mut s = ScramSha256::new(b"pw", ChannelBinding::unsupported()).unwrap();
        let client_first = std::str::from_utf8(s.message()).unwrap().to_owned();
        let nonce = client_first.split_once(",r=").unwrap().1;
        // Mandatory extension `m=` must be rejected.
        let bad_ext = format!("m=foo,r={nonce}srv,s=c2FsdA==,i=4096");
        assert!(s.update(bad_ext.as_bytes()).is_err());

        // Iterations above cap (CVE-2026-42198) must be rejected.
        let mut s2 = ScramSha256::new(b"pw", ChannelBinding::unsupported()).unwrap();
        let client_first2 = std::str::from_utf8(s2.message()).unwrap().to_owned();
        let nonce2 = client_first2.split_once(",r=").unwrap().1;
        let too_high = format!("r={nonce2}srv,s=c2FsdA==,i=100001");
        assert!(s2.update(too_high.as_bytes()).is_err());
    }
}
