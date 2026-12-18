//! Sealing outside a browser: the native counterpart of the WASM sealer, for scripts,
//! API clients and operators.
//!
//! It takes an offer, which says where to seal to and under which policy, and a secret,
//! and prints the envelope. It links `seal-format` without its `open` feature, so there
//! is no code in it that could open a value: whoever runs it needs no more trust than a
//! browser does.
//!
//! It knows nothing of intake as such. An intake envelope is an object of fields sealed
//! under the policy in the offer, and the application that made the offer decides what
//! that policy is. An operator can as well seal one secret under a policy of their own.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use seal_format::envelope::MAX_CT_BYTES;
use seal_format::intake::{Value, object};
use seal_format::{FieldName, Offer};
use zeroize::Zeroizing;

/// The largest offer read. A policy is at most 16 KiB.
const MAX_OFFER_BYTES: usize = 64 * 1024;

/// Usage text for `seal-sealer`.
pub const USAGE: &str = "\
A secret sealed to a seal keyset. This program cannot open one.

Usage: seal-sealer --offer <FILE> [OPTIONS]

Options:
      --offer <FILE>        The offer's JSON (`-` reads from standard input)
      --secret <FILE>       The secret, sealed as it is (`-` or omitted reads stdin)
      --text <NAME=FILE>    A text field of an object of secrets (may be repeated)
      --bytes <NAME=FILE>   A binary field of an object of secrets (may be repeated)
      --trim-newline        Leave out one trailing line ending
  -h, --help                Print help
  -V, --version             Print version";

/// Outcome of parsing `seal-sealer` command-line arguments.
#[derive(Debug)]
pub enum Parsed {
    /// Run with these arguments.
    Run(Args),
    /// Print help text and exit successfully.
    Help,
    /// Print version text and exit successfully.
    Version,
}

/// A secret sealed to a seal keyset. This program cannot open one.
#[derive(Debug)]
pub struct Args {
    /// The offer's JSON: public_key, kid, keyset, item, field and policy. `-` reads it
    /// from standard input.
    pub offer: PathBuf,

    /// The secret, sealed as it is. `-` or nothing reads it from standard input.
    pub secret: Option<PathBuf>,

    /// A field of an object of secrets, as text: NAME=FILE. May be repeated. With
    /// these, the secret sealed is one JSON object of every field named.
    pub text: Vec<String>,

    /// A field of an object of secrets that is not text, such as a key in DER:
    /// NAME=FILE. May be repeated.
    pub bytes: Vec<String>,

    /// Leaves out one line ending at the end of the secret, or of each text field. A
    /// file an editor saved usually has one that is not part of the secret.
    pub trim_newline: bool,
}

impl Args {
    /// Parses command-line arguments (excluding `argv[0]`).
    ///
    /// # Errors
    ///
    /// Returns a human-readable error message when flags are missing, unknown, or
    /// mutually exclusive.
    pub fn parse_from<I, T>(iter: I) -> Result<Parsed, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        let mut args = iter.into_iter().map(Into::into);
        let mut offer: Option<PathBuf> = None;
        let mut secret: Option<PathBuf> = None;
        let mut text = Vec::new();
        let mut bytes = Vec::new();
        let mut trim_newline = false;

        while let Some(arg) = args.next() {
            if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
                return Ok(Parsed::Help);
            }
            if arg == OsStr::new("-V") || arg == OsStr::new("--version") {
                return Ok(Parsed::Version);
            }
            if arg == OsStr::new("--") {
                if let Some(extra) = args.next() {
                    return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                }
                break;
            }
            if arg == OsStr::new("--trim-newline") {
                trim_newline = true;
                continue;
            }
            if let Some(value) = take_os_option(&arg, "--offer", &mut args)? {
                if offer.is_some() {
                    return Err("--offer cannot be used more than once".to_owned());
                }
                offer = Some(PathBuf::from(value));
                continue;
            }
            if let Some(value) = take_os_option(&arg, "--secret", &mut args)? {
                if secret.is_some() {
                    return Err("--secret cannot be used more than once".to_owned());
                }
                secret = Some(PathBuf::from(value));
                continue;
            }
            if let Some(value) = take_os_option(&arg, "--text", &mut args)? {
                let value = value
                    .into_string()
                    .map_err(|_| "--text value must be valid UTF-8".to_owned())?;
                text.push(value);
                continue;
            }
            if let Some(value) = take_os_option(&arg, "--bytes", &mut args)? {
                let value = value
                    .into_string()
                    .map_err(|_| "--bytes value must be valid UTF-8".to_owned())?;
                bytes.push(value);
                continue;
            }
            return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
        }

        if secret.is_some() && (!text.is_empty() || !bytes.is_empty()) {
            return Err("--secret cannot be used with --text or --bytes".to_owned());
        }
        let offer = offer.ok_or_else(|| {
            "the following required argument was not provided: --offer".to_owned()
        })?;

        Ok(Parsed::Run(Self {
            offer,
            secret,
            text,
            bytes,
            trim_newline,
        }))
    }
}

fn take_os_option(
    arg: &OsStr,
    flag: &str,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<Option<OsString>, String> {
    if arg == OsStr::new(flag) {
        let value = rest
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        return Ok(Some(value));
    }
    let prefix = format!("{flag}=");
    let raw = arg.as_encoded_bytes();
    if let Some(tail) = raw.strip_prefix(prefix.as_bytes()) {
        // `prefix` is valid ASCII so splitting at its length preserves OsStr invariants,
        // but we stay in safe code by parsing UTF-8 when possible.
        if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix(&prefix)
        {
            return Ok(Some(OsString::from(val)));
        }
        let _ = tail;
        return Err(format!(
            "{flag}= value must be valid UTF-8; pass as '{flag} <value>'"
        ));
    }
    Ok(None)
}

/// Where something is read from.
enum Source<'a> {
    Stdin,
    File(&'a Path),
}

impl<'a> Source<'a> {
    fn of(path: &'a Path) -> Self {
        if path == Path::new("-") {
            Self::Stdin
        } else {
            Self::File(path)
        }
    }
}

/// Reads at most `limit` bytes into a buffer that is wiped when dropped. The buffer is
/// sized up front, so reading never leaves a copy behind as it grows.
fn read(
    source: &Source<'_>,
    stdin: &mut dyn Read,
    limit: usize,
    what: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(limit + 1));
    let wanted = u64::try_from(limit + 1).unwrap_or(u64::MAX);
    let outcome = match source {
        Source::Stdin => stdin.take(wanted).read_to_end(&mut buffer),
        Source::File(path) => {
            File::open(path).and_then(|file| file.take(wanted).read_to_end(&mut buffer))
        }
    };
    outcome.map_err(|_| format!("{what} cannot be read"))?;
    if buffer.len() > limit {
        return Err(format!("{what} is too large"));
    }
    Ok(buffer)
}

/// Without one line ending at its end, if it has one.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    bytes.strip_suffix(b"\r").unwrap_or(bytes)
}

/// One `NAME=FILE`.
fn member(argument: &str) -> Result<(FieldName, &Path), String> {
    let (name, path) = argument
        .split_once('=')
        .ok_or_else(|| "a field is written NAME=FILE".to_owned())?;
    let name = FieldName::new(name).map_err(|_| "a field's name is not valid".to_owned())?;
    Ok((name, Path::new(path)))
}

/// Seals what the arguments name, and returns the envelope's JSON.
///
/// # Errors
///
/// Returns a message saying what was wrong. It names fields and never holds a value.
pub fn run(args: &Args, stdin: &mut dyn Read) -> Result<String, String> {
    let offer_source = Source::of(&args.offer);
    let members: Vec<(FieldName, &Path, bool)> = args
        .text
        .iter()
        .map(|argument| member(argument).map(|(name, path)| (name, path, true)))
        .chain(
            args.bytes
                .iter()
                .map(|argument| member(argument).map(|(name, path)| (name, path, false))),
        )
        .collect::<Result<_, _>>()?;
    let secret_source = match &args.secret {
        Some(path) => Source::of(path),
        None => Source::Stdin,
    };

    // Standard input is read once, so only one thing can come from it.
    let from_stdin = usize::from(matches!(offer_source, Source::Stdin))
        + if members.is_empty() {
            usize::from(matches!(secret_source, Source::Stdin))
        } else {
            members
                .iter()
                .filter(|(_, path, _)| matches!(Source::of(path), Source::Stdin))
                .count()
        };
    if from_stdin > 1 {
        return Err(
            "only one of the offer and the secrets can come from standard input".to_owned(),
        );
    }

    let offer = read(&offer_source, stdin, MAX_OFFER_BYTES, "the offer")?;
    let offer =
        Offer::from_json(&offer).map_err(|error| format!("the offer is not valid: {error}"))?;

    let secret = if members.is_empty() {
        let secret = read(&secret_source, stdin, MAX_CT_BYTES, "the secret")?;
        if args.trim_newline {
            Zeroizing::new(trimmed(&secret).to_vec())
        } else {
            secret
        }
    } else {
        let mut contents = BTreeMap::new();
        for (name, path, is_text) in &members {
            let bytes = read(
                &Source::of(path),
                stdin,
                MAX_CT_BYTES,
                &format!("the field {name}"),
            )?;
            if contents.insert(name.clone(), (bytes, *is_text)).is_some() {
                return Err(format!("the field {name} is named twice"));
            }
        }
        let mut values = BTreeMap::new();
        for (name, (bytes, is_text)) in &contents {
            let value = if *is_text {
                let bytes = if args.trim_newline {
                    trimmed(bytes)
                } else {
                    bytes
                };
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| format!("the field {name} is not text; name it with --bytes"))?;
                Value::Text(text)
            } else {
                Value::Bytes(bytes)
            };
            values.insert(name.clone(), value);
        }
        object(&values)
    };

    let envelope = offer
        .seal(&secret)
        .map_err(|error| format!("cannot seal: {error}"))?;
    envelope
        .to_json()
        .map_err(|error| format!("cannot write the envelope: {error}"))
}
