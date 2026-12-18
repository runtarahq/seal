//! The seal credential broker service and CLI.

#![forbid(unsafe_code)]
// A CLI's output goes to standard output.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use seal::config::Config;
use seal_format::KeysetId;
use seal_keys::RewrapOptions;

const USAGE: &str = "\
A credential broker: applications use credentials they cannot read.

Usage: seal <COMMAND>

Commands:
  serve            Runs the service
  check-config     Checks a configuration and prints how the memory ceiling adds up
  keygen           Makes a keyset's first key, or a wrapping key file
  reseal           Reseals values under a keyset's current key
  destroy-keyset   Deletes every key of a keyset from the configured key source
  rewrap           Re-wraps keys under the configured current wrapping key
  version          Prints the version

Options:
  -h, --help       Print help
  -V, --version    Print version";

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Command(Command),
    Help(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// Runs the service.
    Serve { config: PathBuf },
    /// Checks a configuration and prints how the memory ceiling adds up.
    CheckConfig { config: PathBuf },
    /// Makes a keyset's first key in the configured key source, or a wrapping key file.
    Keygen {
        config: Option<PathBuf>,
        keyset: Option<String>,
        wrapping_key: Option<PathBuf>,
    },
    /// Reseals values under a keyset's current key.
    Reseal {
        config: PathBuf,
        keyset: String,
        input: PathBuf,
        output: PathBuf,
        rewrite_policies: bool,
    },
    /// Deletes every key of a keyset from the configured key source.
    DestroyKeyset {
        config: PathBuf,
        keyset: String,
        confirm: String,
    },
    /// Re-wraps keys under the current wrapping key.
    Rewrap {
        config: PathBuf,
        dry_run: bool,
        include_current: bool,
    },
    /// Prints the version.
    Version,
}

fn take_opt(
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
    if arg.as_encoded_bytes().starts_with(prefix.as_bytes()) {
        if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix(&prefix)
        {
            return Ok(Some(OsString::from(val)));
        }
        return Err(format!(
            "{flag}= value must be valid UTF-8; pass as '{flag} <value>'"
        ));
    }
    Ok(None)
}

fn require_utf8(value: OsString, flag: &str) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{flag} must be valid UTF-8"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} cannot be used more than once"));
    }
    *slot = Some(value);
    Ok(())
}

fn require<T>(slot: Option<T>, flag: &str) -> Result<T, String> {
    slot.ok_or_else(|| format!("missing required option {flag}"))
}

fn is_help(arg: &OsStr) -> bool {
    arg == OsStr::new("-h") || arg == OsStr::new("--help")
}

const USAGE_SERVE: &str = "Usage: seal serve --config <CONFIG>";
const USAGE_CHECK_CONFIG: &str = "Usage: seal check-config --config <CONFIG>";
const USAGE_KEYGEN: &str =
    "Usage: seal keygen (--config <CONFIG> --keyset <KEYSET> | --wrapping-key <PATH>)";
const USAGE_RESEAL: &str = "Usage: seal reseal --config <CONFIG> --keyset <KEYSET> --in <IN> --out <OUT> [--rewrite-policies]";
const USAGE_DESTROY_KEYSET: &str =
    "Usage: seal destroy-keyset --config <CONFIG> --keyset <KEYSET> --confirm <CONFIRM>";
const USAGE_REWRAP: &str = "Usage: seal rewrap --config <CONFIG> [--dry-run] [--include-current]";
const USAGE_VERSION: &str = "Usage: seal version";

fn subcommand_help(name: &OsStr) -> Option<&'static str> {
    match name.to_str()? {
        "serve" => Some(USAGE_SERVE),
        "check-config" => Some(USAGE_CHECK_CONFIG),
        "keygen" => Some(USAGE_KEYGEN),
        "reseal" => Some(USAGE_RESEAL),
        "destroy-keyset" => Some(USAGE_DESTROY_KEYSET),
        "rewrap" => Some(USAGE_REWRAP),
        "version" => Some(USAGE_VERSION),
        _ => None,
    }
}

fn parse_args<I, T>(iter: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args = iter.into_iter().map(Into::into);
    let Some(sub) = args.next() else {
        return Err("missing command (run 'seal --help' for usage)".to_owned());
    };
    if is_help(&sub) {
        return Ok(Parsed::Help(USAGE));
    }
    if sub == OsStr::new("help") {
        let Some(topic) = args.next() else {
            return Ok(Parsed::Help(USAGE));
        };
        if let Some(extra) = args.next() {
            return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
        }
        return subcommand_help(&topic)
            .map(Parsed::Help)
            .ok_or_else(|| format!("unknown command '{}'", topic.to_string_lossy()));
    }
    if sub == OsStr::new("-V") || sub == OsStr::new("--version") || sub == OsStr::new("version") {
        if let Some(extra) = args.next() {
            if is_help(&extra) {
                return Ok(Parsed::Help(USAGE_VERSION));
            }
            return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
        }
        return Ok(Parsed::Command(Command::Version));
    }

    match sub.to_str() {
        Some("serve") => {
            let mut config = None;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_SERVE));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            Ok(Parsed::Command(Command::Serve {
                config: require(config, "--config")?,
            }))
        }
        Some("check-config") => {
            let mut config = None;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_CHECK_CONFIG));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            Ok(Parsed::Command(Command::CheckConfig {
                config: require(config, "--config")?,
            }))
        }
        Some("keygen") => {
            let mut config = None;
            let mut keyset = None;
            let mut wrapping_key = None;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_KEYGEN));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--keyset", &mut args)? {
                    set_once(&mut keyset, require_utf8(val, "--keyset")?, "--keyset")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--wrapping-key", &mut args)? {
                    set_once(&mut wrapping_key, PathBuf::from(val), "--wrapping-key")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            if wrapping_key.is_some() && (config.is_some() || keyset.is_some()) {
                return Err("--wrapping-key cannot be used with --config or --keyset".to_owned());
            }
            if wrapping_key.is_none() && (config.is_none() || keyset.is_none()) {
                return Err("keygen needs --config and --keyset, or --wrapping-key".to_owned());
            }
            Ok(Parsed::Command(Command::Keygen {
                config,
                keyset,
                wrapping_key,
            }))
        }
        Some("reseal") => {
            let mut config = None;
            let mut keyset = None;
            let mut input = None;
            let mut output = None;
            let mut rewrite_policies = false;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_RESEAL));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if arg == OsStr::new("--rewrite-policies") {
                    rewrite_policies = true;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--keyset", &mut args)? {
                    set_once(&mut keyset, require_utf8(val, "--keyset")?, "--keyset")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--in", &mut args)? {
                    set_once(&mut input, PathBuf::from(val), "--in")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--out", &mut args)? {
                    set_once(&mut output, PathBuf::from(val), "--out")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            Ok(Parsed::Command(Command::Reseal {
                config: require(config, "--config")?,
                keyset: require(keyset, "--keyset")?,
                input: require(input, "--in")?,
                output: require(output, "--out")?,
                rewrite_policies,
            }))
        }
        Some("destroy-keyset") => {
            let mut config = None;
            let mut keyset = None;
            let mut confirm = None;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_DESTROY_KEYSET));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--keyset", &mut args)? {
                    set_once(&mut keyset, require_utf8(val, "--keyset")?, "--keyset")?;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--confirm", &mut args)? {
                    set_once(&mut confirm, require_utf8(val, "--confirm")?, "--confirm")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            Ok(Parsed::Command(Command::DestroyKeyset {
                config: require(config, "--config")?,
                keyset: require(keyset, "--keyset")?,
                confirm: require(confirm, "--confirm")?,
            }))
        }
        Some("rewrap") => {
            let mut config = None;
            let mut dry_run = false;
            let mut include_current = false;
            while let Some(arg) = args.next() {
                if is_help(&arg) {
                    return Ok(Parsed::Help(USAGE_REWRAP));
                }
                if arg == OsStr::new("--") {
                    if let Some(extra) = args.next() {
                        return Err(format!("unexpected argument '{}'", extra.to_string_lossy()));
                    }
                    break;
                }
                if arg == OsStr::new("--dry-run") {
                    dry_run = true;
                    continue;
                }
                if arg == OsStr::new("--include-current") {
                    include_current = true;
                    continue;
                }
                if let Some(val) = take_opt(&arg, "--config", &mut args)? {
                    set_once(&mut config, PathBuf::from(val), "--config")?;
                    continue;
                }
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            Ok(Parsed::Command(Command::Rewrap {
                config: require(config, "--config")?,
                dry_run,
                include_current,
            }))
        }
        _ => Err(format!("unknown command '{}'", sub.to_string_lossy())),
    }
}

/// What is logged unless `RUST_LOG` says otherwise. The AWS SDK is silent: when a
/// credential source fails it logs the whole response, which may hold a token. seal
/// logs such a failure itself, without the response.
const DEFAULT_LOG_FILTER: &str = "info,aws_config=off,aws_credential_types=off,aws_runtime=off,\
     aws_sdk_kms=off,aws_sdk_sso=off,aws_sdk_ssooidc=off,aws_sdk_sts=off,aws_sigv4=off,aws_smithy_async=off,aws_smithy_http=off,\
     aws_smithy_http_client=off,aws_smithy_runtime=off,aws_smithy_runtime_api=off,\
     aws_smithy_types=off,aws_types=off";

fn main() -> ExitCode {
    seal::log::init(DEFAULT_LOG_FILTER);
    let command = match parse_args(std::env::args_os().skip(1)) {
        Ok(Parsed::Command(command)) => command,
        Ok(Parsed::Help(text)) => {
            println!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("seal: {message}");
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("seal: {message}");
            ExitCode::FAILURE
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start the runtime".to_owned())
}

fn keyset(name: &str) -> Result<KeysetId, String> {
    KeysetId::new(name).map_err(|_| "the keyset is not valid".to_owned())
}

fn run(command: Command) -> Result<ExitCode, String> {
    // Making keys, wrapping them again and resealing all hold keys or opened secrets,
    // as the service does: none of them leaves a core file behind.
    seal::hardening::no_core_dumps()?;
    match command {
        Command::Version => {
            println!("seal {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::CheckConfig { config } => {
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let fits = seal::cli::check_config(&config, &mut std::io::stdout().lock())?;
            Ok(if fits {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Keygen {
            wrapping_key: Some(path),
            ..
        } => {
            seal::cli::create_wrapping_key(&path)?;
            println!("wrote a new wrapping key to {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Keygen {
            config: Some(config),
            keyset: Some(name),
            ..
        } => {
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let keyset = keyset(&name)?;
            let kid = runtime()?.block_on(seal::cli::keygen(&config, &keyset))?;
            println!("made key {kid} for keyset {keyset}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Keygen { .. } => {
            Err("keygen needs --config and --keyset, or --wrapping-key".to_owned())
        }
        Command::DestroyKeyset {
            config,
            keyset: name,
            confirm,
        } => {
            if confirm != name {
                return Err("--confirm must repeat the keyset's name".to_owned());
            }
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let keyset = keyset(&name)?;
            runtime()?.block_on(seal::cli::destroy_keyset(&config, &keyset))?;
            println!("destroyed keyset {keyset}; running instances stop using it within max_stale");
            Ok(ExitCode::SUCCESS)
        }
        Command::Reseal {
            config,
            keyset: name,
            input,
            output,
            rewrite_policies,
        } => {
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let keyset = keyset(&name)?;
            let reader = std::io::BufReader::new(
                std::fs::File::open(&input)
                    .map_err(|_| format!("cannot read {}", input.display()))?,
            );
            let mut writer = std::fs::File::create_new(&output)
                .map_err(|_| format!("cannot create {}; it must not exist", output.display()))?;
            let done = runtime()?.block_on(seal::cli::reseal(
                &config,
                &keyset,
                rewrite_policies,
                reader,
                &mut writer,
            ))?;
            writer
                .sync_all()
                .map_err(|_| "cannot write the output".to_owned())?;
            if rewrite_policies {
                println!(
                    "resealed {} values, {} with a new policy",
                    done.values, done.policies
                );
            } else {
                println!("resealed {} values", done.values);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Rewrap {
            config,
            dry_run,
            include_current,
        } => {
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let options = RewrapOptions {
                include_current,
                dry_run,
            };
            let done = runtime()?.block_on(seal::cli::rewrap(&config, options))?;
            for (wrap, keys) in &done.before {
                println!("{keys} keys under {wrap}");
            }
            if dry_run {
                println!(
                    "would re-wrap {} keys and leave {}",
                    done.rewrapped, done.left
                );
            } else {
                println!("re-wrapped {} keys and left {}", done.rewrapped, done.left);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Serve { config } => {
            let config = Config::load(&config).map_err(|error| error.to_string())?;
            let hardened = seal::hardening::harden(config.keys.lock_memory)?;
            tracing::info!(
                memory_locked = hardened.memory_locked,
                "hardened the process"
            );
            runtime()?.block_on(seal::serve::run(
                config,
                |listening| match listening {
                    seal::serve::Listening::Unix(path) => {
                        eprintln!("seal: listening on unix:{}", path.display())
                    }
                    seal::serve::Listening::Tcp(address) => {
                        eprintln!("seal: listening on tcp:{address}")
                    }
                },
                shutdown_signal(),
            ))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(_) => return std::future::pending().await,
            };
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands_and_rejects_invalid_combinations() {
        assert_eq!(
            parse_args(["serve", "--config", "/etc/seal.toml"]).unwrap(),
            Parsed::Command(Command::Serve {
                config: PathBuf::from("/etc/seal.toml")
            })
        );
        assert_eq!(
            parse_args(["check-config", "--config=/etc/seal.toml"]).unwrap(),
            Parsed::Command(Command::CheckConfig {
                config: PathBuf::from("/etc/seal.toml")
            })
        );
        assert_eq!(
            parse_args(["keygen", "--wrapping-key", "/tmp/wk"]).unwrap(),
            Parsed::Command(Command::Keygen {
                config: None,
                keyset: None,
                wrapping_key: Some(PathBuf::from("/tmp/wk")),
            })
        );
        assert!(parse_args(["keygen", "--wrapping-key", "/tmp/wk", "--config", "c"]).is_err());
        assert!(parse_args(["keygen", "--config", "c"]).is_err());
        assert_eq!(
            parse_args([
                "reseal",
                "--config",
                "c",
                "--keyset",
                "acme",
                "--in",
                "a",
                "--out",
                "b",
                "--rewrite-policies"
            ])
            .unwrap(),
            Parsed::Command(Command::Reseal {
                config: PathBuf::from("c"),
                keyset: "acme".to_owned(),
                input: PathBuf::from("a"),
                output: PathBuf::from("b"),
                rewrite_policies: true,
            })
        );
        assert_eq!(
            parse_args(["rewrap", "--config", "c", "--dry-run", "--include-current"]).unwrap(),
            Parsed::Command(Command::Rewrap {
                config: PathBuf::from("c"),
                dry_run: true,
                include_current: true,
            })
        );
        assert_eq!(
            parse_args(["version"]).unwrap(),
            Parsed::Command(Command::Version)
        );
        assert!(matches!(parse_args(["--help"]).unwrap(), Parsed::Help(_)));
        assert_eq!(
            parse_args(["help", "reseal"]).unwrap(),
            Parsed::Help(USAGE_RESEAL)
        );
        assert!(parse_args(["help", "unknown"]).is_err());
        assert_eq!(
            parse_args(["serve", "--config", "/etc/seal.toml", "--"]).unwrap(),
            Parsed::Command(Command::Serve {
                config: PathBuf::from("/etc/seal.toml")
            })
        );
        assert!(parse_args(["serve", "--config", "/etc/seal.toml", "--", "extra"]).is_err());
        assert!(parse_args(["unknown"]).is_err());
        assert!(parse_args(std::iter::empty::<&str>()).is_err());
    }
}
