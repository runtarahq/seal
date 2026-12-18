//! `seal-sealer`: seals a secret under an offer, and prints the envelope.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use seal_sealer::{Args, Parsed, USAGE};

fn main() -> ExitCode {
    let args = match Args::parse_from(std::env::args_os().skip(1)) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Help) => {
            let _ = writeln!(std::io::stdout().lock(), "{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            let _ = writeln!(
                std::io::stdout().lock(),
                "seal-sealer {}",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            let _ = writeln!(std::io::stderr().lock(), "seal-sealer: {message}");
            return ExitCode::from(2);
        }
    };
    match seal_sealer::run(&args, &mut std::io::stdin().lock()) {
        Ok(envelope) => {
            let mut out = std::io::stdout().lock();
            match writeln!(out, "{envelope}") {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        Err(message) => {
            // The message names what was wrong, and never holds a value.
            let _ = writeln!(std::io::stderr().lock(), "seal-sealer: {message}");
            ExitCode::FAILURE
        }
    }
}
