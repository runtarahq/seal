//! Standard-error logging subscriber for the `seal` binary.
//!
//! Parses `RUST_LOG`-style target/level directives (`info,aws_config=off,…`) without
//! regular expressions, writes ISO-8601 UTC lines to standard error, and colours levels
//! only when standard error is a terminal.

use std::fmt::{self, Write as _};
use std::io::{IsTerminal, Write as _};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Id, Level, Metadata, Subscriber, span};

/// Parsed target-prefix log filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    default: LevelFilter,
    /// `(target_prefix, level)` sorted longest-prefix first.
    directives: Vec<(String, LevelFilter)>,
}

impl Filter {
    /// Parses a comma-separated list of directives such as `"info,aws_config=off"`.
    ///
    /// Invalid directives are ignored, matching `RUST_LOG` conventions.
    #[must_use]
    pub fn parse(spec: &str) -> Self {
        let mut default = LevelFilter::ERROR;
        let mut directives: Vec<(String, LevelFilter)> = Vec::new();
        for raw in spec.split(',') {
            let part = raw.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((target, level)) = part.split_once('=') {
                let target = target.trim();
                let Some(level) = parse_level(level.trim()) else {
                    continue;
                };
                if target.is_empty() {
                    default = level;
                } else if let Some(existing) = directives.iter_mut().find(|(t, _)| t == target) {
                    existing.1 = level;
                } else {
                    directives.push((target.to_owned(), level));
                }
            } else if let Some(level) = parse_level(part) {
                default = level;
            } else if let Some(existing) = directives.iter_mut().find(|(t, _)| t == part) {
                existing.1 = LevelFilter::TRACE;
            } else {
                directives.push((part.to_owned(), LevelFilter::TRACE));
            }
        }
        // Longest target prefix wins.
        directives.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self {
            default,
            directives,
        }
    }

    /// The maximum level enabled for any target.
    #[must_use]
    pub fn max_level(&self) -> LevelFilter {
        self.directives
            .iter()
            .map(|(_, level)| *level)
            .fold(self.default, std::cmp::max)
    }

    /// Whether an event for `target` at `level` should be emitted.
    #[must_use]
    pub fn allows(&self, target: &str, level: Level) -> bool {
        let allowed = self
            .directives
            .iter()
            .find(|(prefix, _)| target_matches(target, prefix))
            .map_or(self.default, |(_, l)| *l);
        level <= allowed
    }
}

fn target_matches(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

fn parse_level(text: &str) -> Option<LevelFilter> {
    if text.eq_ignore_ascii_case("off") {
        Some(LevelFilter::OFF)
    } else if text.eq_ignore_ascii_case("error") {
        Some(LevelFilter::ERROR)
    } else if text.eq_ignore_ascii_case("warn") {
        Some(LevelFilter::WARN)
    } else if text.eq_ignore_ascii_case("info") {
        Some(LevelFilter::INFO)
    } else if text.eq_ignore_ascii_case("debug") {
        Some(LevelFilter::DEBUG)
    } else if text.eq_ignore_ascii_case("trace") {
        Some(LevelFilter::TRACE)
    } else {
        None
    }
}

/// Installs the standard-error logging subscriber (and `log` crate bridge for
/// dependencies such as `russh`) using `RUST_LOG` when set and non-empty, or
/// `default_filter` otherwise.
pub fn init(default_filter: &str) {
    let spec = std::env::var("RUST_LOG")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let filter = Filter::parse(spec.as_deref().unwrap_or(default_filter));
    let ansi = std::io::stderr().is_terminal();
    let max_log_level = to_log_level_filter(filter.max_level());
    if let Ok(()) = log::set_boxed_logger(Box::new(LogBridge {
        filter: filter.clone(),
        ansi,
    })) {
        log::set_max_level(max_log_level);
    }
    let _ = tracing::subscriber::set_global_default(StderrSubscriber { filter, ansi });
}

struct LogBridge {
    filter: Filter,
    ansi: bool,
}

impl log::Log for LogBridge {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.filter
            .allows(metadata.target(), from_log_level(metadata.level()))
    }

    fn log(&self, record: &log::Record<'_>) {
        let level = from_log_level(record.level());
        if !self.filter.allows(record.target(), level) {
            return;
        }
        let mut line = String::with_capacity(160);
        write_timestamp(&mut line, SystemTime::now());
        line.push(' ');
        write_level(&mut line, level, self.ansi);
        line.push(' ');
        line.push_str(record.target());
        line.push_str(": ");
        let _ = write!(line, "{}", record.args());
        line.push('\n');
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
    }

    fn flush(&self) {}
}

fn from_log_level(level: log::Level) -> Level {
    match level {
        log::Level::Error => Level::ERROR,
        log::Level::Warn => Level::WARN,
        log::Level::Info => Level::INFO,
        log::Level::Debug => Level::DEBUG,
        log::Level::Trace => Level::TRACE,
    }
}

fn to_log_level_filter(level: LevelFilter) -> log::LevelFilter {
    match level {
        LevelFilter::OFF => log::LevelFilter::Off,
        LevelFilter::ERROR => log::LevelFilter::Error,
        LevelFilter::WARN => log::LevelFilter::Warn,
        LevelFilter::INFO => log::LevelFilter::Info,
        LevelFilter::DEBUG => log::LevelFilter::Debug,
        LevelFilter::TRACE => log::LevelFilter::Trace,
    }
}

struct StderrSubscriber {
    filter: Filter,
    ansi: bool,
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && self.filter.allows(metadata.target(), *metadata.level())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.filter.max_level())
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if !self.filter.allows(metadata.target(), *metadata.level()) {
            return;
        }
        let mut line = String::with_capacity(160);
        write_timestamp(&mut line, SystemTime::now());
        line.push(' ');
        write_level(&mut line, *metadata.level(), self.ansi);
        line.push(' ');
        line.push_str(metadata.target());
        line.push(':');

        let mut visitor = FieldFormatter::default();
        event.record(&mut visitor);
        if !visitor.message.is_empty() {
            line.push(' ');
            line.push_str(&visitor.message);
        }
        if !visitor.fields.is_empty() {
            line.push(' ');
            line.push_str(&visitor.fields);
        }
        line.push('\n');

        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct FieldFormatter {
    message: String,
    fields: String,
}

impl FieldFormatter {
    fn push_field(&mut self, name: &str, value: fmt::Arguments<'_>) {
        if name == "message" {
            let _ = write!(self.message, "{value}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{name}={value}");
        }
    }
}

impl Visit for FieldFormatter {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_field(field.name(), format_args!("{value}"));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_field(field.name(), format_args!("{value:?}"));
    }
}

fn write_level(out: &mut String, level: Level, ansi: bool) {
    let (color, label) = match level {
        Level::ERROR => ("\x1b[31m", "ERROR"),
        Level::WARN => ("\x1b[33m", " WARN"),
        Level::INFO => ("\x1b[32m", " INFO"),
        Level::DEBUG => ("\x1b[34m", "DEBUG"),
        Level::TRACE => ("\x1b[35m", "TRACE"),
    };
    if ansi {
        out.push_str(color);
        out.push_str(label);
        out.push_str("\x1b[0m");
    } else {
        out.push_str(label);
    }
}

fn write_timestamp(out: &mut String, now: SystemTime) {
    let Ok(duration) = now.duration_since(UNIX_EPOCH) else {
        out.push_str("1970-01-01T00:00:00.000000Z");
        return;
    };
    let secs = duration.as_secs();
    let micros = duration.subsec_micros();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z"
    );
}

/// Howard Hinnant's civil-from-days algorithm (UTC calendar date from Unix day count).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_respects_longest_target_prefix() {
        let filter = Filter::parse("info,aws_config=off,seal=debug,seal::listen=warn");
        assert!(filter.allows("other", Level::INFO));
        assert!(!filter.allows("other", Level::DEBUG));
        assert!(!filter.allows("aws_config", Level::ERROR));
        assert!(!filter.allows("aws_config::imds::client", Level::ERROR));
        assert!(filter.allows("aws_config_other", Level::INFO));
        assert!(filter.allows("seal::serve", Level::DEBUG));
        assert!(!filter.allows("seal::listen", Level::INFO));
        assert!(filter.allows("seal::listen", Level::WARN));
    }

    #[test]
    fn civil_date_matches_known_timestamps() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    }

    #[test]
    fn log_bridge_respects_same_target_filter_as_tracing() {
        let bridge = LogBridge {
            filter: Filter::parse("info,russh=debug,aws_config=off"),
            ansi: false,
        };
        let meta = |target, level| log::Metadata::builder().target(target).level(level).build();
        assert!(log::Log::enabled(
            &bridge,
            &meta("russh::client", log::Level::Debug)
        ));
        assert!(!log::Log::enabled(
            &bridge,
            &meta("russh::client", log::Level::Trace)
        ));
        assert!(!log::Log::enabled(
            &bridge,
            &meta("aws_config::imds", log::Level::Error)
        ));
        assert!(log::Log::enabled(&bridge, &meta("other", log::Level::Info)));
    }
}
