//! The plaintext an `encrypt` injection builds, and the bounds its parts are held to.
//!
//! A template is text with `{}` once, where the secret goes, and `{body:<pointer>}`
//! for a scalar the caller sends in its JSON body. Nothing else is special: there is
//! no escape, so text that would need one cannot be written. That keeps the meaning of
//! a template the same for everyone who reads it.

use super::validate::json_pointer;
use crate::error::FormatError;

/// The most caller values one template may read.
pub const MAX_BODY_VALUES: usize = 4;

/// The most anchors a `certificate` recipient may list.
pub const MAX_ANCHORS: usize = 8;

/// The most intermediate certificates a caller may send with one request.
pub const MAX_INTERMEDIATES: usize = 4;

/// The most a certificate, intermediate or anchor may be, in DER or PEM.
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// The most subject attributes a `certificate` recipient may name.
pub const MAX_SUBJECT_ATTRIBUTES: usize = 8;

/// The most extended key usages a `certificate` recipient may name.
pub const MAX_EKU: usize = 8;

/// One piece of a plaintext template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Text as it is written.
    Text(String),
    /// The secret itself.
    Secret,
    /// A scalar from the caller's JSON body, at this RFC 6901 pointer.
    Body(String),
}

/// A plaintext template, read once. Validation refuses one that cannot be read, so a
/// template that exists parses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// Reads a template.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if the template has no `{}`, more than
    /// one, a `{` or `}` that is not part of one, more than
    /// [`MAX_BODY_VALUES`] caller values, or a pointer that is not one.
    pub fn parse(format: &str) -> Result<Self, FormatError> {
        let mut pieces = Vec::new();
        let mut text = String::new();
        let mut secrets = 0_usize;
        let mut values = 0_usize;
        let mut rest = format;
        while let Some(index) = rest.find(['{', '}']) {
            let (before, after) = rest.split_at(index);
            text.push_str(before);
            let Some(after) = after.strip_prefix('{') else {
                return Err(FormatError::InvalidPolicy(
                    "a plaintext template has a } but no {",
                ));
            };
            if let Some(after) = after.strip_prefix('}') {
                secrets += 1;
                if secrets > 1 {
                    return Err(FormatError::InvalidPolicy(
                        "a plaintext template has more than one {}",
                    ));
                }
                push_text(&mut pieces, &mut text);
                pieces.push(Piece::Secret);
                rest = after;
            } else if let Some(after) = after.strip_prefix("body:") {
                let Some(close) = after.find('}') else {
                    return Err(FormatError::InvalidPolicy(
                        "a plaintext template has a { with no }",
                    ));
                };
                let pointer = &after[..close];
                json_pointer(pointer).map_err(|_| {
                    FormatError::InvalidPolicy("a plaintext template has a bad pointer")
                })?;
                if pointer.contains(['{', '}']) {
                    return Err(FormatError::InvalidPolicy(
                        "a plaintext template has a bad pointer",
                    ));
                }
                values += 1;
                if values > MAX_BODY_VALUES {
                    return Err(FormatError::InvalidPolicy(
                        "a plaintext template reads too many caller values",
                    ));
                }
                push_text(&mut pieces, &mut text);
                pieces.push(Piece::Body(pointer.to_owned()));
                rest = &after[close + 1..];
            } else {
                return Err(FormatError::InvalidPolicy(
                    "a plaintext template has a { that is not {} or {body:}",
                ));
            }
        }
        text.push_str(rest);
        push_text(&mut pieces, &mut text);
        if secrets != 1 {
            return Err(FormatError::InvalidPolicy(
                "a plaintext template needs exactly one {}",
            ));
        }
        Ok(Self { pieces })
    }

    /// The pieces, in the order they are written.
    #[must_use]
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// The pointers of the caller values this template reads.
    pub fn pointers(&self) -> impl Iterator<Item = &str> {
        self.pieces.iter().filter_map(|piece| match piece {
            Piece::Body(pointer) => Some(pointer.as_str()),
            Piece::Text(_) | Piece::Secret => None,
        })
    }
}

fn push_text(pieces: &mut Vec<Piece>, text: &mut String) {
    if !text.is_empty() {
        pieces.push(Piece::Text(std::mem::take(text)));
    }
}

/// Whether two RFC 6901 pointers name the same value or one is under the other.
pub(super) fn pointers_overlap(one: &str, other: &str) -> bool {
    let nested = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    one == other || nested(one, other) || nested(other, one)
}

/// Whether a value is an object identifier written as dotted decimal arcs, which is how
/// the schema names an attribute or an extended key usage.
pub(super) fn is_dotted_oid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.split('.').all(|arc| {
            !arc.is_empty() && arc.len() <= 20 && arc.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_template_is_text_and_the_secret_and_caller_values() {
        let template = Template::parse("{}|{body:/timestampMs}").unwrap();
        assert_eq!(
            template.pieces(),
            [
                Piece::Secret,
                Piece::Text("|".to_owned()),
                Piece::Body("/timestampMs".to_owned()),
            ]
        );
        assert_eq!(template.pointers().collect::<Vec<_>>(), ["/timestampMs"]);
    }

    #[test]
    fn text_around_the_secret_is_kept_as_written() {
        let template = Template::parse("Token {body:/a/b} {}-/x").unwrap();
        assert_eq!(
            template.pieces(),
            [
                Piece::Text("Token ".to_owned()),
                Piece::Body("/a/b".to_owned()),
                Piece::Text(" ".to_owned()),
                Piece::Secret,
                Piece::Text("-/x".to_owned()),
            ]
        );
    }

    /// What the fuzz target asserts of every template it accepts: one secret, at most
    /// `MAX_BODY_VALUES` values, and the bytes it renders back are the bytes it read.
    #[test]
    fn an_accepted_template_keeps_every_byte_it_was_given() {
        for text in [
            "{}",
            "{}|{body:/timestampMs}",
            "token={} (v1)",
            "{body:/a} {} {body:/b}",
            "{}~{body:/a~1b}",
            "{body:/a}{body:/b}{body:/c}{body:/d} {}",
            "café {}",
        ] {
            let template = Template::parse(text).unwrap();
            assert_eq!(
                template
                    .pieces()
                    .iter()
                    .filter(|piece| matches!(piece, Piece::Secret))
                    .count(),
                1,
                "{text}"
            );
            assert!(template.pointers().count() <= MAX_BODY_VALUES, "{text}");
            let written: usize = template
                .pieces()
                .iter()
                .map(|piece| match piece {
                    Piece::Text(text) => text.len(),
                    Piece::Secret => 2,
                    Piece::Body(pointer) => 7 + pointer.len(),
                })
                .sum();
            assert_eq!(written, text.len(), "{text}");
        }
    }

    #[test]
    fn a_template_without_exactly_one_secret_is_refused() {
        for format in ["", "plain", "{}-{}", "{}|{}", "{body:/a}"] {
            assert!(Template::parse(format).is_err(), "{format}");
        }
    }

    #[test]
    fn text_that_is_not_a_placeholder_is_refused() {
        for format in ["{} {literal}", "{} {", "{} }", "{} {{}}", "{header:x}{}"] {
            assert!(Template::parse(format).is_err(), "{format}");
        }
    }

    #[test]
    fn a_bad_or_too_many_pointers_are_refused() {
        assert!(Template::parse("{body:a} {}").is_err());
        assert!(Template::parse("{body:} {}").is_err());
        assert!(Template::parse("{body:/a} {body:/b} {body:/c} {body:/d} {body:/e} {}").is_err());
        assert!(Template::parse("{body:/\u{1}} {}").is_err());
    }

    #[test]
    fn pointers_overlap_when_one_is_under_the_other() {
        assert!(pointers_overlap("/a", "/a"));
        assert!(pointers_overlap("/a", "/a/b"));
        assert!(pointers_overlap("/a/b", "/a"));
        assert!(!pointers_overlap("/a", "/ab"));
        assert!(!pointers_overlap("/a/b", "/c"));
    }

    #[test]
    fn a_dotted_oid_is_arcs_of_digits() {
        for value in ["2.5.4.97", "1.3.6.1.5.5.7.3.4", "0.9"] {
            assert!(is_dotted_oid(value), "{value}");
        }
        for value in [
            "",
            "2.5.4.",
            ".2.5.4",
            "2..5",
            "2.5.a",
            "2.5.4 97",
            "2.5.4.97 ",
        ] {
            assert!(!is_dotted_oid(value), "{value}");
        }
    }
}
